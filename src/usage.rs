//! How much network data this computer and each program used, counted while
//! Firebreak runs, in the window or in the tray.
//!
//! Totals come from the byte counters of the physical network adapters, so
//! nothing is missed and it costs one table read per round. Programs come from
//! the kernel network trace (`nettrace`), which needs administrator rights. The
//! trace also measures local network traffic, which is taken off the totals.
//!
//! A background thread adds both to hourly buckets every 15 seconds, or every 2
//! while the Usage tab is open, and saves them to `usage.dat` beside the profile.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv6Addr};
use std::ops::Range;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use eframe::egui;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{ERROR_SUCCESS, FILETIME, SYSTEMTIME};
use windows::Win32::Globalization::{GetLocaleInfoEx, LOCALE_IFIRSTDAYOFWEEK, LOCALE_RETURN_NUMBER};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIfTable2, GetUnicastIpAddressTable, MIB_IF_ROW2, MIB_IF_TABLE2, MIB_UNICASTIPADDRESS_ROW,
    MIB_UNICASTIPADDRESS_TABLE,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC};
use windows::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};

use crate::nettrace::{Addresses, Bytes, Client, Counted, NetTrace};

const TICK: Duration = Duration::from_secs(15);
const TICK_VISIBLE: Duration = Duration::from_secs(2);
const SAVE_EVERY: Duration = Duration::from_secs(5 * 60);
/// Days kept hour by hour. Older days keep one total each.
pub const HOURLY_DAYS: i64 = 35;
const KEPT_DAYS: i64 = 2 * 366;
const HEADER: &str = "firebreak usage 1";
const FILE: &str = "usage.dat";
pub const GB: u64 = 1 << 30;

// ---- calendar ----------------------------------------------------------

/// Days since 1970-01-01 of a calendar date (Howard Hinnant's days_from_civil).
fn day_number(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

/// (year, month, day) of a day number.
pub fn civil(day: i64) -> (i64, i64, i64) {
    let z = day + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(month <= 2), month, doy - (153 * mp + 2) / 5 + 1)
}

/// Hours since 1970 on this computer's clock and time zone.
fn local_hour(unix: u64) -> i64 {
    let ticks = unix * 10_000_000 + 116_444_736_000_000_000;
    let file = FILETIME { dwLowDateTime: ticks as u32, dwHighDateTime: (ticks >> 32) as u32 };
    let (mut utc, mut local) = (SYSTEMTIME::default(), SYSTEMTIME::default());
    let ok = unsafe {
        FileTimeToSystemTime(&file, &mut utc).is_ok() && SystemTimeToTzSpecificLocalTime(None, &utc, &mut local).is_ok()
    };
    if !ok {
        return (unix / 3600) as i64;
    }
    day_number(local.wYear.into(), local.wMonth.into(), local.wDay.into()) * 24 + i64::from(local.wHour)
}

pub fn today() -> i64 {
    local_hour(crate::model::now_unix()).div_euclid(24)
}

/// First day of the week in the user's locale, 0 = Monday.
fn week_start() -> i64 {
    let mut value = [0u16; 2];
    unsafe { GetLocaleInfoEx(PCWSTR::null(), LOCALE_IFIRSTDAYOFWEEK | LOCALE_RETURN_NUMBER, Some(&mut value)) };
    i64::from(value[0]).min(6)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Span {
    Day,
    Week,
    Month,
}

impl Span {
    pub const ALL: [Span; 3] = [Span::Day, Span::Week, Span::Month];

    /// The days of the current period, or of one `back` periods earlier.
    /// `month_start` is the day of the month a month begins on, 1 to 28.
    pub fn days(self, today: i64, back: i64, month_start: u64) -> Range<i64> {
        self.days_from(today, back, month_start, week_start())
    }

    fn days_from(self, today: i64, back: i64, month_start: u64, week_start: i64) -> Range<i64> {
        match self {
            Span::Day => today - back..today - back + 1,
            Span::Week => {
                // 1970-01-01 was a Thursday, 3 days after a Monday.
                let start = today - (today + 3 - week_start).rem_euclid(7) - back * 7;
                start..start + 7
            }
            Span::Month => {
                let first = month_start.clamp(1, 28) as i64;
                let (year, month, day) = civil(today);
                let index = year * 12 + month - 1 - i64::from(day < first) - back;
                let start = |index: i64| day_number(index.div_euclid(12), index.rem_euclid(12) + 1, first);
                start(index)..start(index + 1)
            }
        }
    }
}

// ---- history -----------------------------------------------------------

/// Usage in one hour, one day, or a whole period.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Bucket {
    /// Internet traffic of the physical adapters.
    pub total: Bytes,
    pub lan: Bytes,
    /// Program (index into `History::programs`) and its internet traffic.
    apps: Vec<(u32, Bytes)>,
}

impl Bucket {
    fn add_app(&mut self, app: u32, bytes: Bytes) {
        match self.apps.iter_mut().find(|(id, _)| *id == app) {
            Some((_, sum)) => sum.add(bytes),
            None => self.apps.push((app, bytes)),
        }
    }

    fn add(&mut self, other: &Bucket) {
        self.total.add(other.total);
        self.lan.add(other.lan);
        for (app, bytes) in &other.apps {
            self.add_app(*app, *bytes);
        }
    }

    /// Traffic that no program was found for: packet headers, and programs that
    /// had ended by the time their traffic was counted.
    fn other(&self) -> Bytes {
        let mut apps = Bytes::default();
        self.apps.iter().for_each(|(_, bytes)| apps.add(*bytes));
        self.total.minus(apps)
    }

    fn picked(&self, pick: Pick) -> Bytes {
        match pick {
            Pick::All => self.total,
            Pick::Other => self.other(),
            Pick::App(app) => self.apps.iter().find(|(id, _)| *id == app).map(|(_, b)| *b).unwrap_or_default(),
        }
    }
}

/// Whose traffic to read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pick {
    All,
    Other,
    App(u32),
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct History {
    programs: Vec<String>,
    /// Lowercase path to its index in `programs`.
    index: HashMap<String, u32>,
    hours: BTreeMap<i64, Bucket>,
    /// Days too old for `hours`.
    days: BTreeMap<i64, Bucket>,
    /// The first day counted.
    pub since: i64,
    /// The last warning given: first day of its month, limit in GB, and percent.
    warned: (i64, u64, u64),
}

impl History {
    fn new(today: i64) -> Self {
        Self { since: today, ..Default::default() }
    }

    fn program(&mut self, path: &str) -> u32 {
        let programs = &mut self.programs;
        *self.index.entry(path.to_lowercase()).or_insert_with(|| {
            programs.push(path.to_string());
            programs.len() as u32 - 1
        })
    }

    /// Add one round: what the adapters counted, and what the trace did.
    fn record(&mut self, hour: i64, wire: Bytes, counted: &Counted) {
        let mut round = Bucket { total: wire, lan: counted.lan, apps: Vec::new() };
        for (path, bytes) in &counted.apps {
            let app = self.program(path);
            round.add_app(app, *bytes);
        }
        if round == Bucket::default() {
            return;
        }
        let bucket = self.hours.entry(hour).or_default();
        bucket.add(&round);
        // Taken off the hour, not the round: the trace runs a second behind the adapters.
        bucket.total = bucket.total.minus(counted.lan);
    }

    fn buckets(&self, days: &Range<i64>) -> impl Iterator<Item = &Bucket> {
        let hours = self.hours.range(days.start * 24..days.end * 24).map(|(_, b)| b);
        hours.chain(self.days.range(days.clone()).map(|(_, b)| b))
    }

    pub fn total(&self, days: &Range<i64>) -> Bytes {
        let mut sum = Bytes::default();
        self.buckets(days).for_each(|b| sum.add(b.total));
        sum
    }

    /// The whole period in one bucket.
    pub fn sum(&self, days: &Range<i64>) -> Bucket {
        let mut sum = Bucket::default();
        self.buckets(days).for_each(|b| sum.add(b));
        sum
    }

    /// How to read the traffic of the program at `path`, or of none ("").
    pub fn find(&self, path: &str) -> Option<Pick> {
        if path.is_empty() {
            Some(Pick::Other)
        } else {
            self.index.get(&path.to_lowercase()).map(|id| Pick::App(*id))
        }
    }

    /// Path and bytes of every program in `bucket`, then what is left over,
    /// which has no path.
    pub fn programs<'a>(&'a self, bucket: &'a Bucket) -> Vec<(Pick, &'a str, Bytes)> {
        let mut out = Vec::with_capacity(bucket.apps.len() + 1);
        for (id, bytes) in &bucket.apps {
            if let Some(path) = self.programs.get(*id as usize) {
                out.push((Pick::App(*id), path.as_str(), *bytes));
            }
        }
        out.push((Pick::Other, "", bucket.other()));
        out
    }

    /// One value per hour of a single day, or per day of a longer period.
    pub fn bars(&self, days: &Range<i64>, pick: Pick) -> Vec<Bytes> {
        if days.end - days.start == 1 {
            let hour = |hour| self.hours.get(&hour).map(|b| b.picked(pick)).unwrap_or_default();
            (days.start * 24..days.end * 24).map(hour).collect()
        } else {
            let day = |day| {
                let mut sum = Bytes::default();
                self.buckets(&(day..day + 1)).for_each(|b| sum.add(b.picked(pick)));
                sum
            };
            days.clone().map(day).collect()
        }
    }

    /// True when `day` is kept as one total, without its hours.
    pub fn is_daily(&self, day: i64) -> bool {
        self.days.contains_key(&day)
    }

    /// Fold hours older than `HOURLY_DAYS` into days, and drop days older than `KEPT_DAYS`.
    fn compact(&mut self, today: i64) {
        let recent = self.hours.split_off(&((today - HOURLY_DAYS) * 24));
        for (hour, bucket) in std::mem::replace(&mut self.hours, recent) {
            self.days.entry(hour.div_euclid(24)).or_default().add(&bucket);
        }
        self.days = self.days.split_off(&(today - KEPT_DAYS));
        self.since = self.since.max(today - KEPT_DAYS);
    }

    /// The percentage of `limit_gb` just passed in the month `days`, once each.
    fn passed_limit(&mut self, days: &Range<i64>, limit_gb: u64) -> Option<u64> {
        if limit_gb == 0 {
            return None;
        }
        let used = self.total(days).total() as f64 / (limit_gb as f64 * GB as f64);
        let level = [100, 80].into_iter().find(|level| used * 100.0 >= *level as f64)?;
        let (start, limit, last) = self.warned;
        if (start, limit) == (days.start, limit_gb) && last >= level {
            return None;
        }
        self.warned = (days.start, limit_gb, level);
        Some(level)
    }

    /// One record per line, so a damaged line costs only itself.
    fn to_text(&self) -> String {
        use std::fmt::Write;
        let (month, limit, level) = self.warned;
        let mut out = format!("{HEADER}\nsince {}\nwarned {month} {limit} {level}\n", self.since);
        let used: BTreeSet<u32> =
            self.hours.values().chain(self.days.values()).flat_map(|b| b.apps.iter().map(|(id, _)| *id)).collect();
        for id in used {
            if let Some(path) = self.programs.get(id as usize) {
                let _ = writeln!(out, "app {id} {path}");
            }
        }
        for (kind, buckets) in [("h", &self.hours), ("d", &self.days)] {
            for (at, b) in buckets {
                let _ = write!(out, "{kind} {at} {} {} {} {}", b.total.down, b.total.up, b.lan.down, b.lan.up);
                for (id, bytes) in &b.apps {
                    let _ = write!(out, " {id}:{}:{}", bytes.down, bytes.up);
                }
                out.push('\n');
            }
        }
        out
    }

    /// None when the text is not a usage history.
    fn from_text(text: &str) -> Option<Self> {
        let mut lines = text.lines();
        if lines.next()? != HEADER {
            return None;
        }
        let mut history = Self::default();
        // Program numbers in the file to numbers here.
        let mut ids: HashMap<u32, u32> = HashMap::new();
        for line in lines {
            let _ = history.read_line(line, &mut ids);
        }
        if history.since == 0 {
            let first_hour = history.hours.keys().next().map(|hour| hour.div_euclid(24));
            history.since = history.days.keys().next().copied().or(first_hour)?;
        }
        Some(history)
    }

    fn read_line(&mut self, line: &str, ids: &mut HashMap<u32, u32>) -> Option<()> {
        let (kind, rest) = line.split_once(' ')?;
        match kind {
            "since" => self.since = rest.parse().ok()?,
            "warned" => {
                let mut parts = rest.split(' ');
                self.warned = (parts.next()?.parse().ok()?, parts.next()?.parse().ok()?, parts.next()?.parse().ok()?);
            }
            "app" => {
                let (id, path) = rest.split_once(' ')?;
                ids.insert(id.parse().ok()?, self.program(path));
            }
            "h" | "d" => {
                let mut parts = rest.split(' ');
                let at: i64 = parts.next()?.parse().ok()?;
                let mut number = || parts.next()?.parse::<u64>().ok();
                let mut bucket = Bucket {
                    total: Bytes { down: number()?, up: number()? },
                    lan: Bytes { down: number()?, up: number()? },
                    apps: Vec::new(),
                };
                for part in parts {
                    let mut numbers = part.split(':');
                    let id: u32 = numbers.next()?.parse().ok()?;
                    let bytes = Bytes { down: numbers.next()?.parse().ok()?, up: numbers.next()?.parse().ok()? };
                    if let Some(id) = ids.get(&id) {
                        bucket.add_app(*id, bytes);
                    }
                }
                let buckets = if kind == "h" { &mut self.hours } else { &mut self.days };
                buckets.entry(at).or_default().add(&bucket);
            }
            _ => {}
        }
        Some(())
    }
}

// ---- adapters ----------------------------------------------------------

/// Turns running adapter counters into the bytes since the last reading.
#[derive(Default)]
struct Meter {
    /// Received and sent per adapter (its LUID).
    last: HashMap<u64, Bytes>,
}

impl Meter {
    /// An adapter seen for the first time is only noted, and so is one whose
    /// counters went backwards: they restart with the driver, after sleep, and
    /// at boot, and what they held then says nothing about this round.
    fn advance(&mut self, now: &[(u64, Bytes)]) -> Bytes {
        let mut round = Bytes::default();
        for (adapter, bytes) in now {
            if let Some(last) = self.last.insert(*adapter, *bytes) {
                round.add(bytes.minus(last));
            }
        }
        round
    }
}

/// Counters of the physical adapters, by LUID. Windows lists every filter driver
/// bound to an adapter as an interface too, with the same traffic again.
fn adapters() -> Vec<(u64, Bytes)> {
    const HARDWARE: u8 = 1;
    const FILTER: u8 = 2;
    let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
    let mut out = Vec::new();
    unsafe {
        if GetIfTable2(&mut table) != ERROR_SUCCESS || table.is_null() {
            return out;
        }
        let first = std::ptr::addr_of!((*table).Table) as *const MIB_IF_ROW2;
        for row in std::slice::from_raw_parts(first, (*table).NumEntries as usize) {
            if row.InterfaceAndOperStatusFlags._bitfield & (HARDWARE | FILTER) == HARDWARE {
                out.push((row.InterfaceLuid.Value, Bytes { down: row.InOctets, up: row.OutOctets }));
            }
        }
        FreeMibTable(table as *const _);
    }
    out
}

/// This computer's addresses, noting those of the physical `adapters`.
fn addresses(adapters: &[(u64, Bytes)]) -> Addresses {
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    let mut out = Addresses::new();
    unsafe {
        if GetUnicastIpAddressTable(AF_UNSPEC, &mut table) != ERROR_SUCCESS || table.is_null() {
            return out;
        }
        let first = std::ptr::addr_of!((*table).Table) as *const MIB_UNICASTIPADDRESS_ROW;
        for row in std::slice::from_raw_parts(first, (*table).NumEntries as usize) {
            let ip = match row.Address.si_family {
                AF_INET => IpAddr::from(row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()),
                AF_INET6 => IpAddr::V6(Ipv6Addr::from(row.Address.Ipv6.sin6_addr.u.Byte)),
                _ => continue,
            };
            let adapter = row.InterfaceLuid.Value;
            out.insert(ip, adapters.iter().any(|(luid, _)| *luid == adapter));
        }
        FreeMibTable(table as *const _);
    }
    out
}

// ---- the counter -------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Config {
    pub on: bool,
    /// The Usage tab is in view: count more often, and repaint it.
    pub visible: bool,
    pub month_start: u64,
    pub limit_gb: u64,
}

/// A monthly limit passed: percent, limit in GB, and bytes used.
pub struct Warning {
    pub level: u64,
    pub limit_gb: u64,
    pub used: u64,
}

#[derive(Default)]
struct Inner {
    config: Config,
    /// Start a round now.
    woken: bool,
    history: History,
    /// Bytes per second in the last round.
    speed: Bytes,
    version: u64,
    /// Changes since the last save.
    unsaved: bool,
    /// Why the last save failed.
    error: Option<String>,
    warning: Option<Warning>,
}

struct Shared {
    inner: Mutex<Inner>,
    wake: Condvar,
    /// Held while the file is written.
    saving: Mutex<()>,
    /// None keeps the history in memory, when the file could not be read.
    path: Option<PathBuf>,
}

/// For `save_now`, which the tray thread calls when Windows shuts down.
static RUNNING: OnceLock<Arc<Shared>> = OnceLock::new();

pub struct Usage {
    shared: Arc<Shared>,
}

/// What the Usage tab reads in one go.
pub struct Reading<'a> {
    pub history: &'a History,
    pub speed: Bytes,
    pub error: Option<&'a str>,
}

impl Usage {
    /// Load the history, and start counting once `configure` says so.
    pub fn spawn(ctx: egui::Context, trace: Arc<NetTrace>) -> Self {
        let (path, history, error) = load();
        let shared = Arc::new(Shared {
            inner: Mutex::new(Inner { history, error, ..Default::default() }),
            wake: Condvar::new(),
            saving: Mutex::new(()),
            path,
        });
        let _ = RUNNING.set(shared.clone());
        let counter = shared.clone();
        std::thread::spawn(move || counter.run(&ctx, &trace));
        Self { shared }
    }

    pub fn configure(&self, config: Config) {
        let mut inner = self.shared.inner.lock().unwrap();
        if inner.config != config {
            inner.config = config;
            inner.woken = true;
            self.shared.wake.notify_one();
        }
    }

    /// Changes with every round that has something new to show.
    pub fn version(&self) -> u64 {
        self.shared.inner.lock().unwrap().version
    }

    pub fn read<T>(&self, read: impl FnOnce(Reading) -> T) -> T {
        let inner = self.shared.inner.lock().unwrap();
        read(Reading { history: &inner.history, speed: inner.speed, error: inner.error.as_deref() })
    }

    pub fn take_warning(&self) -> Option<Warning> {
        self.shared.inner.lock().unwrap().warning.take()
    }

    /// Forget everything counted so far.
    pub fn clear(&self) {
        {
            let mut inner = self.shared.inner.lock().unwrap();
            inner.history = History::new(today());
            inner.version += 1;
            inner.unsaved = true;
        }
        self.shared.save();
    }
}

/// Write what was counted since the last save, before the program ends.
pub fn save_now() {
    if let Some(shared) = RUNNING.get() {
        shared.save();
    }
}

impl Shared {
    fn run(&self, ctx: &egui::Context, trace: &NetTrace) {
        let mut meter = Meter::default();
        let mut last = Instant::now();
        let mut saved = Instant::now();
        loop {
            let config = self.next_round();
            trace.want(Client::Usage, config.on);
            if !config.on {
                meter = Meter::default();
                self.inner.lock().unwrap().speed = Bytes::default();
                self.save();
                continue;
            }
            let adapters = adapters();
            trace.set_addresses(addresses(&adapters));
            let wire = meter.advance(&adapters);
            let counted = trace.drain();
            let hour = local_hour(crate::model::now_unix());
            let elapsed = last.elapsed().as_millis().max(1) as u64;
            last = Instant::now();
            let repaint = {
                let mut inner = self.inner.lock().unwrap();
                let internet = wire.minus(counted.lan);
                let per_second = |bytes: u64| bytes.saturating_mul(1000) / elapsed;
                let speed = Bytes { down: per_second(internet.down), up: per_second(internet.up) };
                let changed = wire != Bytes::default() || speed != inner.speed;
                inner.speed = speed;
                inner.history.record(hour, wire, &counted);
                inner.unsaved |= wire != Bytes::default();
                inner.version += u64::from(changed);
                let month = Span::Month.days(hour.div_euclid(24), 0, config.month_start);
                if let Some(level) = inner.history.passed_limit(&month, config.limit_gb) {
                    let used = inner.history.total(&month).total();
                    inner.warning = Some(Warning { level, limit_gb: config.limit_gb, used });
                    inner.unsaved = true;
                }
                (changed && config.visible) || inner.warning.is_some()
            };
            if repaint {
                ctx.request_repaint();
            }
            if saved.elapsed() >= SAVE_EVERY {
                saved = Instant::now();
                self.save();
            }
        }
    }

    /// Sleep until the next round is due, or until the configuration changes.
    fn next_round(&self) -> Config {
        let mut inner = self.inner.lock().unwrap();
        while !inner.woken {
            if !inner.config.on {
                inner = self.wake.wait(inner).unwrap();
                continue;
            }
            let tick = if inner.config.visible { TICK_VISIBLE } else { TICK };
            let (guard, timeout) = self.wake.wait_timeout(inner, tick).unwrap();
            inner = guard;
            if timeout.timed_out() {
                break;
            }
        }
        inner.woken = false;
        inner.config.clone()
    }

    fn save(&self) {
        let _saving = self.saving.lock().unwrap();
        let Some(path) = &self.path else {
            return;
        };
        let text = {
            let mut inner = self.inner.lock().unwrap();
            if !std::mem::take(&mut inner.unsaved) {
                return;
            }
            inner.history.compact(today());
            inner.history.to_text()
        };
        let result = crate::profile::replace_file(path, &path.with_extension("tmp"), text.as_bytes());
        let mut inner = self.inner.lock().unwrap();
        inner.unsaved |= result.is_err();
        inner.error = result.err();
    }
}

/// The saved history. One that cannot be understood is kept as `usage.bad` and
/// counting starts over; one that cannot be opened is left alone.
fn load() -> (Option<PathBuf>, History, Option<String>) {
    let fresh = History::new(today());
    let path = match crate::profile::data_dir() {
        Ok(dir) => dir.join(FILE),
        Err(err) => return (None, fresh, Some(err)),
    };
    match std::fs::read(&path) {
        Ok(bytes) => match History::from_text(&String::from_utf8_lossy(&bytes)) {
            Some(history) => (Some(path), history, None),
            None => {
                let _ = std::fs::rename(&path, path.with_extension("bad"));
                (Some(path), fresh, None)
            }
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => (Some(path), fresh, None),
        Err(err) => (None, fresh, Some(err.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(down: u64, up: u64) -> Bytes {
        Bytes { down, up }
    }

    fn counted(apps: &[(&str, Bytes)], lan: Bytes) -> Counted {
        Counted { apps: apps.iter().map(|(path, b)| (path.to_string(), *b)).collect(), lan }
    }

    #[test]
    fn day_numbers_round_trip() {
        assert_eq!(day_number(1970, 1, 1), 0);
        assert_eq!(day_number(2000, 3, 1), 11_017);
        for day in [-1, 0, 58, 59, 60, 11_016, 11_017, 19_782, 19_783, 20_810] {
            let (y, m, d) = civil(day);
            assert_eq!(day_number(y, m, d), day);
        }
        assert_eq!(civil(day_number(2028, 2, 29)), (2028, 2, 29));
    }

    #[test]
    fn periods_follow_the_calendar() {
        // Wednesday.
        let today = day_number(2026, 12, 23);
        let dates = |days: Range<i64>| (civil(days.start), civil(days.end - 1));
        assert_eq!(Span::Day.days_from(today, 1, 1, 0), today - 1..today);
        // Monday first, then Sunday first.
        assert_eq!(dates(Span::Week.days_from(today, 0, 1, 0)), ((2026, 12, 21), (2026, 12, 27)));
        assert_eq!(dates(Span::Week.days_from(today, 0, 1, 6)), ((2026, 12, 20), (2026, 12, 26)));
        assert_eq!(dates(Span::Week.days_from(today, 1, 1, 0)), ((2026, 12, 14), (2026, 12, 20)));
        assert_eq!(dates(Span::Month.days_from(today, 0, 1, 0)), ((2026, 12, 1), (2026, 12, 31)));
        assert_eq!(dates(Span::Month.days_from(today, 12, 1, 0)), ((2025, 12, 1), (2025, 12, 31)));
        // A billing month that has begun, and one that has not.
        assert_eq!(dates(Span::Month.days_from(today, 0, 15, 0)), ((2026, 12, 15), (2027, 1, 14)));
        assert_eq!(dates(Span::Month.days_from(today, 0, 28, 0)), ((2026, 11, 28), (2026, 12, 27)));
        let january = day_number(2027, 1, 5);
        assert_eq!(dates(Span::Month.days_from(january, 0, 15, 0)), ((2026, 12, 15), (2027, 1, 14)));
    }

    #[test]
    fn counters_that_restart_add_nothing() {
        let mut meter = Meter::default();
        assert_eq!(meter.advance(&[(1, bytes(5_000, 700))]), bytes(0, 0), "what was there before");
        assert_eq!(meter.advance(&[(1, bytes(5_100, 720)), (2, bytes(9_000, 9_000))]), bytes(100, 20));
        assert_eq!(meter.advance(&[(1, bytes(40, 10)), (2, bytes(9_001, 9_000))]), bytes(1, 0));
        // Adapter 1 is unplugged and comes back.
        assert_eq!(meter.advance(&[(2, bytes(9_001, 9_000))]), bytes(0, 0));
        assert_eq!(meter.advance(&[(1, bytes(60, 10)), (2, bytes(9_001, 9_000))]), bytes(20, 0));
    }

    #[test]
    fn local_traffic_is_taken_off_even_when_it_is_counted_late() {
        let mut history = History::new(10);
        history.record(240, bytes(1_000, 100), &counted(&[(r"C:\a.exe", bytes(300, 50))], bytes(0, 0)));
        history.record(240, bytes(0, 0), &counted(&[(r"C:\A.EXE", bytes(100, 0))], bytes(500, 0)));
        let day = history.sum(&(10..11));
        assert_eq!((day.total, day.lan), (bytes(500, 100), bytes(500, 0)));
        let apps = vec![(Pick::App(0), r"C:\a.exe", bytes(400, 50)), (Pick::Other, "", bytes(100, 50))];
        assert_eq!(history.programs(&day), apps);
        // Programs over a VPN are counted twice, and never leave less than nothing.
        history.record(241, bytes(10, 0), &counted(&[("a", bytes(9, 0)), ("vpn", bytes(10, 0))], bytes(0, 0)));
        assert_eq!(history.bars(&(10..11), Pick::Other)[1], bytes(0, 0));
    }

    fn sample(today: i64) -> History {
        let mut history = History::new(today - 40);
        for day in today - 40..=today {
            history.record(day * 24 + 9, bytes(1_000, 100), &counted(&[(r"C:\a b\x.exe", bytes(600, 60))], bytes(7, 3)));
            history.record(day * 24 + 20, bytes(10, 1), &counted(&[("System", bytes(4, 0))], bytes(0, 0)));
        }
        history
    }

    #[test]
    fn old_hours_become_days_and_keep_their_totals() {
        let today = 20_000;
        let mut history = sample(today);
        let all = today - 40..today + 1;
        let total = history.total(&all);
        assert_eq!(history.sum(&all).total, total);
        history.compact(today);
        assert_eq!(history.total(&all), total);
        assert_eq!(history.days.len(), 5);
        assert!(history.is_daily(today - 36) && !history.is_daily(today - 35));
        assert_eq!(history.bars(&(today..today + 1), Pick::All)[9], bytes(993, 97));
        assert_eq!(history.bars(&all, Pick::App(0)), vec![bytes(600, 60); 41]);
        history.compact(today + KEPT_DAYS + 1);
        assert_eq!(history.total(&all), bytes(0, 0));
        assert_eq!(history.since, today + 1);
    }

    #[test]
    fn the_file_keeps_everything() {
        let mut history = sample(20_000);
        history.compact(20_000);
        history.warned = (19_990, 500, 80);
        assert_eq!(History::from_text(&history.to_text()), Some(history));
    }

    #[test]
    fn a_damaged_file_loses_only_the_damaged_lines() {
        let text = format!(
            "{HEADER}\r\nsince 5\r\napp 3 C:\\a.exe\r\nh 120 10 1 0 0 3:4:1 9:1:1\r\nh 121 oops\r\n\u{fffd}\u{fffd}\r\nh 122 20 2 0 0 3:x\r\nh 123 5 5 0 0"
        );
        let history = History::from_text(&text).unwrap();
        assert_eq!(history.total(&(5..6)), bytes(15, 6));
        assert_eq!(history.bars(&(5..6), Pick::App(0))[0], bytes(4, 1));
        for damaged in ["", "\0\0\0\0", "firebreak usage 2\nsince 5"] {
            assert_eq!(History::from_text(damaged), None, "{damaged:?}");
        }
    }

    #[test]
    fn each_limit_warns_once_a_month() {
        let mut history = History::new(0);
        let (month, next) = (0..31, 31..59);
        history.record(1, bytes(70 * GB, 5 * GB), &Counted::default());
        assert_eq!(history.passed_limit(&month, 0), None);
        assert_eq!(history.passed_limit(&month, 100), None);
        history.record(2, bytes(5 * GB, 0), &Counted::default());
        assert_eq!(history.passed_limit(&month, 100), Some(80));
        assert_eq!(history.passed_limit(&month, 100), None);
        history.record(3, bytes(30 * GB, 0), &Counted::default());
        assert_eq!(history.passed_limit(&month, 100), Some(100));
        assert_eq!(history.passed_limit(&month, 100), None);
        // A new limit, and a new month, start over.
        assert_eq!(history.passed_limit(&month, 130), Some(80));
        history.record(31 * 24, bytes(120 * GB, 0), &Counted::default());
        assert_eq!(history.passed_limit(&next, 130), Some(80));
    }

    #[test]
    fn windows_tables_can_be_read() {
        let adapters = adapters();
        let addresses = addresses(&adapters);
        assert_eq!(addresses.get(&"127.0.0.1".parse().unwrap()), Some(&false));
        assert!(!adapters.is_empty());
        assert!(addresses.values().any(|physical| *physical));
        assert!(week_start() < 7);
        assert!((today() - (crate::model::now_unix() / 86_400) as i64).abs() <= 1);
    }
}
