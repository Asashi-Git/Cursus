//! Server metrics history: CPU, memory, active VPN connections, traffic.
//!
//! A sample is taken every 10 s and kept at four resolutions so that every
//! dashboard range stays small:
//!   - 10 s points for 1 hour   (360 points)
//!   - 1 min averages for 24 h  (1440 points, also used for 12 h)
//!   - 10 min averages for 7 d  (1008 points)
//!   - 1 h averages for 92 d    (2208 points, for 1 and 3 months)
//!
//! The history is saved next to the state file so it survives restarts.

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::path::Path;

pub const SAMPLE_SECS: u64 = 10;

/// One point: time, CPU %, memory used (bytes), online clients,
/// received and sent traffic (bytes/s, seen from the server).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
pub struct Point {
    pub t: u64,
    pub cpu: f32,
    pub mem: u64,
    pub online: f32,
    pub rx: f64,
    pub tx: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Bucket {
    start: u64,
    n: u32,
    sum: Point,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Tier {
    step: u64,
    cap: usize,
    points: VecDeque<Point>,
    #[serde(default)]
    bucket: Option<Bucket>,
}

impl Tier {
    fn new(step: u64, cap: usize) -> Self {
        Tier {
            step,
            cap,
            points: VecDeque::new(),
            bucket: None,
        }
    }

    fn push_point(&mut self, p: Point) {
        self.points.push_back(p);
        while self.points.len() > self.cap {
            self.points.pop_front();
        }
    }

    /// Average samples into one point per `step` seconds.
    fn add(&mut self, p: Point) {
        if self.step <= SAMPLE_SECS {
            self.push_point(p);
            return;
        }
        let start = p.t - p.t % self.step;
        if let Some(b) = &self.bucket {
            if b.start != start && b.n > 0 {
                let n = f64::from(b.n);
                let avg = Point {
                    t: b.start,
                    cpu: (f64::from(b.sum.cpu) / n) as f32,
                    mem: (b.sum.mem as f64 / n) as u64,
                    online: (f64::from(b.sum.online) / n) as f32,
                    rx: b.sum.rx / n,
                    tx: b.sum.tx / n,
                };
                self.push_point(avg);
                self.bucket = None;
            }
        }
        let b = self.bucket.get_or_insert(Bucket {
            start,
            ..Default::default()
        });
        b.n += 1;
        b.sum.cpu += p.cpu;
        b.sum.mem += p.mem;
        b.sum.online += p.online;
        b.sum.rx += p.rx;
        b.sum.tx += p.tx;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Range {
    Hour,
    HalfDay,
    Day,
    Week,
    Month,
    Quarter,
}

impl Range {
    pub fn parse(s: &str) -> Option<Range> {
        match s {
            "1h" => Some(Range::Hour),
            "12h" => Some(Range::HalfDay),
            "24h" => Some(Range::Day),
            "7d" => Some(Range::Week),
            "30d" => Some(Range::Month),
            "90d" => Some(Range::Quarter),
            _ => None,
        }
    }

    pub fn seconds(self) -> u64 {
        match self {
            Range::Hour => 3600,
            Range::HalfDay => 12 * 3600,
            Range::Day => 24 * 3600,
            Range::Week => 7 * 24 * 3600,
            Range::Month => 30 * 24 * 3600,
            Range::Quarter => 90 * 24 * 3600,
        }
    }
}

/// Hourly tier: 92 days, enough for the 3 months view.
fn long_tier() -> Tier {
    Tier::new(3600, 92 * 24)
}

/// Average points into one point per `step` seconds (oldest first).
fn downsample(points: &VecDeque<Point>, step: u64) -> Vec<Point> {
    let mut out: Vec<Point> = Vec::new();
    let mut n = 0.0;
    for p in points {
        let start = p.t - p.t % step;
        match out.last_mut() {
            Some(last) if last.t == start => {
                n += 1.0;
                last.cpu += (p.cpu - last.cpu) / n as f32;
                last.mem = (last.mem as f64 + (p.mem as f64 - last.mem as f64) / n) as u64;
                last.online += (p.online - last.online) / n as f32;
                last.rx += (p.rx - last.rx) / n;
                last.tx += (p.tx - last.tx) / n;
            }
            _ => {
                n = 1.0;
                out.push(Point { t: start, ..*p });
            }
        }
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct History {
    fine: Tier,
    mid: Tier,
    coarse: Tier,
    #[serde(default = "long_tier")]
    long: Tier,
    #[serde(default)]
    pub mem_total: u64,
    #[serde(default)]
    pub cpus: u32,
    #[serde(skip)]
    last_cpu: Option<(u64, u64)>,
    #[serde(skip)]
    last_bytes: Option<(u64, u64, u64)>,
}

impl Default for History {
    fn default() -> Self {
        History {
            fine: Tier::new(SAMPLE_SECS, 360),
            mid: Tier::new(60, 1440),
            coarse: Tier::new(600, 1008),
            long: long_tier(),
            mem_total: 0,
            cpus: 0,
            last_cpu: None,
            last_bytes: None,
        }
    }
}

/// Raw readings taken from the system for one sample.
#[derive(Debug, Clone, Default)]
pub struct Reading {
    /// (idle, total) jiffies from /proc/stat.
    pub cpu_times: Option<(u64, u64)>,
    pub mem_total: u64,
    pub mem_used: u64,
    pub cpus: u32,
    pub online: u32,
    /// Sum of received / sent bytes of every peer.
    pub rx_total: u64,
    pub tx_total: u64,
}

impl History {
    pub fn load(path: &Path) -> History {
        let mut h: History = std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        h.seed_long();
        h
    }

    /// History saved by a version without the hourly tier: start it from
    /// the 7 days already recorded instead of from nothing.
    fn seed_long(&mut self) {
        if self.long.points.is_empty() && self.long.bucket.is_none() {
            let step = self.long.step;
            let current = self.coarse.points.back().map(|p| p.t - p.t % step);
            for p in downsample(&self.coarse.points, step) {
                // The current hour stays open and is averaged from new samples.
                if Some(p.t) != current {
                    self.long.push_point(p);
                }
            }
        }
    }

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        crate::state::write_private(path, &serde_json::to_string(self)?)
    }

    /// Turn a reading into a point (rates need the previous reading) and
    /// record it. Returns the point.
    pub fn record(&mut self, t: u64, r: &Reading) -> Point {
        let cpu = match (self.last_cpu, r.cpu_times) {
            (Some((idle0, total0)), Some((idle1, total1))) if total1 > total0 => {
                let busy = (total1 - total0).saturating_sub(idle1.saturating_sub(idle0));
                (busy as f64 / (total1 - total0) as f64 * 100.0) as f32
            }
            _ => 0.0,
        };
        self.last_cpu = r.cpu_times;
        let (rx, tx) = match self.last_bytes {
            // Counters reset when a peer is removed or wg0 recreated: no negative rate.
            Some((t0, rx0, tx0)) if t > t0 => {
                let dt = (t - t0) as f64;
                (
                    r.rx_total.saturating_sub(rx0) as f64 / dt,
                    r.tx_total.saturating_sub(tx0) as f64 / dt,
                )
            }
            _ => (0.0, 0.0),
        };
        self.last_bytes = Some((t, r.rx_total, r.tx_total));
        self.mem_total = r.mem_total;
        self.cpus = r.cpus;
        let p = Point {
            t,
            cpu,
            mem: r.mem_used,
            online: r.online as f32,
            rx,
            tx,
        };
        self.fine.add(p);
        self.mid.add(p);
        self.coarse.add(p);
        self.long.add(p);
        p
    }

    pub fn latest(&self) -> Option<Point> {
        self.fine.points.back().copied()
    }

    /// Points of a range, oldest first, and their spacing in seconds.
    pub fn range(&self, range: Range, now: u64) -> (u64, Vec<Point>) {
        let tier = match range {
            Range::Hour => &self.fine,
            Range::HalfDay | Range::Day => &self.mid,
            Range::Week => &self.coarse,
            Range::Month | Range::Quarter => &self.long,
        };
        let from = now.saturating_sub(range.seconds());
        let points = tier
            .points
            .iter()
            .filter(|p| p.t >= from)
            .copied()
            .collect();
        (tier.step, points)
    }
}

// --- System readings (Linux /proc) ---------------------------------------------

/// (idle, total) from the first line of /proc/stat.
pub fn parse_proc_stat(text: &str) -> Option<(u64, u64)> {
    let line = text.lines().find(|l| l.starts_with("cpu "))?;
    let v: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|x| x.parse().ok())
        .collect();
    if v.len() < 4 {
        return None;
    }
    // user nice system idle iowait irq softirq steal (guest is already in user)
    let idle = v[3] + v.get(4).copied().unwrap_or(0);
    let total: u64 = v.iter().take(8).sum();
    Some((idle, total))
}

/// (total, used) bytes from /proc/meminfo, used = MemTotal - MemAvailable.
pub fn parse_meminfo(text: &str) -> Option<(u64, u64)> {
    let field = |name: &str| {
        text.lines()
            .find(|l| l.starts_with(name))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse::<u64>().ok())
            .map(|kb| kb * 1024)
    };
    let total = field("MemTotal:")?;
    let available = field("MemAvailable:").unwrap_or(0);
    Some((total, total.saturating_sub(available)))
}

pub fn read_system() -> (Option<(u64, u64)>, u64, u64, u32) {
    let cpu = std::fs::read_to_string("/proc/stat")
        .ok()
        .and_then(|s| parse_proc_stat(&s));
    let (mem_total, mem_used) = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| parse_meminfo(&s))
        .unwrap_or((0, 0));
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);
    (cpu, mem_total, mem_used, cpus)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reading(idle: u64, total: u64, rx: u64, online: u32) -> Reading {
        Reading {
            cpu_times: Some((idle, total)),
            mem_total: 4 << 30,
            mem_used: 1 << 30,
            cpus: 2,
            online,
            rx_total: rx,
            tx_total: rx / 2,
        }
    }

    #[test]
    fn proc_files_are_parsed() {
        let stat = "cpu  100 0 50 800 50 0 0 0 0 0\ncpu0 1 2 3 4\n";
        assert_eq!(parse_proc_stat(stat), Some((850, 1000)));
        let mem = "MemTotal:       4000000 kB\nMemFree:  100 kB\nMemAvailable:   3000000 kB\n";
        assert_eq!(
            parse_meminfo(mem),
            Some((4_000_000 * 1024, 1_000_000 * 1024))
        );
        assert_eq!(parse_proc_stat("garbage"), None);
    }

    #[test]
    fn rates_come_from_deltas() {
        let mut h = History::default();
        let first = h.record(1000, &reading(800, 1000, 0, 1));
        assert_eq!(first.cpu, 0.0, "no previous reading yet");
        let p = h.record(1010, &reading(875, 1100, 10_000, 3));
        assert!((p.cpu - 25.0).abs() < 0.01, "75 idle out of 100 = 25% busy");
        assert!((p.rx - 1000.0).abs() < 0.01, "10 KB in 10 s");
        assert_eq!(p.online, 3.0);
        // Counter reset (client removed): no negative rate.
        let p = h.record(1020, &reading(900, 1200, 0, 2));
        assert_eq!(p.rx, 0.0);
    }

    #[test]
    fn tiers_average_and_ranges_filter() {
        let mut h = History::default();
        let t0 = 1_700_000_000 - 1_700_000_000 % 600;
        // 2 hours of samples, CPU alternating 0/100 % (average 50 %).
        let mut idle = 0;
        let mut total = 0;
        for i in 0..720u64 {
            total += 100;
            if i % 2 == 0 {
                idle += 100;
            }
            h.record(t0 + i * SAMPLE_SECS, &reading(idle, total, i * 1000, 1));
        }
        let now = t0 + 719 * SAMPLE_SECS;
        let (step, hour) = h.range(Range::Hour, now);
        assert_eq!(step, 10);
        assert!(hour.len() >= 359 && hour.len() <= 361);
        let (step, day) = h.range(Range::Day, now);
        assert_eq!(step, 60);
        assert_eq!(
            day.len(),
            119,
            "two hours of whole minutes, last one still open"
        );
        assert!(day.iter().skip(1).all(|p| (p.cpu - 50.0).abs() < 0.01));
        let (step, week) = h.range(Range::Week, now);
        assert_eq!(step, 600);
        assert_eq!(week.len(), 11);
        let (step, month) = h.range(Range::Month, now);
        assert_eq!(step, 3600);
        // Two hours from a 10 min boundary span three clock hours: two
        // closed, the last one still open.
        assert_eq!(month.len(), 2);
        assert!((month[1].cpu - 50.0).abs() < 0.01);
        assert_eq!(Range::parse("90d"), Some(Range::Quarter));
        assert_eq!(Range::Quarter.seconds(), 90 * 86_400);
        assert!(Range::parse("1y").is_none());
    }

    #[test]
    fn older_history_seeds_the_hourly_tier() {
        let mut h = History::default();
        let t0 = 1_700_000_000 - 1_700_000_000 % 3600;
        // Three hours of 10 min points, as saved by a version without months.
        for i in 0..18u64 {
            h.coarse.push_point(Point {
                t: t0 + i * 600,
                online: (i / 6) as f32,
                ..Default::default()
            });
        }
        h.long = long_tier();
        h.seed_long();
        let hours: Vec<f32> = h.long.points.iter().map(|p| p.online).collect();
        assert_eq!(hours, vec![0.0, 1.0], "last hour left open");
        assert_eq!(h.long.points[1].t, t0 + 3600);
    }

    #[test]
    fn history_survives_save_and_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("metrics.json");
        let mut h = History::default();
        h.record(100, &reading(1, 2, 3, 4));
        h.save(&path).unwrap();
        let back = History::load(&path);
        assert_eq!(back.latest().map(|p| p.online), Some(4.0));
        assert_eq!(History::load(&dir.path().join("missing")).latest(), None);
    }
}
