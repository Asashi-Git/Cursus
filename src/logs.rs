//! Journals kept on disk: one JSON line per event, one file per UTC day
//! (`audit-2026-12-06.jsonl`, `vpn-2026-12-06.jsonl`), deleted after the
//! retention period.

use anyhow::{Context, Result};
use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Actions in the web interface: always kept 12 months.
pub const AUDIT_MONTHS: u8 = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// What users do in the web interface.
    Audit,
    /// What VPN clients do (opt-in).
    Vpn,
}

impl Kind {
    pub fn parse(s: &str) -> Option<Kind> {
        match s {
            "audit" => Some(Kind::Audit),
            "vpn" => Some(Kind::Vpn),
            _ => None,
        }
    }

    fn prefix(self) -> &'static str {
        match self {
            Kind::Audit => "audit",
            Kind::Vpn => "vpn",
        }
    }

    /// Field naming the person: the account, or the VPN client.
    fn who(self) -> &'static str {
        match self {
            Kind::Audit => "user",
            Kind::Vpn => "client",
        }
    }

    /// Field naming the event type.
    fn what(self) -> &'static str {
        match self {
            Kind::Audit => "action",
            Kind::Vpn => "kind",
        }
    }
}

pub struct Journal {
    dir: PathBuf,
    lock: Mutex<()>,
}

impl Journal {
    pub fn new(dir: PathBuf) -> Self {
        Journal {
            dir,
            lock: Mutex::new(()),
        }
    }

    /// The folder of the journal files.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Bytes taken by the journal files of each kind: (web actions, VPN clients).
    pub fn sizes(&self) -> (u64, u64) {
        let (mut audit, mut vpn) = (0, 0);
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return (0, 0);
        };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let len = e.metadata().map(|m| m.len()).unwrap_or(0);
            if name.starts_with(Kind::Audit.prefix()) {
                audit += len;
            } else if name.starts_with(Kind::Vpn.prefix()) {
                vpn += len;
            }
        }
        (audit, vpn)
    }

    fn path(&self, kind: Kind, day: &str) -> PathBuf {
        self.dir.join(format!("{}-{day}.jsonl", kind.prefix()))
    }

    /// Append events (each with a `t` Unix time) to the file of their day.
    pub fn write(&self, kind: Kind, events: &[Value]) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        create_dir_private(&self.dir)?;
        let mut current: Option<(String, fs::File)> = None;
        for e in events {
            let day = day_name(e["t"].as_u64().unwrap_or(0));
            if current.as_ref().map(|(d, _)| d != &day).unwrap_or(true) {
                current = Some((day.clone(), open_append(&self.path(kind, &day))?));
            }
            if let Some((_, f)) = current.as_mut() {
                writeln!(f, "{e}")?;
            }
        }
        Ok(())
    }

    /// Delete the days older than `months` months before `now`.
    pub fn prune(&self, kind: Kind, months: u8, now: u64) -> usize {
        let oldest = months_before(day_number(now), months);
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return 0;
        };
        let mut removed = 0;
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let Some(day) = file_day(&name, kind) else {
                continue;
            };
            if day < oldest && fs::remove_file(e.path()).is_ok() {
                removed += 1;
            }
        }
        removed
    }

    /// Every event between `from` and `to` (oldest first) whose line
    /// contains `needle`, parsed and handed to `visit`.
    pub fn scan(
        &self,
        kind: Kind,
        from: u64,
        to: u64,
        needle: &str,
        mut visit: impl FnMut(&Value),
    ) {
        for day in day_number(from)..=day_number(to) {
            let Ok(text) = fs::read_to_string(self.path(kind, &day_string(day))) else {
                continue;
            };
            for line in text.lines().filter(|l| l.contains(needle)) {
                if let Ok(e) = serde_json::from_str::<Value>(line) {
                    let t = e["t"].as_u64().unwrap_or(0);
                    if (from..=to).contains(&t) {
                        visit(&e);
                    }
                }
            }
        }
    }

    /// Events matching `f`, newest first, `limit` at most. `cursor` (from a
    /// previous page) continues where it stopped.
    pub fn query(&self, kind: Kind, f: &Filter, limit: usize, cursor: Option<&str>) -> Page {
        let mut out = Vec::new();
        let first = day_number(f.from);
        let mut day = day_number(f.to);
        let mut start_line: Option<usize> = None;
        if let Some((d, l)) = cursor.and_then(parse_cursor) {
            if d < day {
                day = d;
            }
            if d == day {
                start_line = Some(l);
            }
        }
        let q =
            f.q.as_deref()
                .map(str::to_lowercase)
                .filter(|s| !s.is_empty());
        while day >= first {
            let text = fs::read_to_string(self.path(kind, &day_string(day))).unwrap_or_default();
            let lines: Vec<&str> = text.lines().collect();
            let mut i = start_line.take().unwrap_or(lines.len()).min(lines.len());
            while i > 0 {
                i -= 1;
                if out.len() == limit {
                    return Page {
                        events: out,
                        next: Some(format!("{}:{}", day_string(day), i + 1)),
                    };
                }
                let line = lines[i];
                if let Some(q) = &q {
                    if !line.to_lowercase().contains(q.as_str()) {
                        continue;
                    }
                }
                let Ok(e) = serde_json::from_str::<Value>(line) else {
                    continue;
                };
                if f.matches(kind, &e) {
                    out.push(e);
                }
            }
            if day == 0 {
                break;
            }
            day -= 1;
        }
        Page {
            events: out,
            next: None,
        }
    }
}

/// Search criteria. Empty fields match everything.
#[derive(Debug, Default, Clone)]
pub struct Filter {
    pub from: u64,
    pub to: u64,
    /// Account (web journal) or client (VPN journal).
    pub who: Option<String>,
    pub iface: Option<String>,
    /// Action (web journal) or event type (VPN journal).
    pub what: Option<String>,
    /// Free text, searched anywhere in the event.
    pub q: Option<String>,
}

impl Filter {
    fn matches(&self, kind: Kind, e: &Value) -> bool {
        let t = e["t"].as_u64().unwrap_or(0);
        if t < self.from || t > self.to {
            return false;
        }
        let eq = |field: &str, want: &Option<String>| match want.as_deref() {
            None | Some("") => true,
            Some(w) => e[field].as_str() == Some(w),
        };
        // An action filter "client" matches client.create, client.update...
        let what_ok = match self.what.as_deref() {
            None | Some("") => true,
            Some(w) => e[kind.what()]
                .as_str()
                .is_some_and(|a| a == w || a.starts_with(&format!("{w}."))),
        };
        eq(kind.who(), &self.who) && eq("iface", &self.iface) && what_ok
    }
}

#[derive(Debug, Default)]
pub struct Page {
    pub events: Vec<Value>,
    /// Cursor of the next page, if there may be more.
    pub next: Option<String>,
}

fn parse_cursor(c: &str) -> Option<(i64, usize)> {
    let (d, l) = c.rsplit_once(':')?;
    Some((parse_day(d)?, l.parse().ok()?))
}

fn file_day(name: &str, kind: Kind) -> Option<i64> {
    let rest = name.strip_prefix(kind.prefix())?.strip_prefix('-')?;
    parse_day(rest.strip_suffix(".jsonl")?)
}

#[cfg(unix)]
fn open_append(path: &Path) -> Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("cannot write {}", path.display()))
}

#[cfg(not(unix))]
fn open_append(path: &Path) -> Result<fs::File> {
    fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("cannot write {}", path.display()))
}

fn create_dir_private(dir: &Path) -> Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

// --- Calendar (UTC days) -----------------------------------------------------------

/// Days since 1970-01-01.
fn day_number(t: u64) -> i64 {
    (t / 86_400) as i64
}

/// Days since 1970-01-01 of a civil date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = m as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn day_string(day: i64) -> String {
    let (y, m, d) = civil_from_days(day);
    format!("{y:04}-{m:02}-{d:02}")
}

pub fn day_name(t: u64) -> String {
    day_string(day_number(t))
}

fn parse_day(s: &str) -> Option<i64> {
    let mut it = s.split('-');
    let y: i64 = it.next()?.parse().ok()?;
    let m: u32 = it.next()?.parse().ok()?;
    let d: u32 = it.next()?.parse().ok()?;
    if it.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    Some(days_from_civil(y, m, d))
}

/// Same day of the month, `months` months earlier (clamped to the month end).
fn months_before(day: i64, months: u8) -> i64 {
    let (y, m, d) = civil_from_days(day);
    let total = y * 12 + (m as i64 - 1) - months as i64;
    let (ny, nm) = (total.div_euclid(12), total.rem_euclid(12) as u32 + 1);
    let next_month = if nm == 12 {
        days_from_civil(ny + 1, 1, 1)
    } else {
        days_from_civil(ny, nm + 1, 1)
    };
    let last = (next_month - days_from_civil(ny, nm, 1)) as u32;
    days_from_civil(ny, nm, d.min(last))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn calendar_round_trips() {
        assert_eq!(day_name(0), "1970-01-01");
        assert_eq!(day_name(1_796_512_345), "2026-12-05");
        for day in [-1000, 0, 11_016, 19_782, 20_428, 40_000] {
            assert_eq!(parse_day(&day_string(day)), Some(day));
        }
        let d = parse_day("2026-08-31").unwrap();
        assert_eq!(day_string(months_before(d, 6)), "2026-02-28");
        assert_eq!(day_string(months_before(d, 12)), "2025-08-31");
        assert_eq!(
            day_string(months_before(parse_day("2026-03-15").unwrap(), 3)),
            "2025-12-15"
        );
        assert!(parse_day("2026-13-01").is_none() && parse_day("x").is_none());
    }

    #[test]
    fn writes_prunes_and_searches_newest_first() {
        let dir = tempfile::tempdir().unwrap();
        let j = Journal::new(dir.path().join("logs"));
        let day = 86_400;
        let t0 = parse_day("2026-06-01").unwrap() as u64 * day;
        let ev = |t: u64, user: &str, action: &str| json!({"t": t, "user": user, "action": action, "target": "x"});
        j.write(
            Kind::Audit,
            &[
                ev(t0 - 200 * day, "old", "login"),
                ev(t0, "alice", "login"),
                ev(t0 + 10, "bob", "client.create"),
                ev(t0 + day, "alice", "client.delete"),
                ev(t0 + day + 5, "alice", "user.role"),
            ],
        )
        .unwrap();
        assert_eq!(fs::read_dir(dir.path().join("logs")).unwrap().count(), 3);
        // Six months before 2026-06-02: the day of "old" goes.
        assert_eq!(j.prune(Kind::Audit, 6, t0 + day), 1);
        assert_eq!(j.prune(Kind::Vpn, 6, t0 + day), 0);

        let all = Filter {
            from: 0,
            to: t0 + 2 * day,
            ..Default::default()
        };
        let p = j.query(Kind::Audit, &all, 10, None);
        let users: Vec<&str> = p
            .events
            .iter()
            .map(|e| e["user"].as_str().unwrap())
            .collect();
        assert_eq!(users, ["alice", "alice", "bob", "alice"]);
        assert!(p.next.is_none());

        // Pages of two follow each other without gaps.
        let p1 = j.query(Kind::Audit, &all, 2, None);
        let p2 = j.query(Kind::Audit, &all, 2, p1.next.as_deref());
        let actions: Vec<&str> = p1
            .events
            .iter()
            .chain(&p2.events)
            .map(|e| e["action"].as_str().unwrap())
            .collect();
        assert_eq!(
            actions,
            ["user.role", "client.delete", "client.create", "login"]
        );

        let alice_clients = Filter {
            who: Some("alice".into()),
            what: Some("client".into()),
            ..all.clone()
        };
        let p = j.query(Kind::Audit, &alice_clients, 10, None);
        assert_eq!(p.events.len(), 1);
        assert_eq!(p.events[0]["action"], "client.delete");

        let text = Filter {
            q: Some("BOB".into()),
            ..all.clone()
        };
        assert_eq!(j.query(Kind::Audit, &text, 10, None).events.len(), 1);
        let first_day = Filter {
            to: t0 + 100,
            ..all
        };
        assert_eq!(j.query(Kind::Audit, &first_day, 10, None).events.len(), 2);
    }
}
