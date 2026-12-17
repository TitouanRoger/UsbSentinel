use crate::models::{
    AuditReport, Category, Comparison, DeviceInfo, Finding, Severity, PATH_DEVICE,
};
use crate::msg;
use crate::util::app_dir;
use rusqlite::{params, Connection};
use std::path::PathBuf;

pub fn key_of(d: &DeviceInfo) -> String {
    if !d.serial.is_empty() {
        d.serial.clone()
    } else {
        format!(
            "{}:{}:{}:{}:{}",
            d.vendor_id, d.product_id, d.label, d.filesystem, d.total
        )
    }
}

pub fn audit_key(d: &DeviceInfo) -> String {
    if d.optical {
        format!("{}#cd", key_of(d))
    } else {
        key_of(d)
    }
}

fn now() -> String {
    chrono::Local::now().format("%Y-%m-%dT%H:%M:%S").to_string()
}

#[derive(Clone, Debug)]
pub struct AuditRow {
    pub ts: String,
    pub score: i64,
    pub read: f64,
    pub write: f64,
    pub hidden: i64,
    pub files: i64,
    pub findings: String,
}

#[derive(Clone, Debug)]
pub struct DeviceRow {
    pub key: String,
    pub first_seen: String,
    pub last_seen: String,
    pub model: String,
    pub serial: String,
    pub vidpid: String,
    pub label: String,
    pub kind: String,
    pub last_score: Option<i64>,
    pub last_level: Option<String>,
    pub audits: i64,
}

#[derive(Clone)]
pub struct History {
    path: PathBuf,
}

fn signature(report: &AuditReport) -> Vec<String> {
    let mut v: Vec<String> = report
        .scan
        .findings
        .iter()
        .filter(|f| f.severity != Severity::Info)
        .map(|f| format!("{}|{}", f.category.id(), f.path))
        .collect();
    v.sort();
    v
}

impl History {
    pub fn open_default() -> Self {
        Self::open(app_dir().join("history.db"))
    }

    pub fn open(path: PathBuf) -> Self {
        let h = History { path };
        if let Some(db) = h.db() {
            let _ = db.execute_batch(
                "CREATE TABLE IF NOT EXISTS audits(id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT,
                    ts TEXT, mount TEXT, model TEXT, score INTEGER, level TEXT, read REAL, write REAL,
                    hidden INTEGER, files INTEGER, findings TEXT);
                 DROP TABLE IF EXISTS trusted;
                 CREATE TABLE IF NOT EXISTS devices(key TEXT PRIMARY KEY, first_seen TEXT, last_seen TEXT,
                    model TEXT, serial TEXT, vidpid TEXT, label TEXT, kind TEXT, last_score INTEGER,
                    last_level TEXT, audits INTEGER DEFAULT 0);
                 INSERT OR IGNORE INTO devices(key, first_seen, last_seen, model, audits, last_score, last_level)
                    SELECT a.key, MIN(a.ts), MAX(a.ts), MAX(a.model), COUNT(*),
                      (SELECT score FROM audits x WHERE x.key=a.key ORDER BY id DESC LIMIT 1),
                      (SELECT level FROM audits x WHERE x.key=a.key ORDER BY id DESC LIMIT 1)
                    FROM audits a GROUP BY a.key;",
            );
        }
        h
    }

    fn db(&self) -> Option<Connection> {
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        Connection::open(&self.path).ok()
    }

    pub fn register(&self, dev: &DeviceInfo) -> bool {
        let Some(db) = self.db() else {
            return false;
        };
        let (key, ts) = (key_of(dev), now());
        let vidpid = if dev.vendor_id.is_empty() {
            String::new()
        } else {
            format!("{}:{}", dev.vendor_id, dev.product_id)
        };
        let kind = dev.kind.label();
        let known = db
            .query_row("SELECT 1 FROM devices WHERE key=?", [&key], |_| Ok(()))
            .is_ok();
        if known {
            let _ = db.execute(
                "UPDATE devices SET last_seen=?, model=?, label=?, kind=? WHERE key=?",
                params![ts, dev.model, dev.label, kind, key],
            );
        } else {
            let _ = db.execute(
                "INSERT INTO devices(key,first_seen,last_seen,model,serial,vidpid,label,kind,audits) VALUES(?,?,?,?,?,?,?,?,0)",
                params![key, ts, ts, dev.model, dev.serial, vidpid, dev.label, kind],
            );
        }
        !known
    }

    #[cfg(test)]
    pub fn is_known(&self, key: &str) -> bool {
        self.db()
            .map(|db| {
                db.query_row("SELECT 1 FROM devices WHERE key=?", [key], |_| Ok(()))
                    .is_ok()
            })
            .unwrap_or(false)
    }

    pub fn devices(&self) -> Vec<DeviceRow> {
        let Some(db) = self.db() else {
            return Vec::new();
        };
        let Ok(mut st) = db.prepare(
            "SELECT d.key, d.first_seen, d.last_seen, d.model, d.serial, d.vidpid, d.label, d.kind, d.last_score, d.last_level, d.audits FROM devices d ORDER BY d.last_seen DESC",
        ) else {
            return Vec::new();
        };
        let text =
            |r: &rusqlite::Row, i| r.get::<_, Option<String>>(i).map(|s| s.unwrap_or_default());
        st.query_map([], |r| {
            Ok(DeviceRow {
                key: r.get(0)?,
                first_seen: text(r, 1)?,
                last_seen: text(r, 2)?,
                model: text(r, 3)?,
                serial: text(r, 4)?,
                vidpid: text(r, 5)?,
                label: text(r, 6)?,
                kind: text(r, 7)?,
                last_score: r.get(8)?,
                last_level: r.get(9)?,
                audits: r.get::<_, Option<i64>>(10)?.unwrap_or(0),
            })
        })
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
    }

    pub fn delete_device(&self, key: &str) {
        if let Some(db) = self.db() {
            let _ = db.execute("DELETE FROM devices WHERE key=?", [key]);
            let _ = db.execute("DELETE FROM audits WHERE key=?1 OR key=?1 || '#cd'", [key]);
        }
    }

    fn row(r: &rusqlite::Row) -> rusqlite::Result<AuditRow> {
        Ok(AuditRow {
            ts: r.get::<_, Option<String>>(0)?.unwrap_or_default(),
            score: r.get::<_, Option<i64>>(1)?.unwrap_or(0),
            read: r.get::<_, Option<f64>>(2)?.unwrap_or(0.0),
            write: r.get::<_, Option<f64>>(3)?.unwrap_or(0.0),
            hidden: r.get::<_, Option<i64>>(4)?.unwrap_or(0),
            files: r.get::<_, Option<i64>>(5)?.unwrap_or(0),
            findings: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
        })
    }

    pub fn recent(&self, key: &str, limit: usize) -> Vec<AuditRow> {
        let Some(db) = self.db() else {
            return Vec::new();
        };
        let Ok(mut st) = db.prepare("SELECT ts,score,read,write,hidden,files,findings FROM audits WHERE key=? ORDER BY id DESC LIMIT ?") else {
            return Vec::new();
        };
        st.query_map(params![key, limit as i64], Self::row)
            .map(|rows| rows.flatten().collect())
            .unwrap_or_default()
    }

    pub fn previous(&self, key: &str) -> Option<AuditRow> {
        self.recent(key, 1).into_iter().next()
    }

    pub fn add(&self, report: &AuditReport, key: &str) {
        let Some(db) = self.db() else {
            return;
        };
        let (d, s, b) = (&report.device, &report.scan, &report.bench);
        let device_key = key_of(d);
        let findings = serde_json::to_string(&signature(report)).unwrap_or_else(|_| "[]".into());
        let _ = db.execute(
            "INSERT INTO audits(key,ts,mount,model,score,level,read,write,hidden,files,findings) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            params![key, report.generated_at, d.mount, d.model, report.score, report.level.id(), b.read_mbps, b.write_mbps, s.hidden_count as i64, s.files_scanned as i64, findings],
        );
        let updated = db
            .execute(
                "UPDATE devices SET last_score=?, last_level=?, last_seen=?, audits=audits+1 WHERE key=?",
                params![report.score, report.level.id(), report.generated_at, device_key],
            )
            .unwrap_or(0);
        if updated == 0 {
            let _ = db.execute(
                "INSERT INTO devices(key,first_seen,last_seen,model,serial,label,kind,last_score,last_level,audits) VALUES(?,?,?,?,?,?,?,?,?,1)",
                params![device_key, report.generated_at, report.generated_at, d.model, d.serial, d.label, d.kind.label(), report.score, report.level.id()],
            );
        }
    }

    pub fn compare(&self, report: &AuditReport, prev: &AuditRow) -> Comparison {
        let cur = signature(report);
        let old: Vec<String> = serde_json::from_str(&prev.findings).unwrap_or_default();
        let pct = |a: f64, b: f64| (b != 0.0).then(|| ((a - b) / b * 1000.0).round() / 10.0);
        let mut new_findings: Vec<String> =
            cur.iter().filter(|c| !old.contains(c)).cloned().collect();
        new_findings.truncate(20);
        Comparison {
            previous_at: prev.ts.clone(),
            previous_score: prev.score,
            score_delta: report.score - prev.score,
            read_delta_pct: pct(report.bench.read_mbps, prev.read),
            write_delta_pct: pct(report.bench.write_mbps, prev.write),
            hidden_delta: report.scan.hidden_count as i64 - prev.hidden,
            files_delta: report.scan.files_scanned as i64 - prev.files,
            new_findings,
            resolved: old.iter().filter(|o| !cur.contains(o)).count(),
        }
    }
}

const SPEED_DROP_ALERT: f64 = 0.4;

pub fn health_alerts(report: &AuditReport, prev: &AuditRow) -> Vec<Finding> {
    let b = &report.bench;
    if b.error.is_some() || b.size_mb == 0 {
        return Vec::new();
    }
    let date: String = prev.ts.chars().take(10).collect();
    let drop = |now: f64, before: f64| -> Option<i64> {
        (before > 0.0 && (before - now) / before >= SPEED_DROP_ALERT)
            .then(|| ((before - now) / before * 100.0).round() as i64)
    };
    let mut out = Vec::new();
    if let Some(p) = drop(b.read_mbps, prev.read) {
        out.push(Finding::new(
            Severity::Warning,
            Category::DiskHealth,
            PATH_DEVICE,
            msg!("health_read_drop", p, date),
        ));
    }
    if let Some(p) = drop(b.write_mbps, prev.write) {
        out.push(Finding::new(
            Severity::Warning,
            Category::DiskHealth,
            PATH_DEVICE,
            msg!("health_write_drop", p, date),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{BenchResult, Category, Finding, Level};
    use crate::msg;
    use crate::scoring::evaluate_report;

    fn temp_history() -> (tempfile::TempDir, History) {
        let d = tempfile::tempdir().unwrap();
        let h = History::open(d.path().join("h.db"));
        (d, h)
    }

    fn device() -> DeviceInfo {
        let mut d = DeviceInfo::new("E:\\");
        d.serial = "ABC".into();
        d
    }

    #[test]
    fn compare_audits() {
        let (_t, h) = temp_history();
        let dev = device();
        let k = key_of(&dev);
        let mut bad = AuditReport::new(dev.clone());
        bad.scan.findings.push(Finding::new(
            Severity::Critical,
            Category::Autorun,
            "autorun.inf",
            msg!("raw", "x"),
        ));
        bad.bench = BenchResult {
            size_mb: 50,
            read_mbps: 100.0,
            write_mbps: 50.0,
            ..Default::default()
        };
        evaluate_report(&mut bad);
        h.add(&bad, &k);
        let mut good = AuditReport::new(dev);
        good.bench = BenchResult {
            size_mb: 50,
            read_mbps: 50.0,
            write_mbps: 50.0,
            ..Default::default()
        };
        evaluate_report(&mut good);
        let c = h.compare(&good, &h.previous(&k).unwrap());
        assert_eq!(c.resolved, 1);
        assert_eq!(c.read_delta_pct, Some(-50.0));
    }

    #[test]
    fn never_seen_logic_and_journal() {
        let (_t, h) = temp_history();
        let mut dev = device();
        dev.serial = "SN1".into();
        dev.model = "Clé".into();
        dev.vendor_id = "0781".into();
        dev.product_id = "5581".into();
        assert!(h.register(&dev));
        assert!(!h.register(&dev));
        let mut r = AuditReport::new(dev.clone());
        evaluate_report(&mut r);
        h.add(&r, &key_of(&dev));
        let row = h.devices().remove(0);
        assert_eq!((row.audits, row.last_score), (1, Some(100)));
        assert_eq!(row.last_level.as_deref(), Some(Level::Green.id()));
        h.delete_device(&key_of(&dev));
        assert!(h.devices().is_empty());
        assert!(h.previous(&key_of(&dev)).is_none());
        assert!(h.register(&dev));
    }

    #[test]
    fn old_audits_are_not_new_devices() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("old.db");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "CREATE TABLE audits(id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT, ts TEXT, mount TEXT, model TEXT,
                score INTEGER, level TEXT, read REAL, write REAL, hidden INTEGER, files INTEGER, findings TEXT);
             INSERT INTO audits(key,ts,mount,model,score,level,read,write,hidden,files,findings)
                VALUES('SN9','2026-09-01T10:00:00','E:','X',90,'green',1,1,0,5,'[]');",
        )
        .unwrap();
        drop(db);
        let h = History::open(path);
        assert!(h.is_known("SN9"));
    }

    #[test]
    fn legacy_findings_signature_is_kept() {
        let mut r = AuditReport::new(device());
        r.scan.findings.push(Finding::new(
            Severity::Warning,
            Category::SuspiciousShortcut,
            "a.lnk",
            msg!("raw", "x"),
        ));
        r.scan.findings.push(Finding::new(
            Severity::Info,
            Category::Scan,
            "/",
            msg!("raw", "x"),
        ));
        assert_eq!(signature(&r), vec!["Raccourci suspect|a.lnk".to_string()]);
    }

    #[test]
    fn a_big_speed_drop_raises_a_health_alert() {
        let (_t, h) = temp_history();
        let mut first = AuditReport::new(device());
        first.bench = BenchResult {
            size_mb: 50,
            read_mbps: 100.0,
            write_mbps: 40.0,
            ..Default::default()
        };
        let k = audit_key(&first.device);
        h.add(&first, &k);
        let prev = h.previous(&k).unwrap();
        let mut same = AuditReport::new(device());
        same.bench = BenchResult {
            size_mb: 50,
            read_mbps: 90.0,
            write_mbps: 38.0,
            ..Default::default()
        };
        assert!(health_alerts(&same, &prev).is_empty());
        let mut worse = AuditReport::new(device());
        worse.bench = BenchResult {
            size_mb: 50,
            read_mbps: 50.0,
            write_mbps: 38.0,
            ..Default::default()
        };
        let alerts = health_alerts(&worse, &prev);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].category, Category::DiskHealth);
        assert!(alerts[0].message.render().contains("50"));
        let mut skipped = AuditReport::new(device());
        skipped.bench = BenchResult::default();
        assert!(health_alerts(&skipped, &prev).is_empty());
    }
}
