//! Bounded private historical snapshots, with unsigned per-record integrity.
#[cfg(target_os = "linux")]
mod linux {
    use crate::{admin, bounded_read, readiness::sha256, snapshot, tasks::PrivateDir};
    use std::{
        fs::{self, File, OpenOptions},
        io::Write,
        os::unix::fs::OpenOptionsExt,
        path::Path,
        time::{SystemTime, UNIX_EPOCH},
    };
    const MAX: usize = 32;
    const HEADER: &str = "gc-server-history-v1\n";
    type R<T> = Result<T, &'static str>;
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Record {
        id: u64,
        time: u64,
        uptime: u64,
        total: u64,
        available: u64,
        cpus: u64,
        storage_total: u64,
        storage_available: u64,
        storage_percent: u64,
    }
    impl Record {
        fn fields(&self) -> [u64; 9] {
            [
                self.id,
                self.time,
                self.uptime,
                self.total,
                self.available,
                self.cpus,
                self.storage_total,
                self.storage_available,
                self.storage_percent,
            ]
        }
        fn payload(&self) -> String {
            format!(
                r#"{{"schema":1,"id":{},"captured_unix_seconds":{},"uptime_seconds":{},"memory_total_kib":{},"memory_available_kib":{},"available_parallelism":{},"root_total_bytes":{},"root_available_bytes":{},"root_use_percent":{},"clock_trusted":false,"host_identity_verified":false,"atomic_snapshot":false}}"#,
                self.id,
                self.time,
                self.uptime,
                self.total,
                self.available,
                self.cpus,
                self.storage_total,
                self.storage_available,
                self.storage_percent
            )
        }
        fn valid(&self) -> bool {
            self.id > 0
                && self.id <= MAX as u64
                && self.total > 0
                && self.available <= self.total
                && self.cpus > 0
                && self.storage_total > 0
                && self.storage_available <= self.storage_total
                && self.storage_percent <= 100
        }
        fn hash(&self) -> R<String> {
            sha256(self.payload().as_bytes()).ok_or("history_hash_unavailable")
        }
        fn capture(id: u64) -> R<Self> {
            let s = snapshot().map_err(|_| "history_snapshot_unavailable")?;
            let (storage_total, storage_available, storage_percent) = admin::storage()
                .ok_or("history_storage_unavailable")?
                .history_values();
            let time = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| "history_clock_unavailable")?
                .as_secs();
            let r = Self {
                id,
                time,
                uptime: s.uptime_seconds,
                total: s.memory_total_kib,
                available: s.memory_available_kib,
                cpus: s.parallelism as u64,
                storage_total,
                storage_available,
                storage_percent,
            };
            if !r.valid() {
                return Err("invalid_history_record");
            }
            Ok(r)
        }
    }
    #[derive(Clone)]
    struct Entry {
        record: Record,
        digest: String,
    }
    impl Entry {
        fn json(&self) -> String {
            format!(
                r#"{{"digest":"{}","algorithm":"sha256","digest_scope":"exact_utf8_payload_json","signed":false,"payload":{}}}"#,
                self.digest,
                self.record.payload()
            )
        }
    }
    fn parse(text: &str) -> R<Vec<Entry>> {
        let tail = text.strip_prefix(HEADER).ok_or("invalid_history_header")?;
        if !tail.is_empty() && !tail.ends_with('\n') {
            return Err("invalid_history_record");
        }
        let mut out = Vec::new();
        for line in tail.lines() {
            if out.len() == MAX {
                return Err("history_capacity");
            }
            let mut v = line.split('\t');
            let mut f = [0u64; 9];
            for n in &mut f {
                let s = v.next().ok_or("invalid_history_record")?;
                *n = s.parse().map_err(|_| "invalid_history_record")?;
                if n.to_string() != s {
                    return Err("invalid_history_record");
                }
            }
            let digest = v.next().ok_or("invalid_history_record")?;
            if v.next().is_some()
                || digest.len() != 64
                || !digest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err("invalid_history_record");
            }
            let r = Record {
                id: f[0],
                time: f[1],
                uptime: f[2],
                total: f[3],
                available: f[4],
                cpus: f[5],
                storage_total: f[6],
                storage_available: f[7],
                storage_percent: f[8],
            };
            if !r.valid() || r.id != out.len() as u64 + 1 {
                return Err("invalid_history_record");
            }
            if r.hash()? != digest {
                return Err("history_digest_mismatch");
            }
            out.push(Entry {
                record: r,
                digest: digest.into(),
            });
        }
        Ok(out)
    }
    fn encode(entries: &[Entry]) -> String {
        let mut out = HEADER.to_string();
        use std::fmt::Write;
        for e in entries {
            for n in e.record.fields() {
                write!(&mut out, "{n}\t").expect("string write");
            }
            writeln!(&mut out, "{}", e.digest).expect("string write");
        }
        out
    }
    fn delta(a: u64, b: u64) -> i128 {
        i128::from(b) - i128::from(a)
    }
    fn compare(a: &Record, b: &Record) -> String {
        let memory_bp =
            |r: &Record| ((u128::from(r.available) * 10000) / u128::from(r.total)) as u64;
        format!(
            r#"{{"schema":1,"from_id":{},"to_id":{},"memory_available_kib_delta":{},"memory_available_bp_delta":{},"root_available_bytes_delta":{},"root_use_percentage_point_delta":{},"memory_total_kib_delta":{},"root_total_bytes_delta":{},"parallelism_delta":{},"uptime_decreased":{},"wall_clock_nonincreasing":{},"same_host_verified":false,"causal_claim":false,"forecast_generated":false}}"#,
            a.id,
            b.id,
            delta(a.available, b.available),
            delta(memory_bp(a), memory_bp(b)),
            delta(a.storage_available, b.storage_available),
            delta(a.storage_percent, b.storage_percent),
            delta(a.total, b.total),
            delta(a.storage_total, b.storage_total),
            delta(a.cpus, b.cpus),
            b.uptime < a.uptime,
            b.time <= a.time
        )
    }

    // Observed resource-shape changes are not proof of configuration drift.
    fn drift(a: &Record, b: &Record) -> String {
        let memory = a.total != b.total;
        let storage = a.storage_total != b.storage_total;
        let cpu = a.cpus != b.cpus;
        let continuity = b.uptime <= a.uptime
            || b.time <= a.time
            || b.uptime
                .saturating_sub(a.uptime)
                .abs_diff(b.time.saturating_sub(a.time))
                > 5;
        let state = if continuity {
            "continuity_uncertain"
        } else if memory || storage || cpu {
            "resource_shape_changed"
        } else {
            "no_shape_change_observed"
        };
        format!(
            r#"{{"schema":1,"policy":"driftsense-preview-v1","from_id":{},"to_id":{},"state":"{state}","memory_capacity_changed":{memory},"root_capacity_changed":{storage},"parallelism_changed":{cpu},"continuity_uncertain":{continuity},"same_host_verified":false,"configuration_drift_proven":false,"remediation_performed":false}}"#,
            a.id, b.id
        )
    }

    const FLOOR: u64 = 1_073_741_824;
    const HORIZON: u128 = 30 * 86400;
    fn forecast(records: &[&Record]) -> String {
        let mut status = "insufficient_samples";
        let mut seconds = None;
        let mut span = 0;
        let mut consumed = 0;
        let mut rate = None;
        if let (Some(first), Some(last)) = (records.first(), records.last()) {
            if last.storage_available <= FLOOR {
                status = "reserve_floor_reached";
            } else if records.len() >= 3 {
                span = last.time.saturating_sub(first.time);
                let stable = records.iter().all(|r| {
                    r.storage_total == first.storage_total
                        && r.total == first.total
                        && r.cpus == first.cpus
                });
                let continuity = records.windows(2).all(|w| {
                    let a = w[0];
                    let b = w[1];
                    b.time > a.time
                        && b.uptime > a.uptime
                        && (b.time - a.time).abs_diff(b.uptime - a.uptime) <= 5
                });
                if !stable || !continuity {
                    status = "inconsistent_series";
                } else if span < 3600 || records.windows(2).any(|w| w[1].time - w[0].time < 60) {
                    status = "insufficient_duration";
                } else if records
                    .windows(2)
                    .any(|w| w[1].storage_available >= w[0].storage_available)
                {
                    status = "no_consistent_depletion";
                } else {
                    consumed = first.storage_available - last.storage_available;
                    // Use exact endpoint slope; floor the estimated seconds conservatively.
                    let estimate = u128::from(last.storage_available - FLOOR) * u128::from(span)
                        / u128::from(consumed);
                    rate = Some(u128::from(consumed) * 86400 / u128::from(span));
                    if estimate > HORIZON {
                        status = "beyond_horizon";
                    } else {
                        status = "conditional_estimate";
                        seconds = Some(estimate);
                    }
                }
            }
        }
        let num = |v: Option<u128>| v.map(|n| n.to_string()).unwrap_or_else(|| "null".into());
        format!(
            r#"{{"schema":1,"policy":"resourceiq-preview-v1","status":"{status}","samples":{},"span_seconds":{span},"observed_depletion_bytes":{consumed},"estimated_bytes_per_day":{},"reserve_floor_bytes":{FLOOR},"seconds_to_reserve_floor":{},"horizon_days":30,"same_host_verified":false,"clock_trusted":false,"conditional_model":true,"confidence_validated":false,"remediation_performed":false}}"#,
            records.len(),
            num(rate),
            num(seconds)
        )
    }

    fn id(s: &str) -> R<usize> {
        let n = s.parse::<usize>().map_err(|_| "invalid_history_id")?;
        if n == 0 || n > MAX || n.to_string() != s {
            return Err("invalid_history_id");
        }
        Ok(n)
    }
    pub fn execute(args: &[&str]) -> R<String> {
        let (action, path, extra) = match args {
            [a, p, rest @ ..] => (*a, *p, rest),
            _ => return Err("invalid_history_arguments"),
        };
        match (action, extra) {
            ("init" | "capture" | "list" | "verify" | "recover" | "forecast", []) => {}
            ("compare" | "drift", [a, b]) => {
                if id(a)? >= id(b)? {
                    return Err("invalid_history_order");
                }
            }
            _ => return Err("invalid_history_arguments"),
        }
        let q = PrivateDir::lock(Path::new(path))?;
        let p = q.path.join("history.v1");
        let stage = q.path.join("history.next");
        if action == "init" {
            if fs::read_dir(&q.path)
                .map_err(|_| "history_unavailable")?
                .next()
                .is_some()
            {
                return Err("history_directory_not_empty");
            }
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&p)
                .map_err(|_| "history_init_failed")?;
            f.write_all(HEADER.as_bytes())
                .and_then(|_| f.sync_all())
                .and_then(|_| q.dir.sync_all())
                .map_err(|_| "history_init_failed")?;
            return Ok(r#"{"schema":1,"initialized":true}"#.into());
        }
        q.check_file(&p)?;
        let mut entries = parse(
            &bounded_read(File::open(&p).map_err(|_| "history_unavailable")?)
                .map_err(|_| "invalid_history_data")?,
        )?;
        match action {
            "list" => Ok(format!(
                r#"{{"schema":1,"capacity":{MAX},"entries":[{}],"authenticated":false}}"#,
                entries
                    .iter()
                    .map(Entry::json)
                    .collect::<Vec<_>>()
                    .join(",")
            )),
            "verify" => Ok(format!(
                r#"{{"schema":1,"verified_records":{},"integrity_matches":true,"authenticated":false,"deletion_or_rollback_detected":false}}"#,
                entries.len()
            )),
            "compare" | "drift" => {
                let a = entries.get(id(extra[0])? - 1).ok_or("history_not_found")?;
                let b = entries.get(id(extra[1])? - 1).ok_or("history_not_found")?;
                Ok(if action == "drift" {
                    drift(&a.record, &b.record)
                } else {
                    compare(&a.record, &b.record)
                })
            }
            "forecast" => Ok(forecast(
                &entries.iter().map(|e| &e.record).collect::<Vec<_>>(),
            )),
            "recover" => {
                let removed = match fs::symlink_metadata(&stage) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                    Ok(_) => {
                        q.check_file(&stage)?;
                        fs::remove_file(&stage)
                            .and_then(|_| q.dir.sync_all())
                            .map_err(|_| "history_recovery_failed")?;
                        true
                    }
                    Err(_) => return Err("history_stage_unavailable"),
                };
                Ok(format!(
                    r#"{{"schema":1,"discarded_uncommitted_stage":{removed},"verified_records":{}}}"#,
                    entries.len()
                ))
            }
            "capture" => {
                if entries.len() == MAX {
                    return Err("history_capacity");
                }
                match fs::symlink_metadata(&stage) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    _ => return Err("history_stage_exists_or_unavailable"),
                }
                let record = Record::capture(entries.len() as u64 + 1)?;
                let digest = record.hash()?;
                let e = Entry { record, digest };
                let json = e.json();
                entries.push(e);
                let mut f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&stage)
                    .map_err(|_| "history_stage_exists_or_unavailable")?;
                f.write_all(encode(&entries).as_bytes())
                    .and_then(|_| f.sync_all())
                    .map_err(|_| "history_write_failed")?;
                fs::rename(&stage, &p).map_err(|_| "history_replace_failed")?;
                q.dir.sync_all().map_err(|_| "history_commit_uncertain")?;
                Ok(format!(r#"{{"schema":1,"persisted":true,"entry":{json}}}"#))
            }
            _ => Err("invalid_history_arguments"),
        }
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        fn record() -> Record {
            Record {
                id: 1,
                time: 10,
                uptime: 50,
                total: 100,
                available: 40,
                cpus: 2,
                storage_total: 1000,
                storage_available: 50,
                storage_percent: 95,
            }
        }
        #[test]
        fn roundtrip() {
            let r = record();
            let e = Entry {
                digest: r.hash().unwrap(),
                record: r.clone(),
            };
            let s = encode(&[e]);
            assert_eq!(parse(&s).unwrap()[0].record, r);
        }
        #[test]
        fn corrupt() {
            let r = record();
            let e = Entry {
                digest: r.hash().unwrap(),
                record: r,
            };
            let s = encode(&[e]);
            assert_eq!(
                parse(&s.replace("\t40\t", "\t41\t")).err(),
                Some("history_digest_mismatch")
            );
        }
        #[test]
        fn invalid() {
            for s in [
                "bad",
                "gc-server-history-v1\n1\t2\n",
                "gc-server-history-v1\n1\t2",
            ] {
                assert!(parse(s).is_err());
            }
        }
        #[test]
        fn comparison() {
            let a = record();
            let mut b = a.clone();
            b.id = 2;
            b.available = 20;
            b.uptime = 1;
            b.time = 9;
            let s = compare(&a, &b);
            assert!(s.contains("\"memory_available_kib_delta\":-20"));
            assert!(s.contains("\"uptime_decreased\":true"));
            assert!(s.contains("\"wall_clock_nonincreasing\":true"));
        }
        #[test]
        fn no_overflow() {
            assert_eq!(delta(u64::MAX, 0), -i128::from(u64::MAX));
        }
        fn series() -> [Record; 3] {
            let mut a = record();
            a.storage_total = 10 * FLOOR;
            a.storage_available = 4 * FLOOR;
            let mut b = a.clone();
            b.id = 2;
            b.time += 1800;
            b.uptime += 1800;
            b.storage_available -= FLOOR;
            let mut c = b.clone();
            c.id = 3;
            c.time += 1800;
            c.uptime += 1800;
            c.storage_available -= FLOOR;
            [a, b, c]
        }
        fn estimate(r: &[Record]) -> String {
            forecast(&r.iter().collect::<Vec<_>>())
        }
        #[test]
        fn drift_changes() {
            let a = record();
            let mut b = a.clone();
            b.id = 2;
            b.time += 10;
            b.uptime += 10;
            b.cpus = 4;
            let s = drift(&a, &b);
            assert!(s.contains("\"state\":\"resource_shape_changed\""));
            assert!(s.contains("\"configuration_drift_proven\":false"));
        }
        #[test]
        fn drift_discontinuity() {
            let a = record();
            let mut b = a.clone();
            b.time += 10;
            b.uptime = 1;
            assert!(drift(&a, &b).contains("continuity_uncertain"));
        }
        #[test]
        fn trend_known() {
            let s = estimate(&series());
            assert!(s.contains("\"status\":\"conditional_estimate\""));
            assert!(s.contains("\"seconds_to_reserve_floor\":1800"));
        }
        #[test]
        fn trend_short() {
            let mut r = series();
            r[1].time -= 1700;
            r[1].uptime -= 1700;
            r[2].time -= 1700;
            r[2].uptime -= 1700;
            assert!(estimate(&r).contains("insufficient_duration"));
        }
        #[test]
        fn trend_reboot() {
            let mut r = series();
            r[2].uptime = 0;
            assert!(estimate(&r).contains("inconsistent_series"));
        }
        #[test]
        fn trend_shape() {
            let mut r = series();
            r[2].storage_total += FLOOR;
            assert!(estimate(&r).contains("inconsistent_series"));
        }
        #[test]
        fn trend_recovery() {
            let mut r = series();
            r[2].storage_available = r[1].storage_available + 1;
            assert!(estimate(&r).contains("no_consistent_depletion"));
        }
        #[test]
        fn trend_missing() {
            assert!(estimate(&[]).contains("insufficient_samples"));
            assert!(estimate(&series()[..2]).contains("insufficient_samples"));
        }
        #[test]
        fn trend_floor() {
            let mut r = series();
            r[2].storage_available = FLOOR;
            assert!(estimate(&r).contains("reserve_floor_reached"));
        }
        #[test]
        fn trend_horizon() {
            let mut r = series();
            r[1].storage_available = r[0].storage_available - 1;
            r[2].storage_available = r[1].storage_available - 1;
            assert!(estimate(&r).contains("beyond_horizon"));
        }

        #[test]
        fn invalid_id() {
            for s in ["0", "33", "01", "../1"] {
                assert!(id(s).is_err());
            }
        }
    }
}
#[cfg(target_os = "linux")]
pub use linux::execute;
#[cfg(not(target_os = "linux"))]
pub fn execute(_: &[&str]) -> Result<String, &'static str> {
    Err("unsupported_platform")
}
