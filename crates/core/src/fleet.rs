//! Private local observation slots; not authenticated enrollment.
#[cfg(target_os = "linux")]
mod linux {
    use crate::{bounded_read, readiness::sha256, snapshot, tasks::PrivateDir};
    use std::{
        fs::{self, File, OpenOptions},
        io::Write,
        os::unix::fs::OpenOptionsExt,
        path::Path,
        time::{SystemTime, UNIX_EPOCH},
    };
    type R<T> = Result<T, &'static str>;
    const MAX: u64 = 16;
    const MAGIC: &str = "gc-server-fleet-v1\n";
    fn slot(s: &str) -> R<u64> {
        let n = s.parse::<u64>().map_err(|_| "invalid_fleet_slot")?;
        if n == 0 || n > MAX || n.to_string() != s {
            return Err("invalid_fleet_slot");
        }
        Ok(n)
    }
    fn read(q: &PrivateDir, name: &str) -> R<String> {
        let p = q.path.join(name);
        q.check_file(&p)?;
        bounded_read(File::open(p).map_err(|_| "fleet_unavailable")?)
            .map_err(|_| "invalid_fleet_data")
    }
    fn present(q: &PrivateDir, name: &str) -> R<bool> {
        match fs::symlink_metadata(q.path.join(name)) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(_) => Err("fleet_unavailable"),
        }
    }
    fn create(q: &PrivateDir, name: &str, s: &str) -> R<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(q.path.join(name))
            .map_err(|_| "fleet_target_exists_or_unavailable")?;
        f.write_all(s.as_bytes())
            .and_then(|_| f.sync_all())
            .and_then(|_| q.dir.sync_all())
            .map_err(|_| "fleet_commit_uncertain")
    }
    #[derive(Debug, PartialEq, Eq)]
    struct Record {
        slot: u64,
        time: u64,
        memory: u64,
        cpus: u64,
    }
    impl Record {
        fn payload(&self) -> String {
            format!(
                "{}\t{}\t{}\t{}\n",
                self.slot, self.time, self.memory, self.cpus
            )
        }
        fn digest(&self) -> R<String> {
            sha256(self.payload().as_bytes()).ok_or("fleet_hash_unavailable")
        }
        fn decode(s: &str, id: u64) -> R<Self> {
            let (digest, payload) = s.split_once('\n').ok_or("invalid_fleet_record")?;
            let nums = payload
                .strip_suffix('\n')
                .ok_or("invalid_fleet_record")?
                .split('\t')
                .map(|x| {
                    let n = x.parse::<u64>().map_err(|_| "invalid_fleet_record")?;
                    if n.to_string() != x {
                        return Err("invalid_fleet_record");
                    }
                    Ok(n)
                })
                .collect::<R<Vec<_>>>()?;
            let [slot, time, memory, cpus] = nums.as_slice() else {
                return Err("invalid_fleet_record");
            };
            let r = Self {
                slot: *slot,
                time: *time,
                memory: *memory,
                cpus: *cpus,
            };
            if r.slot != id || r.memory == 0 || r.cpus == 0 || r.payload() != payload {
                return Err("invalid_fleet_record");
            }
            if r.digest()? != digest {
                return Err("fleet_digest_mismatch");
            }
            Ok(r)
        }
        fn json(&self, retired: bool) -> R<String> {
            Ok(format!(
                r#"{{"slot":{},"captured_unix_seconds":{},"memory_total_kib":{},"available_parallelism":{},"state":"{}","sha256":"{}","identity_verified":false,"authenticated":false,"remote_authorized":false}}"#,
                self.slot,
                self.time,
                self.memory,
                self.cpus,
                if retired {
                    "retired_locally"
                } else {
                    "unverified_candidate"
                },
                self.digest()?
            ))
        }
    }
    fn entry(q: &PrivateDir, n: u64) -> R<Option<(Record, bool)>> {
        let name = format!("slot-{n}.v1");
        let retired = format!("slot-{n}.retired");
        if !present(q, &name)? {
            if present(q, &retired)? {
                return Err("orphan_fleet_retirement");
            }
            return Ok(None);
        }
        let r = Record::decode(&read(q, &name)?, n)?;
        let is_retired = present(q, &retired)?;
        if is_retired && read(q, &retired)? != format!("{}\n", r.digest()?) {
            return Err("fleet_retirement_mismatch");
        }
        Ok(Some((r, is_retired)))
    }
    pub fn execute(args: &[&str]) -> R<String> {
        let (action, path, extra) = match args {
            [a, p, rest @ ..] => (*a, *p, rest),
            _ => return Err("invalid_fleet_arguments"),
        };
        let n = match (action, extra) {
            ("init" | "list", []) => 0,
            ("stage", [s]) => slot(s)?,
            ("retire", [s, d]) => {
                if d.len() != 64
                    || !d
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return Err("invalid_fleet_digest");
                }
                slot(s)?
            }
            _ => return Err("invalid_fleet_arguments"),
        };
        let q = PrivateDir::lock(Path::new(path))?;
        if action == "init" {
            if fs::read_dir(&q.path)
                .map_err(|_| "fleet_unavailable")?
                .next()
                .is_some()
            {
                return Err("fleet_directory_not_empty");
            }
            create(&q, "fleet.v1", MAGIC)?;
            return Ok(r#"{"schema":1,"initialized":true}"#.into());
        }
        if read(&q, "fleet.v1")? != MAGIC {
            return Err("invalid_fleet_header");
        }
        if action == "list" {
            let mut rows = Vec::new();
            for i in 1..=MAX {
                if let Some((r, t)) = entry(&q, i)? {
                    rows.push(r.json(t)?);
                }
            }
            return Ok(format!(
                r#"{{"schema":1,"capacity":{MAX},"entries":[{}],"enrollment_supported":false,"remote_transport_supported":false}}"#,
                rows.join(",")
            ));
        }
        if action == "stage" {
            if entry(&q, n)?.is_some() {
                return Err("fleet_slot_used");
            }
            let s = snapshot().map_err(|_| "fleet_snapshot_unavailable")?;
            let time = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| "fleet_clock_unavailable")?
                .as_secs();
            let r = Record {
                slot: n,
                time,
                memory: s.memory_total_kib,
                cpus: s.parallelism as u64,
            };
            let data = format!("{}\n{}", r.digest()?, r.payload());
            create(&q, &format!("slot-{n}.v1"), &data)?;
            let (v, t) = entry(&q, n)?.ok_or("fleet_readback_failed")?;
            if v != r || t {
                return Err("fleet_readback_failed");
            }
            return v.json(false);
        }
        let (r, t) = entry(&q, n)?.ok_or("fleet_slot_missing")?;
        if t {
            return Err("fleet_slot_retired");
        }
        if r.digest()? != extra[1] {
            return Err("fleet_expected_digest_mismatch");
        }
        create(
            &q,
            &format!("slot-{n}.retired"),
            &format!("{}\n", r.digest()?),
        )?;
        let (v, t) = entry(&q, n)?.ok_or("fleet_readback_failed")?;
        if !t || v != r {
            return Err("fleet_readback_failed");
        }
        v.json(true)
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        fn record() -> Record {
            Record {
                slot: 1,
                time: 10,
                memory: 2048,
                cpus: 2,
            }
        }
        #[test]
        fn bounds() {
            for s in ["0", "17", "01", "../1"] {
                assert!(slot(s).is_err());
            }
            assert_eq!(slot("16"), Ok(16));
        }
        #[test]
        fn roundtrip() {
            let r = record();
            assert_eq!(
                Record::decode(&format!("{}\n{}", r.digest().unwrap(), r.payload()), 1),
                Ok(r)
            );
        }
        #[test]
        fn corruption() {
            let r = record();
            let s = format!("{}\n{}", r.digest().unwrap(), r.payload());
            assert_eq!(
                Record::decode(&s.replace("2048", "2049"), 1),
                Err("fleet_digest_mismatch")
            );
            assert!(Record::decode(&s, 2).is_err());
        }
    }
}
#[cfg(target_os = "linux")]
pub use linux::execute;
#[cfg(not(target_os = "linux"))]
pub fn execute(_: &[&str]) -> Result<String, &'static str> {
    Err("unsupported_platform")
}
