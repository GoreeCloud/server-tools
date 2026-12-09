//! Scoped Server Tools storage-policy baseline and recovery copy.
#[cfg(target_os = "linux")]
mod linux {
    use crate::{admin, bounded_read, readiness::sha256, tasks::PrivateDir};
    use std::{
        fs::{self, File, OpenOptions},
        io::Write,
        os::unix::fs::OpenOptionsExt,
        path::Path,
    };
    type R<T> = Result<T, &'static str>;
    const HEADER: &str = "gc-server-storage-policy-v1\n";
    const CHECKPOINT: &str = "gc-server-policy-checkpoint-v1\n";
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Policy {
        warning: u64,
        critical: u64,
    }
    fn integer(s: &str) -> R<u64> {
        let n = s.parse::<u64>().map_err(|_| "invalid_policy_threshold")?;
        if n.to_string() != s {
            return Err("invalid_policy_threshold");
        }
        Ok(n)
    }
    impl Policy {
        fn new(warning: u64, critical: u64) -> R<Self> {
            if warning == 0 || warning >= critical || critical > 100 {
                return Err("invalid_policy_threshold");
            }
            Ok(Self { warning, critical })
        }
        fn parse(s: &str) -> R<Self> {
            let tail = s.strip_prefix(HEADER).ok_or("invalid_policy_format")?;
            let mut lines = tail.split_terminator('\n');
            let w = lines
                .next()
                .and_then(|l| l.strip_prefix("warning_percent="))
                .ok_or("invalid_policy_format")?;
            let c = lines
                .next()
                .and_then(|l| l.strip_prefix("critical_percent="))
                .ok_or("invalid_policy_format")?;
            if lines.next().is_some() {
                return Err("invalid_policy_format");
            }
            let p = Self::new(integer(w)?, integer(c)?)?;
            if p.text() != s {
                return Err("invalid_policy_format");
            }
            Ok(p)
        }
        fn text(self) -> String {
            format!(
                "{HEADER}warning_percent={}\ncritical_percent={}\n",
                self.warning, self.critical
            )
        }
        fn digest(self) -> R<String> {
            sha256(self.text().as_bytes()).ok_or("policy_hash_unavailable")
        }
        fn state(self, percent: u64) -> &'static str {
            if percent >= self.critical {
                "critical"
            } else if percent >= self.warning {
                "warning"
            } else {
                "normal"
            }
        }
        fn json(self) -> R<String> {
            Ok(format!(
                r#"{{"warning_percent":{},"critical_percent":{},"sha256":"{}"}}"#,
                self.warning,
                self.critical,
                self.digest()?
            ))
        }
    }
    fn valid_digest(s: &str) -> bool {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }
    fn checkpoint(p: Policy) -> R<String> {
        Ok(format!("{CHECKPOINT}sha256={}\n{}", p.digest()?, p.text()))
    }
    fn verify_checkpoint(s: &str) -> R<Policy> {
        let (digest, body) = s
            .strip_prefix(CHECKPOINT)
            .and_then(|s| s.strip_prefix("sha256="))
            .and_then(|s| s.split_once('\n'))
            .ok_or("invalid_checkpoint_format")?;
        if !valid_digest(digest) {
            return Err("invalid_checkpoint_format");
        }
        let p = Policy::parse(body)?;
        if p.digest()? != digest {
            return Err("checkpoint_digest_mismatch");
        }
        Ok(p)
    }
    fn read(q: &PrivateDir, name: &str) -> R<String> {
        let path = q.path.join(name);
        q.check_file(&path)?;
        bounded_read(File::open(path).map_err(|_| "policy_unavailable")?)
            .map_err(|_| "invalid_policy_data")
    }
    fn create(q: &PrivateDir, name: &str, data: &str) -> R<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(q.path.join(name))
            .map_err(|_| "policy_target_exists_or_unavailable")?;
        f.write_all(data.as_bytes())
            .and_then(|_| f.sync_all())
            .and_then(|_| q.dir.sync_all())
            .map_err(|_| "policy_commit_uncertain")
    }
    fn checked_current(q: &PrivateDir) -> R<Policy> {
        Policy::parse(&read(q, "policy.v1")?)
    }
    fn checked_baseline(q: &PrivateDir) -> R<Policy> {
        verify_checkpoint(&read(q, "checkpoint.v1")?)
    }

    // Read-only re-verification of the exact supported recovery scope.
    pub fn recovery_verify(path: &str) -> R<String> {
        let q = PrivateDir::lock(Path::new(path))?;
        let baseline = checked_baseline(&q)?;
        let current = checked_current(&q)?;
        let copy = q.path.join("restored.policy");
        let state = match fs::symlink_metadata(&copy) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => "not_created",
            Ok(_) => {
                let restored = Policy::parse(&read(&q, "restored.policy")?)?;
                if restored != baseline {
                    return Err("restored_copy_mismatch");
                }
                "verified"
            }
            Err(_) => return Err("restored_copy_unavailable"),
        };
        Ok(format!(
            r#"{{"schema":1,"scope":"local_storage_policy_only","checkpoint_verified":true,"recovery_copy_state":"{state}","policy_drift_observed":{},"baseline_sha256":"{}","current_sha256":"{}","backup_integration_verified":false,"host_recovery_verified":false,"authenticated":false,"execution_authorized":false}}"#,
            baseline != current,
            baseline.digest()?,
            current.digest()?
        ))
    }

    pub fn execute(args: &[&str]) -> R<String> {
        let (action, path, extra) = match args {
            [a, p, rest @ ..] => (*a, *p, rest),
            _ => return Err("invalid_config_arguments"),
        };
        let mut replacement = None;
        match (action, extra) {
            (
                "init" | "inspect" | "checkpoint" | "diff" | "restore-copy" | "assess" | "recover",
                [],
            ) => {}
            ("set", [w, c, d]) => {
                replacement = Some(Policy::new(integer(w)?, integer(c)?)?);
                if !valid_digest(d) {
                    return Err("invalid_expected_digest");
                }
            }
            _ => return Err("invalid_config_arguments"),
        }
        let q = PrivateDir::lock(Path::new(path))?;
        match action {
            "init" => {
                if fs::read_dir(&q.path)
                    .map_err(|_| "policy_unavailable")?
                    .next()
                    .is_some()
                {
                    return Err("policy_directory_not_empty");
                }
                let p = Policy::new(85, 95)?;
                create(&q, "policy.v1", &p.text())?;
                Ok(format!(
                    r#"{{"schema":1,"initialized":true,"policy":{}}}"#,
                    p.json()?
                ))
            }
            "inspect" => Ok(format!(
                r#"{{"schema":1,"scope":"explicit_storage_policy","policy":{}}}"#,
                checked_current(&q)?.json()?
            )),
            "assess" => {
                let p = checked_current(&q)?;
                let (_, _, percent) = admin::storage()
                    .ok_or("storage_unavailable")?
                    .history_values();
                Ok(format!(
                    r#"{{"schema":1,"scope":"explicit_storage_policy","use_percent":{percent},"state":"{}","policy":{},"global_policy_changed":false,"remediation_performed":false}}"#,
                    p.state(percent),
                    p.json()?
                ))
            }
            "checkpoint" => {
                let p = checked_current(&q)?;
                let data = checkpoint(p)?;
                create(&q, "checkpoint.v1", &data)?;
                let verified = checked_baseline(&q)?;
                if verified != p {
                    return Err("checkpoint_readback_mismatch");
                }
                Ok(format!(
                    r#"{{"schema":1,"checkpoint_verified":true,"authenticated":false,"policy":{}}}"#,
                    p.json()?
                ))
            }
            "diff" => {
                let p = checked_current(&q)?;
                let b = checked_baseline(&q)?;
                Ok(format!(
                    r#"{{"schema":1,"state":"{}","warning_changed":{},"critical_changed":{},"baseline":{},"current":{},"authenticated":false,"host_configuration_changed":false}}"#,
                    if p == b {
                        "unchanged"
                    } else {
                        "policy_drift_observed"
                    },
                    p.warning != b.warning,
                    p.critical != b.critical,
                    b.json()?,
                    p.json()?
                ))
            }
            "set" => {
                let current = checked_current(&q)?;
                let p = replacement.ok_or("invalid_config_arguments")?;
                if current.digest()? != extra[2] {
                    return Err("policy_expected_digest_mismatch");
                }
                create(&q, "policy.next", &p.text())?;
                fs::rename(q.path.join("policy.next"), q.path.join("policy.v1"))
                    .map_err(|_| "policy_replace_failed")?;
                q.dir.sync_all().map_err(|_| "policy_commit_uncertain")?;
                if checked_current(&q)? != p {
                    return Err("policy_readback_mismatch");
                }
                Ok(format!(
                    r#"{{"schema":1,"updated":true,"policy":{},"global_policy_changed":false}}"#,
                    p.json()?
                ))
            }
            "recover" => {
                checked_current(&q)?;
                let stage = q.path.join("policy.next");
                let removed = match fs::symlink_metadata(&stage) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                    Ok(_) => {
                        q.check_file(&stage)?;
                        fs::remove_file(stage)
                            .and_then(|_| q.dir.sync_all())
                            .map_err(|_| "policy_recovery_failed")?;
                        true
                    }
                    Err(_) => return Err("policy_stage_unavailable"),
                };
                Ok(format!(
                    r#"{{"schema":1,"discarded_uncommitted_stage":{removed}}}"#
                ))
            }
            "restore-copy" => {
                let b = checked_baseline(&q)?;
                create(&q, "restored.policy", &b.text())?;
                let recovered = Policy::parse(&read(&q, "restored.policy")?)?;
                if recovered != b || recovered.digest()? != b.digest()? {
                    return Err("restored_copy_mismatch");
                }
                Ok(format!(
                    r#"{{"schema":1,"restored_copy_verified":true,"live_policy_overwritten":false,"authenticated":false,"policy":{}}}"#,
                    b.json()?
                ))
            }
            _ => Err("invalid_config_arguments"),
        }
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn policy_roundtrip() {
            let p = Policy::new(85, 95).unwrap();
            assert_eq!(Policy::parse(&p.text()), Ok(p));
        }
        #[test]
        fn bounds() {
            for (w, c) in [(0, 95), (90, 90), (95, 90), (99, 101)] {
                assert!(Policy::new(w, c).is_err());
            }
        }
        #[test]
        fn malformed() {
            for s in [
                "",
                "gc-server-storage-policy-v1\nwarning_percent=085\ncritical_percent=95\n",
                "gc-server-storage-policy-v1\nwarning_percent=85\ncritical_percent=95\nextra=1\n",
                "gc-server-storage-policy-v1\nwarning_percent=85\ncritical_percent=95",
            ] {
                assert!(Policy::parse(s).is_err());
            }
        }
        #[test]
        fn boundary() {
            let p = Policy::new(85, 95).unwrap();
            assert_eq!(p.state(84), "normal");
            assert_eq!(p.state(85), "warning");
            assert_eq!(p.state(95), "critical");
        }
        #[test]
        fn checkpoint_roundtrip() {
            let p = Policy::new(85, 95).unwrap();
            assert_eq!(verify_checkpoint(&checkpoint(p).unwrap()), Ok(p));
        }
        #[test]
        fn changed_checkpoint() {
            let p = Policy::new(85, 95).unwrap();
            assert_eq!(
                verify_checkpoint(
                    &checkpoint(p)
                        .unwrap()
                        .replace("warning_percent=85", "warning_percent=84")
                ),
                Err("checkpoint_digest_mismatch")
            );
        }
        #[test]
        fn deny_invalid_before_open() {
            assert_eq!(
                execute(&["set", "/", "95", "85", "x"]),
                Err("invalid_policy_threshold")
            );
            assert_eq!(
                execute(&["set", "/", "80", "90", "x"]),
                Err("invalid_expected_digest")
            );
            assert_eq!(
                execute(&["restore-copy", "/", "extra"]),
                Err("invalid_config_arguments")
            );
        }
    }
}
#[cfg(target_os = "linux")]
pub use linux::{execute, recovery_verify};
#[cfg(not(target_os = "linux"))]
pub fn recovery_verify(_: &str) -> Result<String, &'static str> {
    Err("unsupported_platform")
}
#[cfg(not(target_os = "linux"))]
pub fn execute(_: &[&str]) -> Result<String, &'static str> {
    Err("unsupported_platform")
}
