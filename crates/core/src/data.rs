//! Offline SQLite-copy header evidence only; no SQL or engine execution.
#[cfg(target_os = "linux")]
mod linux {
    use crate::tasks::PrivateDir;
    use std::{
        fs::{self, File},
        io::{Read, Seek, SeekFrom},
        os::unix::fs::MetadataExt,
        path::Path,
    };
    type R<T> = Result<T, &'static str>;
    fn classify(h: &[u8; 100], length: u64) -> R<(u64, u64, bool)> {
        if &h[..16] != b"SQLite format 3\0" {
            return Err("unsupported_database_header");
        }
        let raw = u16::from_be_bytes([h[16], h[17]]);
        let page = if raw == 1 { 65536 } else { u64::from(raw) };
        if !(512..=65536).contains(&page)
            || !page.is_power_of_two()
            || length < page
            || length % page != 0
            || page - u64::from(h[20]) < 480
            || h[21..24] != [64, 32, 32]
            || h[72..92].iter().any(|b| *b != 0)
        {
            return Err("invalid_database_header");
        }
        // Restrict to rollback-journal-format offline copies; no WAL replay support.
        if h[18] != 1 || h[19] != 1 {
            return Err("unsupported_database_format");
        }
        let field = |i: usize| u32::from_be_bytes([h[i], h[i + 1], h[i + 2], h[i + 3]]);
        let pages = length / page;
        let known = field(28) != 0 && field(24) == field(92);
        if known && u64::from(field(28)) != pages {
            return Err("database_size_mismatch");
        }
        Ok((page, pages, known))
    }
    fn sidecars(dir: &Path) -> R<()> {
        for name in [
            "database.sqlite-wal",
            "database.sqlite-shm",
            "database.sqlite-journal",
        ] {
            match fs::symlink_metadata(dir.join(name)) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Ok(_) => return Err("database_sidecar_present"),
                Err(_) => return Err("database_sidecar_unknown"),
            }
        }
        Ok(())
    }
    fn fingerprint(m: &fs::Metadata) -> (u64, u64, u64, i64, i64, i64, i64) {
        (
            m.dev(),
            m.ino(),
            m.len(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        )
    }
    pub fn inspect(dir: &str) -> R<String> {
        let q = PrivateDir::lock(Path::new(dir))?;
        let p = q.path.join("database.sqlite");
        q.check_file(&p)?;
        sidecars(&q.path)?;
        let mut f = File::open(&p).map_err(|_| "database_unavailable")?;
        let before = f.metadata().map_err(|_| "database_unavailable")?;
        let mut h = [0; 100];
        f.read_exact(&mut h)
            .map_err(|_| "database_header_unavailable")?;
        let (page, pages, known) = classify(&h, before.len())?;
        let mut again = [0; 100];
        f.seek(SeekFrom::Start(0))
            .and_then(|_| f.read_exact(&mut again))
            .map_err(|_| "database_header_unavailable")?;
        q.check_file(&p)?;
        sidecars(&q.path)?;
        let after = fs::symlink_metadata(&p).map_err(|_| "database_unavailable")?;
        if h != again
            || fingerprint(&before) != fingerprint(&after)
            || fingerprint(&before)
                != fingerprint(&f.metadata().map_err(|_| "database_unavailable")?)
        {
            return Err("database_changed_during_read");
        }
        Ok(format!(
            r#"{{"schema":1,"scope":"explicit_offline_sqlite_copy","state":"selected_header_checks_passed","page_size_bytes":{page},"file_pages":{pages},"header_page_count_valid":{known},"sidecars_observed":false,"database_contents_read":false,"integrity_check_performed":false,"query_health_verified":false,"backup_recovery_verified":false,"live_database_supported":false,"remediation_performed":false}}"#
        ))
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        fn sample() -> [u8; 100] {
            let mut h = [0; 100];
            h[..16].copy_from_slice(b"SQLite format 3\0");
            h[16..18].copy_from_slice(&4096u16.to_be_bytes());
            h[18..24].copy_from_slice(&[1, 1, 0, 64, 32, 32]);
            h[28..32].copy_from_slice(&1u32.to_be_bytes());
            h
        }
        #[test]
        fn valid() {
            assert_eq!(classify(&sample(), 4096), Ok((4096, 1, true)));
        }
        #[test]
        fn mismatch() {
            assert_eq!(classify(&sample(), 8192), Err("database_size_mismatch"));
        }
        #[test]
        fn wal() {
            let mut h = sample();
            h[18] = 2;
            assert_eq!(classify(&h, 4096), Err("unsupported_database_format"));
        }
        #[test]
        fn malformed() {
            let mut h = sample();
            h[16] = 0;
            h[17] = 3;
            assert!(classify(&h, 4096).is_err());
            assert!(classify(&sample(), 4097).is_err());
        }
        #[test]
        fn stale_size() {
            let mut h = sample();
            h[24] = 1;
            assert_eq!(classify(&h, 8192), Ok((4096, 2, false)));
        }
    }
}
#[cfg(target_os = "linux")]
pub use linux::inspect;
#[cfg(not(target_os = "linux"))]
pub fn inspect(_: &str) -> Result<String, &'static str> {
    Err("unsupported_platform")
}
