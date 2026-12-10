//! Offline package database state, not package candidates or update execution.
use crate::admin::{fixed_command, Adapter};
#[derive(Debug, Default, PartialEq, Eq)]
struct Counts {
    installed: u64,
    residual: u64,
    not_installed: u64,
    transitional: u64,
    reinstall_required: u64,
    held: u64,
    total: u64,
}
fn parse(s: &str) -> Option<Counts> {
    if !s.ends_with('\n') {
        return None;
    }
    let mut c = Counts::default();
    for l in s.split_terminator('\n') {
        let b = l.as_bytes();
        if b.len() != 3
            || !b"uihrp".contains(&b[0])
            || !b"ncHUFWti".contains(&b[1])
            || !b" R".contains(&b[2])
            || c.total == 16384
        {
            return None;
        }
        c.total += 1;
        match b[1] {
            b'i' => c.installed += 1,
            b'c' => c.residual += 1,
            b'n' => c.not_installed += 1,
            _ => c.transitional += 1,
        }
        if b[2] == b'R' {
            c.reinstall_required += 1;
        }
        if b[0] == b'h' {
            c.held += 1;
        }
    }
    if c.total == 0 {
        return None;
    }
    Some(c)
}
impl Counts {
    fn json(&self) -> String {
        let state = if self.transitional > 0 || self.reinstall_required > 0 {
            "review_required"
        } else {
            "no_partial_package_states_observed"
        };
        format!(
            r#"{{"schema":1,"scope":"local_dpkg_status_database","state":"{state}","records":{},"installed":{},"residual_config":{},"not_installed":{},"transitional":{},"reinstall_required":{},"held_selections":{},"package_identity_included":false,"repository_metadata_refreshed":false,"update_candidates_assessed":false,"security_updates_assessed":false,"dependency_health_verified":false,"execution_authorized":false,"packages_modified":false}}"#,
            self.total,
            self.installed,
            self.residual,
            self.not_installed,
            self.transitional,
            self.reinstall_required,
            self.held
        )
    }
}
pub fn inspect() -> Option<String> {
    Some(parse(&fixed_command(Adapter::PackageStates)?)?.json())
}

const MAX_BYTES: usize = 16 * 1024 * 1024;
fn status_abbrev(s: &str) -> Option<[u8; 3]> {
    let mut t = s.split_ascii_whitespace();
    let want = match t.next()? {
        "unknown" => b'u',
        "install" => b'i',
        "hold" => b'h',
        "deinstall" => b'r',
        "purge" => b'p',
        _ => return None,
    };
    let error = match t.next()? {
        "ok" => b' ',
        "reinstreq" => b'R',
        _ => return None,
    };
    let state = match t.next()? {
        "not-installed" => b'n',
        "config-files" => b'c',
        "half-installed" => b'H',
        "unpacked" => b'U',
        "half-configured" => b'F',
        "triggers-awaited" => b'W',
        "triggers-pending" => b't',
        "installed" => b'i',
        _ => return None,
    };
    if t.next().is_some() {
        return None;
    }
    Some([want, state, error])
}
fn parse_database(s: &str) -> Option<Counts> {
    if s.len() > MAX_BYTES
        || !s.ends_with("\n\n")
        || s.bytes()
            .any(|b| b.is_ascii_control() && !matches!(b, b'\n' | b'\t'))
    {
        return None;
    }
    let mut identities = std::collections::BTreeSet::new();
    let mut abbrev = String::new();
    for stanza in s.split("\n\n").filter(|x| !x.is_empty()) {
        let mut fields = std::collections::BTreeSet::new();
        let (mut package, mut arch, mut status) = (None, None, None);
        let mut previous = None;
        for line in stanza.split('\n') {
            if line.len() > 65536 {
                return None;
            }
            if line.starts_with([' ', '\t']) {
                if matches!(previous, None | Some("package" | "architecture" | "status")) {
                    return None;
                }
                continue;
            }
            let (k, v) = line.split_once(':')?;
            if k.is_empty()
                || k.len() > 128
                || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return None;
            }
            let key = k.to_ascii_lowercase();
            if !fields.insert(key.clone()) || fields.len() > 256 {
                return None;
            }
            let value = v.trim_matches([' ', '\t']);
            match key.as_str() {
                "package" => {
                    if value.len() < 2
                        || value.len() > 255
                        || !value.as_bytes()[0].is_ascii_alphanumeric()
                        || !value.bytes().all(|b| {
                            b.is_ascii_lowercase() || b.is_ascii_digit() || b"+.-".contains(&b)
                        })
                    {
                        return None;
                    }
                    package = Some(value);
                    previous = Some("package");
                }
                "architecture" => {
                    if value.is_empty()
                        || value.len() > 64
                        || !value
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                    {
                        return None;
                    }
                    arch = Some(value);
                    previous = Some("architecture");
                }
                "status" => {
                    status = Some(status_abbrev(value)?);
                    previous = Some("status");
                }
                _ => previous = Some("other"),
            }
        }
        if !identities.insert((package?, arch?)) || identities.len() > 16384 {
            return None;
        }
        let a = status?;
        abbrev.push_str(std::str::from_utf8(&a).ok()?);
        abbrev.push('\n');
    }
    parse(&abbrev)
}
#[cfg(target_os = "linux")]
fn native_counts() -> Option<Counts> {
    use rustix::fs::{open, openat, Dir, Mode, OFlags};
    use std::{
        fs::{File, Metadata},
        io::Read,
        os::unix::fs::MetadataExt,
    };
    fn safe(m: &Metadata, dir: bool) -> bool {
        m.uid() == 0
            && m.mode() & 0o022 == 0
            && if dir {
                m.is_dir()
            } else {
                m.is_file() && m.nlink() == 1 && m.len() <= MAX_BYTES as u64
            }
    }
    fn same(a: &Metadata, b: &Metadata) -> bool {
        (
            a.dev(),
            a.ino(),
            a.mode(),
            a.uid(),
            a.nlink(),
            a.len(),
            a.mtime(),
            a.mtime_nsec(),
            a.ctime(),
            a.ctime_nsec(),
        ) == (
            b.dev(),
            b.ino(),
            b.mode(),
            b.uid(),
            b.nlink(),
            b.len(),
            b.mtime(),
            b.mtime_nsec(),
            b.ctime(),
            b.ctime_nsec(),
        )
    }
    fn empty(d: &File) -> Option<bool> {
        for e in Dir::read_from(d).ok()? {
            if !matches!(e.ok()?.file_name().to_bytes(), b"." | b"..") {
                return Some(false);
            }
        }
        Some(true)
    }
    let df = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let ff = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let root = File::from(open("/var/lib/dpkg", df, Mode::empty()).ok()?);
    let root_before = root.metadata().ok()?;
    if !safe(&root_before, true) {
        return None;
    }
    let updates = File::from(openat(&root, "updates", df, Mode::empty()).ok()?);
    let updates_before = updates.metadata().ok()?;
    if !safe(&updates_before, true) || !empty(&updates)? {
        return None;
    }
    let mut status = File::from(openat(&root, "status", ff, Mode::empty()).ok()?);
    let before = status.metadata().ok()?;
    if !safe(&before, false) {
        return None;
    }
    let mut data = Vec::new();
    (&mut status)
        .take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut data)
        .ok()?;
    if data.len() as u64 != before.len() {
        return None;
    }
    let counts = parse_database(std::str::from_utf8(&data).ok()?)?;
    if !same(&before, &status.metadata().ok()?)
        || !empty(&updates)?
        || !same(&updates_before, &updates.metadata().ok()?)
    {
        return None;
    }
    let current = File::from(openat(&root, "status", ff, Mode::empty()).ok()?);
    let current_updates = File::from(openat(&root, "updates", df, Mode::empty()).ok()?);
    let current_root = File::from(open("/var/lib/dpkg", df, Mode::empty()).ok()?);
    if !same(&before, &current.metadata().ok()?)
        || !same(&updates_before, &current_updates.metadata().ok()?)
        || !same(&root_before, &current_root.metadata().ok()?)
    {
        return None;
    }
    Some(counts)
}
pub fn native() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let s = native_counts()?.json();
        Some(format!(
            r#"{},"source":"committed_dpkg_status_file","external_command_used":false,"pending_updates_directory_empty_observed":true,"atomic_snapshot":false,"package_lock_acquired":false}}"#,
            s.strip_suffix('}')?
        ))
    }
    #[cfg(not(target_os = "linux"))]
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn counts() {
        let c = parse("ii \nrc \nun \nhi \niU \niFR\n").unwrap();
        assert_eq!(c.total, 6);
        assert_eq!(c.installed, 2);
        assert_eq!(c.residual, 1);
        assert_eq!(c.not_installed, 1);
        assert_eq!(c.transitional, 2);
        assert_eq!(c.held, 1);
        assert_eq!(c.reinstall_required, 1);
        assert!(c.json().contains("review_required"));
    }
    #[test]
    fn clean_scoped() {
        assert!(parse("ii \nrc \n")
            .unwrap()
            .json()
            .contains("no_partial_package_states_observed"));
    }
    #[test]
    fn rejects() {
        for s in [
            "",
            "ii ",
            "ii \n\n",
            "ii X\n",
            "xi \n",
            "iZ \n",
            "ii X\n",
            "iiT\n",
            "ii \nprivate-name\n",
        ] {
            assert!(parse(s).is_none());
        }
    }
    #[test]
    fn cap() {
        assert!(parse(&"ii \n".repeat(16385)).is_none());
        assert_eq!(parse(&"ii \n".repeat(16384)).unwrap().total, 16384);
    }
    #[test]
    fn native_states_and_continuations() {
        let a="Package: aa\nArchitecture: amd64\nStatus: hold ok installed\nDescription: private text\n Status: install reinstreq half-installed\n\n";
        let b = "package: aa\narchitecture: arm64\nstatus: deinstall reinstreq config-files\n\n";
        let c = parse_database(&format!("{a}{b}")).unwrap();
        assert_eq!(c, parse("hi \nrcR\n").unwrap());
        for state in [
            "not-installed",
            "config-files",
            "half-installed",
            "unpacked",
            "half-configured",
            "triggers-awaited",
            "triggers-pending",
            "installed",
        ] {
            assert!(status_abbrev(&format!("install ok {state}")).is_some());
        }
    }
    #[test]
    fn native_rejects_ambiguous() {
        let a = "Package: aa\nArchitecture: amd64\nStatus: install ok installed\n\n";
        for b in [
            a.trim_end().to_owned(),
            a.replace("Architecture: amd64\n", ""),
            a.replace("Status: install ok installed", "Status: install ok future"),
            a.replace(
                "Status: install ok installed",
                "Status: install ok installed\nstatus: install ok installed",
            ),
            a.replace(
                "Status: install ok installed",
                "Status: install ok installed\n continuation",
            ),
            format!("{a}{a}"),
            a.replace("Package: aa", "Package: secret/name"),
            a.replace("Package: aa", "Package: aa\0"),
        ] {
            assert!(parse_database(&b).is_none());
        }
        assert!(parse_database("").is_none());
    }
    #[test]
    fn native_bounds() {
        let mut s = String::new();
        for i in 0..16385 {
            s.push_str(&format!(
                "Package: p{i}\nArchitecture: all\nStatus: install ok installed\n\n"
            ));
        }
        assert!(parse_database(&s).is_none());
        assert!(parse_database(&"x".repeat(MAX_BYTES + 1)).is_none());
    }
}
