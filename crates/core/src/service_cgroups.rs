//! Kernel evidence for direct service-named cgroups, not systemd unit state.
#[cfg(any(target_os = "linux", test))]
fn events(s: &str) -> Option<(bool, bool)> {
    if !s.ends_with('\n') || s.len() > 4096 {
        return None;
    }
    let (mut populated, mut frozen) = (None, None);
    for l in s.lines() {
        let mut w = l.split_ascii_whitespace();
        let dest = match w.next()? {
            "populated" => &mut populated,
            "frozen" => &mut frozen,
            _ => return None,
        };
        let value = match w.next()? {
            "0" => false,
            "1" => true,
            _ => return None,
        };
        if w.next().is_some() || dest.replace(value).is_some() {
            return None;
        }
    }
    Some((populated?, frozen?))
}
#[cfg(target_os = "linux")]
mod linux {
    use super::events;
    use rustix::fs::{fstatfs, open, openat, Dir, Mode, OFlags};
    use std::{
        collections::{BTreeMap, BTreeSet},
        ffi::CString,
        fs::File,
        io::Read,
        os::unix::fs::MetadataExt,
    };
    const DIR: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);
    const READ: OFlags = OFlags::RDONLY
        .union(OFlags::NONBLOCK)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);
    const MAX: usize = 2048;
    fn cgroup(f: &File) -> Option<()> {
        (fstatfs(f).ok()?.f_type == 0x63677270).then_some(())
    }
    fn identity(f: &File) -> Option<(u64, u64)> {
        let m = f.metadata().ok()?;
        m.is_dir().then_some((m.dev(), m.ino()))
    }
    fn names(root: &File) -> Option<BTreeSet<CString>> {
        let mut names = BTreeSet::new();
        for (i, e) in Dir::read_from(root).ok()?.enumerate() {
            if i >= 8192 {
                return None;
            }
            let e = e.ok()?;
            let n = e.file_name();
            if n.to_bytes().ends_with(b".service")
                && (!names.insert(n.to_owned()) || names.len() > MAX)
            {
                return None;
            }
        }
        Some(names)
    }
    fn child(root: &File, n: &CString) -> Option<File> {
        let f = File::from(openat(root, n.as_c_str(), DIR, Mode::empty()).ok()?);
        cgroup(&f)?;
        Some(f)
    }
    pub fn inspect() -> Option<String> {
        let root = File::from(open("/sys/fs/cgroup", DIR, Mode::empty()).ok()?);
        cgroup(&root)?;
        let slice = File::from(openat(&root, "system.slice", DIR, Mode::empty()).ok()?);
        cgroup(&slice)?;
        let slice_id = identity(&slice)?;
        let initial = names(&slice)?;
        if initial.is_empty() {
            return None;
        }
        let (mut populated, mut frozen, mut both) = (0, 0, 0);
        let mut ids = BTreeMap::new();
        for n in &initial {
            let f = child(&slice, n)?;
            ids.insert(n, identity(&f)?);
            let event = File::from(openat(&f, "cgroup.events", READ, Mode::empty()).ok()?);
            cgroup(&event)?;
            if !event.metadata().ok()?.is_file() {
                return None;
            }
            let mut bytes = Vec::new();
            event.take(4097).read_to_end(&mut bytes).ok()?;
            let (p, z) = events(std::str::from_utf8(&bytes).ok()?)?;
            populated += usize::from(p);
            frozen += usize::from(z);
            both += usize::from(p && z);
        }
        if names(&slice)? != initial {
            return None;
        }
        for (n, id) in ids {
            if identity(&child(&slice, n)?)? != id {
                return None;
            }
        }
        let current_root = File::from(open("/sys/fs/cgroup", DIR, Mode::empty()).ok()?);
        cgroup(&current_root)?;
        if identity(&current_root)? != identity(&root)? {
            return None;
        }
        let current = File::from(openat(&current_root, "system.slice", DIR, Mode::empty()).ok()?);
        cgroup(&current)?;
        if identity(&current)? != slice_id {
            return None;
        }
        let total = initial.len();
        let empty = total - populated;
        Some(format!(
            r#"{{"schema":1,"scope":"visible_direct_system_slice_service_named_cgroups","state":"observed","cgroups":{total},"populated":{populated},"empty":{empty},"frozen":{frozen},"populated_and_frozen":{both},"membership_rechecked":true,"atomic_snapshot":false,"systemd_unit_state_assessed":false,"complete_host_visibility_verified":false,"identity_included":false,"external_command_used":false,"remediation_performed":false}}"#
        ))
    }
}
#[cfg(target_os = "linux")]
pub use linux::inspect;
#[cfg(not(target_os = "linux"))]
pub fn inspect() -> Option<String> {
    None
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn valid() {
        for (p, f) in [(false, false), (true, false), (false, true), (true, true)] {
            assert_eq!(
                events(&format!(
                    "populated {}\nfrozen {}\n",
                    u8::from(p),
                    u8::from(f)
                )),
                Some((p, f))
            );
        }
        assert_eq!(events("frozen 1\npopulated 0\n"), Some((false, true)));
    }
    #[test]
    fn invalid() {
        for s in [
            "",
            "populated 1\n",
            "populated 1\nfrozen 2\n",
            "populated 1\nfrozen 0",
            "populated 1\nfrozen 0\nfrozen 1\n",
            "populated 1\nfrozen 0\nfuture 1\n",
            "populated 1 x\nfrozen 0\n",
            "populated 01\nfrozen 0\n",
            "populated 1\n\nfrozen 0\n",
        ] {
            assert!(events(s).is_none());
        }
        assert!(events(&" ".repeat(4097)).is_none());
    }
}
