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
}
