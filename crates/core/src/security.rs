//! Read-only, privacy-minimized checks of selected Linux kernel controls.
use std::io::Read;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResultState {
    Meets,
    Below,
    Unknown,
}
#[derive(Clone, Copy)]
struct Control {
    id: &'static str,
    path: &'static str,
    max: u8,
    min: u8,
}
const CONTROLS: [Control; 5] = [
    Control {
        id: "address_space_randomization",
        path: "/proc/sys/kernel/randomize_va_space",
        max: 2,
        min: 2,
    },
    Control {
        id: "kernel_pointer_restriction",
        path: "/proc/sys/kernel/kptr_restrict",
        max: 2,
        min: 1,
    },
    Control {
        id: "kernel_log_restriction",
        path: "/proc/sys/kernel/dmesg_restrict",
        max: 1,
        min: 1,
    },
    Control {
        id: "hardlink_protection",
        path: "/proc/sys/fs/protected_hardlinks",
        max: 1,
        min: 1,
    },
    Control {
        id: "symlink_protection",
        path: "/proc/sys/fs/protected_symlinks",
        max: 1,
        min: 1,
    },
];
fn classify(c: Control, data: &[u8]) -> ResultState {
    // The fixed procfs controls emit a single canonical digit and newline.
    if data.len() != 2 || data[1] != b'\n' || !data[0].is_ascii_digit() {
        return ResultState::Unknown;
    }
    let n = data[0] - b'0';
    if n > c.max {
        ResultState::Unknown
    } else if n < c.min {
        ResultState::Below
    } else {
        ResultState::Meets
    }
}
fn read(c: Control) -> ResultState {
    if !cfg!(target_os = "linux") {
        return ResultState::Unknown;
    }
    let mut b = Vec::new();
    match std::fs::File::open(c.path).and_then(|f| f.take(33).read_to_end(&mut b)) {
        Ok(_) => classify(c, &b),
        Err(_) => ResultState::Unknown,
    }
}
fn report(states: [ResultState; 5]) -> String {
    let meets = states.iter().filter(|&&s| s == ResultState::Meets).count();
    let below = states.iter().filter(|&&s| s == ResultState::Below).count();
    let unknown = states.len() - meets - below;
    let state = if below > 0 {
        "review_required"
    } else if unknown > 0 {
        "insufficient_evidence"
    } else {
        "selected_controls_meet_baseline"
    };
    let checks = CONTROLS
        .iter()
        .zip(states)
        .map(|(c, s)| {
            let status = match s {
                ResultState::Meets => "meets_baseline",
                ResultState::Below => "below_baseline",
                ResultState::Unknown => "unknown",
            };
            format!(r#"{{"id":"{}","state":"{status}"}}"#, c.id)
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(
        r#"{{"schema":1,"policy":"secureops-preview-v1","scope":"selected_local_kernel_controls","state":"{state}","controls_expected":5,"meets_baseline":{meets},"below_baseline":{below},"unknown":{unknown},"controls":[{checks}],"raw_values_included":false,"atomic_snapshot":false,"vulnerability_scan_performed":false,"compromise_assessed":false,"wardveil_qualified":false,"remediation_performed":false}}"#
    )
}
pub fn audit() -> String {
    report(CONTROLS.map(read))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn aslr_policy() {
        let c = CONTROLS[0];
        assert_eq!(classify(c, b"0\n"), ResultState::Below);
        assert_eq!(classify(c, b"1\n"), ResultState::Below);
        assert_eq!(classify(c, b"2\n"), ResultState::Meets);
    }
    #[test]
    fn pointer_policy() {
        let c = CONTROLS[1];
        assert_eq!(classify(c, b"0\n"), ResultState::Below);
        assert_eq!(classify(c, b"1\n"), ResultState::Meets);
        assert_eq!(classify(c, b"2\n"), ResultState::Meets);
    }
    #[test]
    fn binary_controls() {
        for c in CONTROLS[2..].iter().copied() {
            assert_eq!(classify(c, b"0\n"), ResultState::Below);
            assert_eq!(classify(c, b"1\n"), ResultState::Meets);
            assert_eq!(classify(c, b"2\n"), ResultState::Unknown);
        }
    }
    #[test]
    fn malformed() {
        for b in [
            b"".as_slice(),
            b"01\n",
            b"1",
            b"1\n1\n",
            b" 1\n",
            b"-1\n",
            b"9\n",
            b"\xff\n",
        ] {
            assert_eq!(classify(CONTROLS[0], b), ResultState::Unknown);
        }
    }
    #[test]
    fn unknown_not_pass() {
        assert!(report([ResultState::Unknown; 5]).contains("\"state\":\"insufficient_evidence\""));
    }
    #[test]
    fn below_precedence() {
        assert!(report([
            ResultState::Below,
            ResultState::Unknown,
            ResultState::Meets,
            ResultState::Meets,
            ResultState::Meets
        ])
        .contains("\"state\":\"review_required\""));
    }
    #[test]
    fn scoped_pass() {
        let s = report([ResultState::Meets; 5]);
        assert!(s.contains("\"state\":\"selected_controls_meet_baseline\""));
        assert!(s.contains("\"compromise_assessed\":false"));
        assert!(s.contains("\"raw_values_included\":false"));
    }
}
