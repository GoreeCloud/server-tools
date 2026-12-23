//! ServiceFlow failed-unit and timer evidence from fixed service-manager queries.
//!
//! Unlike the anonymous counters in `admin`, these reports name units, because a
//! person cannot act on a bare count. Output is local; nothing is changed.
use crate::admin::{manager_query, Manager, Query};
use std::collections::BTreeMap;

const MAX_UNITS: usize = 2048;
const MAX_LISTED: usize = 64;
/// Timers may fire up to their accuracy window late; five minutes covers the default.
const LATE_SECONDS: u64 = 300;
const LONG_RUN_SECONDS: u64 = 86_400;
const MANAGERS: [Manager; 2] = [Manager::System, Manager::User];

type Block<'a> = BTreeMap<&'a str, &'a str>;

fn blocks(text: &str) -> Option<Vec<Block<'_>>> {
    let mut all = Vec::new();
    let mut current = Block::new();
    for line in text.lines().chain(std::iter::once("")) {
        if line.is_empty() {
            if !current.is_empty() {
                all.push(std::mem::take(&mut current));
                if all.len() > MAX_UNITS {
                    return None;
                }
            }
            continue;
        }
        let (key, value) = line.split_once('=')?;
        if current.insert(key, value).is_some() {
            return None;
        }
    }
    Some(all)
}

fn unit_name(value: &str) -> Option<&str> {
    let ok = |b: u8| b.is_ascii_alphanumeric() || b":_.\\@-".contains(&b);
    (!value.is_empty() && value.len() <= 255 && value.contains('.') && value.bytes().all(ok))
        .then_some(value)
}

fn word(value: &str) -> Option<&str> {
    let ok = |b: u8| b.is_ascii_lowercase() || b == b'-';
    (!value.is_empty() && value.len() <= 40 && value.bytes().all(ok)).then_some(value)
}

/// Unit names may contain systemd's `\x2d` escapes; no other character needs quoting.
fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('\\', "\\\\"))
}

fn number(value: Option<u64>) -> String {
    value.map_or_else(|| "null".into(), |v| v.to_string())
}

fn digits(text: &str, width: usize) -> Option<u64> {
    (text.len() == width && text.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

/// `Wed 2026-12-23 16:35:08 UTC`, the format systemd prints with `TZ=UTC`.
fn timestamp(text: &str) -> Option<u64> {
    let mut words = text.split_ascii_whitespace();
    let (_, date, time, zone) = (words.next()?, words.next()?, words.next()?, words.next()?);
    if zone != "UTC" || words.next().is_some() {
        return None;
    }
    let mut d = date.split('-');
    let (y, m, day) = (
        digits(d.next()?, 4)?,
        digits(d.next()?, 2)?,
        digits(d.next()?, 2)?,
    );
    let mut t = time.split(':');
    let (h, min, s) = (
        digits(t.next()?, 2)?,
        digits(t.next()?, 2)?,
        digits(t.next()?, 2)?,
    );
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let february = if leap { 29 } else { 28 };
    let lengths = [31, february, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if d.next().is_some()
        || t.next().is_some()
        || y < 1970
        || !(1..=12).contains(&m)
        || day == 0
        || day > lengths[m as usize - 1]
        || h > 23
        || min > 59
        || s > 60
    {
        return None;
    }
    let before = y - 1;
    let leaps = |n: u64| n / 4 - n / 100 + n / 400;
    let days = (y - 1970) * 365 + leaps(before) - leaps(1969)
        + lengths[..m as usize - 1].iter().sum::<u64>()
        + day
        - 1;
    Some(days * 86_400 + h * 3600 + min * 60 + s)
}

/// `9h 11min 140.928ms`, a systemd time span, in microseconds.
fn span(text: &str) -> Option<u64> {
    let mut total = 0u64;
    let mut any = false;
    for part in text.split_ascii_whitespace() {
        let split = part.find(|c: char| c.is_ascii_alphabetic())?;
        let (value, unit) = part.split_at(split);
        let scale: u64 = match unit {
            "y" => 31_557_600_000_000,
            "month" => 2_629_800_000_000,
            "w" => 604_800_000_000,
            "d" => 86_400_000_000,
            "h" => 3_600_000_000,
            "min" => 60_000_000,
            "s" => 1_000_000,
            "ms" => 1_000,
            "us" => 1,
            _ => return None,
        };
        let (whole, fraction) = value.split_once('.').unwrap_or((value, "0"));
        if whole.is_empty() || whole.len() > 9 || fraction.is_empty() || fraction.len() > 6 {
            return None;
        }
        let whole = digits(whole, whole.len())?;
        let part = digits(fraction, fraction.len())? * scale / 10u64.pow(fraction.len() as u32);
        total = total.checked_add(whole.checked_mul(scale)?.checked_add(part)?)?;
        any = true;
    }
    any.then_some(total)
}

#[derive(Debug, PartialEq, Eq)]
struct Failed {
    unit: String,
    result: String,
    exit_status: Option<u64>,
    since: Option<u64>,
}

#[derive(Debug, PartialEq, Eq)]
struct Failures {
    units: Vec<Failed>,
    count_matched: bool,
}

fn failures_parse(manager: &str, listed: &str) -> Option<Failures> {
    // The manager's own count proves that an empty list is a real answer.
    let summary = blocks(manager)?;
    let [summary] = summary.as_slice() else {
        return None;
    };
    let count: usize = summary.get("NFailedUnits")?.parse().ok()?;
    let mut units = Vec::new();
    for b in blocks(listed)? {
        if *b.get("ActiveState")? != "failed" {
            return None;
        }
        units.push(Failed {
            unit: unit_name(b.get("Id")?)?.into(),
            result: b.get("Result").map_or(Some("unknown"), |r| word(r))?.into(),
            exit_status: match b.get("ExecMainStatus") {
                Some(v) => Some(v.parse::<u8>().ok()?.into()),
                None => None,
            },
            since: b.get("StateChangeTimestamp").and_then(|t| timestamp(t)),
        });
    }
    units.sort_by(|a, b| a.unit.cmp(&b.unit));
    if units.windows(2).any(|w| w[0].unit == w[1].unit) {
        return None;
    }
    Some(Failures {
        count_matched: count == units.len(),
        units,
    })
}

fn failures_for(manager: Manager) -> Option<Failures> {
    failures_parse(
        &manager_query(manager, Query::Summary)?,
        &manager_query(manager, Query::Failed)?,
    )
}

fn failures_json(found: &[(Manager, Option<Failures>)]) -> Option<String> {
    if found.iter().all(|(_, f)| f.is_none()) {
        return None;
    }
    let complete = found
        .iter()
        .all(|(_, f)| f.as_ref().is_some_and(|f| f.count_matched));
    let any = found
        .iter()
        .flat_map(|(_, f)| f)
        .any(|f| !f.units.is_empty());
    let rows: Vec<String> = found
        .iter()
        .map(|(manager, f)| match f {
            None => format!(
                r#"{{"manager":"{}","status":"unavailable"}}"#,
                manager.name()
            ),
            Some(f) => {
                let units: Vec<String> = f
                    .units
                    .iter()
                    .take(MAX_LISTED)
                    .map(|u| {
                        format!(
                            r#"{{"unit":{},"result":"{}","exit_status":{},"since_unix_seconds":{}}}"#,
                            quoted(&u.unit),
                            u.result,
                            number(u.exit_status),
                            number(u.since)
                        )
                    })
                    .collect();
                format!(
                    r#"{{"manager":"{}","status":"observed","failed":{},"count_matched":{},"units":[{}],"units_omitted":{}}}"#,
                    manager.name(),
                    f.units.len(),
                    f.count_matched,
                    units.join(","),
                    f.units.len().saturating_sub(MAX_LISTED)
                )
            }
        })
        .collect();
    Some(format!(
        r#"{{"schema":1,"scope":"local_service_managers","state":"{}","coverage":"{}","managers":[{}],"identity_included":true,"remediation_performed":false}}"#,
        if any {
            "failed_units_present"
        } else {
            "no_failed_units_observed"
        },
        if complete { "complete" } else { "partial" },
        rows.join(",")
    ))
}

pub fn failures() -> Option<String> {
    failures_json(&MANAGERS.map(|m| (m, failures_for(m))))
}

/// Failed units across reachable managers, and whether every manager answered.
pub(crate) fn failed_count() -> Option<(usize, bool)> {
    let found = MANAGERS.map(failures_for);
    if found.iter().all(Option::is_none) {
        return None;
    }
    let count = found.iter().flatten().map(|f| f.units.len()).sum();
    Some((count, found.iter().all(Option::is_some)))
}

#[derive(Clone, Copy)]
pub(crate) struct Clocks {
    wall_seconds: u64,
    monotonic_us: u64,
}

fn clocks() -> Option<Clocks> {
    #[cfg(target_os = "linux")]
    {
        // systemd schedules intervals on this clock, which stops during suspend.
        let t = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
        Some(Clocks {
            wall_seconds: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()?
                .as_secs(),
            monotonic_us: u64::try_from(t.tv_sec)
                .ok()?
                .checked_mul(1_000_000)?
                .checked_add(u64::try_from(t.tv_nsec).ok()? / 1000)?,
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Flagged {
    timer: String,
    unit: String,
    issues: Vec<&'static str>,
    last: Option<u64>,
    next: Option<u64>,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Timers {
    active: usize,
    stopped: usize,
    finished: usize,
    not_yet_run: usize,
    result_unknown: usize,
    flagged: Vec<Flagged>,
}

fn unset(value: &str) -> bool {
    matches!(value, "" | "0" | "infinity" | "n/a")
}

fn timers_parse(timers: &str, services: &str, now: Clocks) -> Option<Timers> {
    let mut results = BTreeMap::new();
    for b in blocks(services)? {
        let state = (*b.get("ActiveState")?, *b.get("Result")?);
        if results.insert(unit_name(b.get("Id")?)?, state).is_some() {
            return None;
        }
    }
    let mut r = Timers::default();
    let mut seen = std::collections::BTreeSet::new();
    for b in blocks(timers)? {
        let timer = unit_name(b.get("Id")?)?;
        if !timer.ends_with(".timer") || !seen.insert(timer) {
            return None;
        }
        let (active, sub) = (*b.get("ActiveState")?, *b.get("SubState")?);
        if active == "inactive" {
            r.stopped += 1;
            continue;
        }
        r.active += 1;
        let unit = unit_name(b.get("Unit")?)?;
        let when = |key: &str| -> Option<Option<u64>> {
            let v = *b.get(key)?;
            if unset(v) {
                Some(None)
            } else {
                timestamp(v).map(Some)
            }
        };
        let last = when("LastTriggerUSec")?;
        let mut next = when("NextElapseUSecRealtime")?;
        let mut late = next.is_some_and(|t| now.wall_seconds > t.saturating_add(LATE_SECONDS));
        let interval = *b.get("NextElapseUSecMonotonic")?;
        if !unset(interval) {
            let at = span(interval)?;
            let behind = now.monotonic_us.saturating_sub(at) / 1_000_000;
            let ahead = at.saturating_sub(now.monotonic_us) / 1_000_000;
            let wall = (now.wall_seconds + ahead).checked_sub(behind)?;
            // With both kinds of trigger, the earlier one runs next.
            if next.is_none_or(|t| wall < t) {
                next = Some(wall);
                late = behind > LATE_SECONDS;
            }
        }
        let mut issues = Vec::new();
        let service = results.get(unit).copied();
        match sub {
            "running" => {
                // A one-shot job that never ends also stops its own schedule.
                late = false;
                if service.is_some_and(|(state, _)| state == "activating")
                    && last.is_some_and(|t| now.wall_seconds.saturating_sub(t) > LONG_RUN_SECONDS)
                {
                    issues.push("running_over_24_hours");
                }
            }
            "elapsed" => r.finished += 1,
            _ if active == "failed" => issues.push("timer_failed"),
            _ if next.is_none() => issues.push("no_next_run"),
            _ => {}
        }
        if late {
            issues.push("overdue");
        }
        match service {
            Some((state, result)) => {
                if state == "failed" || result != "success" {
                    issues.push("last_run_failed");
                }
            }
            None => r.result_unknown += 1,
        }
        if last.is_none() {
            r.not_yet_run += 1;
        }
        if !issues.is_empty() {
            r.flagged.push(Flagged {
                timer: timer.into(),
                unit: unit.into(),
                issues,
                last,
                next,
            });
        }
    }
    r.flagged.sort_by(|a, b| a.timer.cmp(&b.timer));
    Some(r)
}

fn timers_for(manager: Manager) -> Option<Timers> {
    // The clock is read after the schedule, so a run in between can only look late
    // by the query time, far below the lateness threshold.
    let timers = manager_query(manager, Query::Timers)?;
    let services = manager_query(manager, Query::Services)?;
    timers_parse(&timers, &services, clocks()?)
}

fn timers_json(found: &[(Manager, Option<Timers>)]) -> Option<String> {
    if found.iter().all(|(_, t)| t.is_none()) {
        return None;
    }
    let complete = found
        .iter()
        .all(|(_, t)| t.as_ref().is_some_and(|t| t.result_unknown == 0));
    let any = found
        .iter()
        .flat_map(|(_, t)| t)
        .any(|t| !t.flagged.is_empty());
    let rows: Vec<String> = found
        .iter()
        .map(|(manager, t)| match t {
            None => format!(
                r#"{{"manager":"{}","status":"unavailable"}}"#,
                manager.name()
            ),
            Some(t) => {
                let list: Vec<String> = t
                    .flagged
                    .iter()
                    .take(MAX_LISTED)
                    .map(|f| {
                        format!(
                            r#"{{"timer":{},"unit":{},"issues":["{}"],"last_run_unix_seconds":{},"next_run_unix_seconds":{}}}"#,
                            quoted(&f.timer),
                            quoted(&f.unit),
                            f.issues.join("\",\""),
                            number(f.last),
                            number(f.next)
                        )
                    })
                    .collect();
                format!(
                    r#"{{"manager":"{}","status":"observed","active":{},"stopped":{},"finished":{},"not_yet_run":{},"result_unknown":{},"needs_attention":{},"timers":[{}],"timers_omitted":{}}}"#,
                    manager.name(),
                    t.active,
                    t.stopped,
                    t.finished,
                    t.not_yet_run,
                    t.result_unknown,
                    t.flagged.len(),
                    list.join(","),
                    t.flagged.len().saturating_sub(MAX_LISTED)
                )
            }
        })
        .collect();
    Some(format!(
        r#"{{"schema":1,"scope":"local_service_managers","state":"{}","coverage":"{}","late_after_seconds":{LATE_SECONDS},"managers":[{}],"identity_included":true,"remediation_performed":false}}"#,
        if any {
            "timers_need_attention"
        } else {
            "no_timer_issues_observed"
        },
        if complete { "complete" } else { "partial" },
        rows.join(",")
    ))
}

pub fn timers() -> Option<String> {
    timers_json(&MANAGERS.map(|m| (m, timers_for(m))))
}

/// Timers with a schedule problem, and whether every manager answered. Failed runs are
/// excluded because the failed-unit count already covers them.
pub(crate) fn schedule_issue_count() -> Option<(usize, bool)> {
    let found = MANAGERS.map(timers_for);
    if found.iter().all(Option::is_none) {
        return None;
    }
    let count = found
        .iter()
        .flatten()
        .flat_map(|t| &t.flagged)
        .filter(|f| f.issues.iter().any(|i| *i != "last_run_failed"))
        .count();
    Some((count, found.iter().all(Option::is_some)))
}

#[cfg(test)]
mod tests {
    use super::*;
    const NOW: Clocks = Clocks {
        wall_seconds: 1_798_043_708, // Wed 2026-12-23 16:35:08 UTC
        monotonic_us: 36_000_000_000,
    };
    fn failed(unit: &str, extra: &str) -> String {
        format!("Id={unit}\nActiveState=failed\n{extra}\n")
    }
    fn timer(name: &str, sub: &str, last: &str, wall: &str, interval: &str) -> String {
        format!("Unit={name}.service\nNextElapseUSecRealtime={wall}\nNextElapseUSecMonotonic={interval}\nLastTriggerUSec={last}\nId={name}.timer\nActiveState=active\nSubState={sub}\n\n")
    }
    fn service(name: &str, state: &str, result: &str) -> String {
        format!("Result={result}\nId={name}.service\nActiveState={state}\n\n")
    }
    fn issues(t: &str, s: &str) -> Vec<&'static str> {
        let r = timers_parse(t, s, NOW).unwrap();
        r.flagged.into_iter().flat_map(|f| f.issues).collect()
    }
    const LAST: &str = "Wed 2026-12-23 16:20:05 UTC";
    const SOON: &str = "Wed 2026-12-23 16:40:00 UTC";

    #[test]
    fn timestamps() {
        for (text, want) in [
            ("Thu 1970-01-01 00:00:00 UTC", 0),
            ("Thu 2000-02-29 12:00:00 UTC", 951_825_600),
            ("Wed 2026-12-23 16:35:08 UTC", 1_798_043_708),
            ("Fri 2100-03-01 00:00:00 UTC", 4_107_542_400),
        ] {
            assert_eq!(timestamp(text), Some(want), "{text}");
        }
        for text in [
            "",
            "Wed 2026-12-23 16:35:08 CST",
            "Wed 2026-02-29 00:00:00 UTC",
            "Wed 2026-13-01 00:00:00 UTC",
            "Wed 2026-12-00 00:00:00 UTC",
            "Wed 2026-12-23 24:00:00 UTC",
            "Wed 2026-12-23 16:35 UTC",
            "Wed 1969-12-31 23:59:59 UTC",
            "Wed 2026-12-23 16:35:08 UTC extra",
            "Wed +026-12-23 16:35:08 UTC",
        ] {
            assert_eq!(timestamp(text), None, "{text}");
        }
    }
    #[test]
    fn spans() {
        assert_eq!(span("9h 11min 140.928ms"), Some(33_060_140_928));
        assert_eq!(span("1d 5min 9.091716s"), Some(86_709_091_716));
        assert_eq!(span("84us"), Some(84));
        for text in [
            "",
            "9",
            "9x",
            "-1s",
            "1.s",
            ".5s",
            "9999999999s",
            "1.1234567s",
        ] {
            assert_eq!(span(text), None, "{text}");
        }
    }
    #[test]
    fn failed_units_are_named() {
        let list = failed("b.service", "Result=exit-code\nExecMainStatus=2\nStateChangeTimestamp=Wed 2026-12-23 16:35:08 UTC\n")
            + "\n"
            + &failed("a\\x2db.mount", "Result=exit-code\n");
        let f = failures_parse("NFailedUnits=2\n", &list).unwrap();
        assert!(f.count_matched);
        let json = failures_json(&[(Manager::System, Some(f)), (Manager::User, None)]).unwrap();
        assert!(json.contains(
            r#"{"unit":"b.service","result":"exit-code","exit_status":2,"since_unix_seconds":1798043708}"#
        ));
        assert!(json.contains(r#""unit":"a\\x2db.mount","result":"exit-code","exit_status":null"#));
        assert!(json.contains(r#"{"manager":"user","status":"unavailable"}"#));
        assert!(json.contains(r#""coverage":"partial""#));
    }
    #[test]
    fn empty_failure_list_needs_the_manager() {
        assert!(failures_parse("NFailedUnits=0\n", "")
            .unwrap()
            .units
            .is_empty());
        assert!(failures_parse("", "").is_none());
        assert!(failures_parse("NFailedUnits=many\n", "").is_none());
        // A unit that failed between the two reads is reported as an incomplete view.
        assert!(
            !failures_parse("NFailedUnits=1\n", "")
                .unwrap()
                .count_matched
        );
        assert!(failures_json(&[(Manager::System, None), (Manager::User, None)]).is_none());
    }
    #[test]
    fn failure_rows_are_validated() {
        for bad in [
            "Id=x.service\nActiveState=active\nResult=success\n",
            "Id=x\"y.service\nActiveState=failed\nResult=exit-code\n",
            "Id=x.service\nActiveState=failed\nResult=Bad Word\n",
            "Id=x.service\nActiveState=failed\nResult=exit-code\nExecMainStatus=300\n",
            "Id=x.service\nId=y.service\nActiveState=failed\n",
            "ActiveState=failed\n",
            "nonsense\n",
        ] {
            assert!(failures_parse("NFailedUnits=1\n", bad).is_none(), "{bad}");
        }
        let twice = failed("x.service", "") + "\n" + &failed("x.service", "");
        assert!(failures_parse("NFailedUnits=2\n", &twice).is_none());
    }
    #[test]
    fn healthy_timer_is_only_counted() {
        let r = timers_parse(
            &timer("ok", "waiting", LAST, SOON, "0"),
            &service("ok", "inactive", "success"),
            NOW,
        )
        .unwrap();
        assert_eq!((r.active, r.flagged.len(), r.result_unknown), (1, 0, 0));
    }
    #[test]
    fn overdue_wall_clock_timer() {
        let ok = service("a", "inactive", "success");
        // Exactly five minutes late is tolerated; one more second is not.
        let edge = timer("a", "waiting", LAST, "Wed 2026-12-23 16:30:08 UTC", "0");
        let late = timer("a", "waiting", LAST, "Wed 2026-12-23 16:30:07 UTC", "0");
        assert!(issues(&edge, &ok).is_empty());
        assert_eq!(issues(&late, &ok), ["overdue"]);
        let running = timer("a", "running", LAST, "Wed 2026-12-23 16:00:00 UTC", "0");
        assert!(issues(&running, &service("a", "activating", "success")).is_empty());
    }
    #[test]
    fn interval_timer_uses_monotonic_clock() {
        let ok = service("a", "inactive", "success");
        let r = timers_parse(&timer("a", "waiting", LAST, "", "9h 50min"), &ok, NOW).unwrap();
        assert_eq!(r.flagged[0].issues, ["overdue"]);
        assert_eq!(r.flagged[0].next, Some(NOW.wall_seconds - 600));
        assert!(issues(&timer("a", "waiting", LAST, "", "10h 5min"), &ok).is_empty());
        // A later interval does not hide an overdue wall-clock run.
        let both = timer("a", "waiting", LAST, "Wed 2026-12-23 16:00:00 UTC", "11h");
        assert_eq!(issues(&both, &ok), ["overdue"]);
    }
    #[test]
    fn schedule_that_stopped() {
        let ok = service("a", "inactive", "success");
        assert_eq!(
            issues(&timer("a", "waiting", LAST, "", "infinity"), &ok),
            ["no_next_run"]
        );
        let r = timers_parse(&timer("a", "elapsed", LAST, "", "infinity"), &ok, NOW).unwrap();
        assert_eq!((r.finished, r.flagged.len()), (1, 0));
    }
    #[test]
    fn stuck_and_failed_runs() {
        let old = "Tue 2026-12-22 16:00:00 UTC";
        let stuck = timer("a", "running", old, "", "infinity");
        assert_eq!(
            issues(&stuck, &service("a", "activating", "success")),
            ["running_over_24_hours"]
        );
        // A long-lived service that a timer merely started is normal.
        assert!(issues(&stuck, &service("a", "active", "success")).is_empty());
        let ran = timer("a", "waiting", LAST, SOON, "0");
        assert_eq!(
            issues(&ran, &service("a", "failed", "exit-code")),
            ["last_run_failed"]
        );
        assert_eq!(
            issues(&ran, &service("a", "inactive", "timeout")),
            ["last_run_failed"]
        );
    }
    #[test]
    fn unknown_result_is_partial_coverage() {
        let r = timers_parse(&timer("a", "waiting", "", SOON, "0"), "", NOW).unwrap();
        assert_eq!((r.not_yet_run, r.result_unknown), (1, 1));
        let json = timers_json(&[(Manager::System, Some(r))]).unwrap();
        assert!(json.contains(r#""coverage":"partial""#));
        assert!(json.contains("no_timer_issues_observed"));
    }
    #[test]
    fn stopped_timer_is_counted() {
        let r = timers_parse("Id=a.timer\nActiveState=inactive\nSubState=dead\n", "", NOW).unwrap();
        assert_eq!((r.stopped, r.active), (1, 0));
    }
    #[test]
    fn malformed_timers_are_refused() {
        let good = timer("a", "waiting", LAST, SOON, "0");
        for bad in [
            good.replace("a.timer", "a.service"),
            good.replace("UTC", "CST"),
            good.replace("Monotonic=0", "Monotonic=soon"),
            format!("{good}{good}"),
            good.replace("Unit=", "Other="),
        ] {
            assert!(timers_parse(&bad, "", NOW).is_none(), "{bad}");
        }
    }
    #[test]
    fn bounded_blocks() {
        let many = "Id=a.service\n\n".repeat(MAX_UNITS + 1);
        assert!(blocks(&many).is_none());
    }
}
