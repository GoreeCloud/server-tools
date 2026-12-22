//! Read-only growth report from an existing private storage-tier history file.
//! Reports observed differences only: no forecast, collection, repair or cleanup.
use super::storage_tiers::{Append, Freshness, Sample, Series, State, Tier, TierDelta, Trend};
use crate::tasks::PrivateDir;
use std::{
    io::Read,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

const FILE: &str = "history.json";
const SCHEMA: &str = "goreecloud.shared-storage.history.v1";
const MAX_BYTES: u64 = 2 * 1024 * 1024;
const MAX_DEPTH: usize = 8;
const MAX_ITEMS: usize = 4096;
const WINDOWS: [(&str, u64); 2] = [("24_hours", 86_400), ("7_days", 604_800)];
/// The file format carries no pool identity, so none is claimed in the report.
const UNVERIFIED_POOL: [u8; 32] = [1; 32];
type R<T> = Result<T, &'static str>;
const BAD: &str = "invalid_storage_history";

/// The strict JSON subset this format uses: no escapes, floats, booleans or nulls.
#[derive(Debug, PartialEq, Eq)]
enum Json<'a> {
    Object(Vec<(&'a str, Json<'a>)>),
    Array(Vec<Json<'a>>),
    Text(&'a str),
    Number(i64),
}

struct Parser<'a> {
    text: &'a str,
    at: usize,
}

impl<'a> Parser<'a> {
    fn parse(text: &'a str) -> R<Json<'a>> {
        let mut p = Self { text, at: 0 };
        let value = p.value(0)?;
        p.space();
        if p.at != text.len() {
            return Err(BAD);
        }
        Ok(value)
    }
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }
    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.at += 1;
        }
    }
    fn take(&mut self, byte: u8) -> bool {
        self.space();
        let found = self.peek() == Some(byte);
        self.at += usize::from(found);
        found
    }
    fn need(&mut self, byte: u8) -> R<()> {
        self.take(byte).then_some(()).ok_or(BAD)
    }
    fn text(&mut self) -> R<&'a str> {
        self.need(b'"')?;
        let start = self.at;
        while let Some(b) = self.peek() {
            match b {
                b'"' => {
                    let value = &self.text[start..self.at];
                    self.at += 1;
                    return Ok(value);
                }
                b'\\' | 0..=31 | 127..=255 => return Err(BAD),
                _ => self.at += 1,
            }
        }
        Err(BAD)
    }
    fn number(&mut self) -> R<Json<'a>> {
        let start = self.at;
        self.at += usize::from(self.peek() == Some(b'-'));
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        let raw = &self.text[start..self.at];
        let n: i64 = raw.parse().map_err(|_| BAD)?;
        // Refuse alternate spellings such as leading zeros or negative zero.
        if n.to_string() != raw {
            return Err(BAD);
        }
        Ok(Json::Number(n))
    }
    fn value(&mut self, depth: usize) -> R<Json<'a>> {
        if depth > MAX_DEPTH {
            return Err(BAD);
        }
        self.space();
        match self.peek() {
            Some(b'{') => {
                self.at += 1;
                let mut items: Vec<(&str, Json)> = Vec::new();
                if self.take(b'}') {
                    return Ok(Json::Object(items));
                }
                loop {
                    let key = self.text()?;
                    if items.len() == MAX_ITEMS || items.iter().any(|(k, _)| *k == key) {
                        return Err(BAD);
                    }
                    self.need(b':')?;
                    items.push((key, self.value(depth + 1)?));
                    if self.take(b'}') {
                        return Ok(Json::Object(items));
                    }
                    self.need(b',')?;
                }
            }
            Some(b'[') => {
                self.at += 1;
                let mut items = Vec::new();
                if self.take(b']') {
                    return Ok(Json::Array(items));
                }
                loop {
                    if items.len() == MAX_ITEMS {
                        return Err(BAD);
                    }
                    items.push(self.value(depth + 1)?);
                    if self.take(b']') {
                        return Ok(Json::Array(items));
                    }
                    self.need(b',')?;
                }
            }
            Some(b'"') => Ok(Json::Text(self.text()?)),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(BAD),
        }
    }
}

impl<'a> Json<'a> {
    /// Exact field set: anything missing or unexpected is refused.
    fn fields<const N: usize>(&self, names: [&str; N]) -> R<[&Json<'a>; N]> {
        let Json::Object(items) = self else {
            return Err(BAD);
        };
        if items.len() != N {
            return Err(BAD);
        }
        let mut out = [self; N];
        for (slot, name) in out.iter_mut().zip(names) {
            *slot = &items.iter().find(|(k, _)| *k == name).ok_or(BAD)?.1;
        }
        Ok(out)
    }
    fn object(&self) -> R<&[(&'a str, Json<'a>)]> {
        match self {
            Json::Object(items) if !items.is_empty() => Ok(items),
            _ => Err(BAD),
        }
    }
    fn count(&self) -> R<u64> {
        match self {
            Json::Number(n) => u64::try_from(*n).map_err(|_| BAD),
            _ => Err(BAD),
        }
    }
}

fn label(text: &str) -> R<&str> {
    let ok = (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    ok.then_some(text).ok_or(BAD)
}

type Labels = Vec<(String, String)>;

fn tiers(value: &Json, entries: u64) -> R<(Labels, Vec<Tier>)> {
    let mut rows = Vec::new();
    for (host, groups) in value.object()? {
        for (tier, metrics) in groups.object()? {
            let [files, directories, logical, allocated] =
                metrics.fields(["files", "dirs", "logical_bytes", "allocated_bytes"])?;
            rows.push((
                (label(host)?.to_owned(), label(tier)?.to_owned()),
                [
                    files.count()?,
                    directories.count()?,
                    logical.count()?,
                    allocated.count()?,
                ],
            ));
        }
    }
    rows.sort();
    let mut counted = 0u64;
    let mut labels = Vec::new();
    let mut out = Vec::new();
    for (n, (name, [files, directories, logical_bytes, allocated_bytes])) in
        rows.into_iter().enumerate()
    {
        counted = counted
            .checked_add(files)
            .and_then(|c| c.checked_add(directories))
            .ok_or(BAD)?;
        labels.push(name);
        out.push(Tier {
            id: u32::try_from(n + 1).map_err(|_| BAD)?,
            files,
            directories,
            logical_bytes,
            allocated_bytes,
        });
    }
    if counted != entries {
        return Err(BAD);
    }
    Ok((labels, out))
}

/// Tier labels stay out of the series; every sample must use the same set.
fn load(text: &str) -> R<(Labels, Series)> {
    let root = Parser::parse(text)?;
    let [schema, samples, trend] = root.fields(["schema", "samples", "trend"])?;
    // The stored trend is derived data. It is recomputed here, never trusted.
    trend.object()?;
    let Json::Array(samples) = samples else {
        return Err(BAD);
    };
    if *schema != Json::Text(SCHEMA)
        || samples.is_empty()
        || samples.len() > super::storage_tiers::MAX_SAMPLES
    {
        return Err(BAD);
    }
    let mut parsed = Vec::new();
    let mut names: Option<Labels> = None;
    for sample in samples {
        let status = sample
            .object()?
            .iter()
            .find(|(k, _)| *k == "status")
            .ok_or(BAD)?;
        let (at, state) = if status.1 == Json::Text("unknown") {
            let [at, _] = sample.fields(["at", "status"])?;
            (at, State::Unknown)
        } else if status.1 == Json::Text("observed") {
            let [at, _, total, free, entries, groups] =
                sample.fields(["at", "status", "total", "free", "entries", "tiers"])?;
            let (labels, tiers) = tiers(groups, entries.count()?)?;
            if names.get_or_insert_with(|| labels.clone()) != &labels {
                return Err("storage_history_scope_changed");
            }
            (
                at,
                State::Observed {
                    total_bytes: total.count()?,
                    available_bytes: free.count()?,
                    tiers,
                },
            )
        } else {
            return Err(BAD);
        };
        parsed.push(Sample {
            pool: UNVERIFIED_POOL,
            at: at.count()?,
            state,
        });
    }
    let names = names.ok_or("storage_history_has_no_observation")?;
    let ids = (1..=u32::try_from(names.len()).map_err(|_| BAD)?).collect();
    let mut series = Series::new(UNVERIFIED_POOL, ids).map_err(|_| BAD)?;
    for sample in parsed {
        if series.append(sample).map_err(|_| BAD)? != Append::Added {
            return Err(BAD);
        }
    }
    Ok((names, series))
}

fn window(name: &str, labels: &Labels, trend: &Trend) -> String {
    let status = match trend {
        Trend::Insufficient => "insufficient_history",
        Trend::UnknownGap => "unknown_sample",
        Trend::ExcessiveGap => "excessive_gap",
        Trend::CapacityChanged => "capacity_changed",
        Trend::Compared { .. } => "compared",
    };
    let Trend::Compared {
        from,
        to,
        available_bytes,
        tiers,
    } = trend
    else {
        return format!(r#"{{"window":"{name}","status":"{status}"}}"#);
    };
    let changed = |t: &&TierDelta| {
        t.files != 0 || t.directories != 0 || t.logical_bytes != 0 || t.allocated_bytes != 0
    };
    let rows: Vec<_> = tiers
        .iter()
        .zip(labels)
        .filter(|(t, _)| changed(t))
        .map(|(t, (host, tier))| {
            format!(
                r#"{{"host":"{host}","tier":"{tier}","files_change":{},"directories_change":{},"logical_bytes_change":{},"allocated_bytes_change":{}}}"#,
                t.files, t.directories, t.logical_bytes, t.allocated_bytes
            )
        })
        .collect();
    let inside: i128 = tiers.iter().map(|t| t.allocated_bytes).sum();
    let used = -available_bytes;
    format!(
        r#"{{"window":"{name}","status":"{status}","from_unix_seconds":{from},"to_unix_seconds":{to},"elapsed_seconds":{},"space_used_change_bytes":{used},"tracked_tiers_change_bytes":{inside},"outside_tracked_tiers_change_bytes":{},"unchanged_tiers":{},"changed_tiers":[{}]}}"#,
        to - from,
        used - inside,
        tiers.len() - rows.len(),
        rows.join(",")
    )
}

fn report(text: &str, now: u64) -> R<String> {
    let (labels, series) = load(text)?;
    let last = series.samples().back().ok_or(BAD)?;
    let freshness = match series.freshness(now) {
        Freshness::Empty => return Err(BAD),
        Freshness::Future => "future",
        Freshness::Stale => "stale",
        Freshness::Unknown => "unknown",
        Freshness::Observed => "observed",
    };
    let current = match &last.state {
        State::Unknown => "null".to_owned(),
        State::Observed {
            total_bytes,
            available_bytes,
            tiers,
        } => {
            let rows: Vec<_> = tiers
                .iter()
                .zip(&labels)
                .map(|(t, (host, tier))| {
                    format!(
                        r#"{{"host":"{host}","tier":"{tier}","files":{},"directories":{},"logical_bytes":{},"allocated_bytes":{}}}"#,
                        t.files, t.directories, t.logical_bytes, t.allocated_bytes
                    )
                })
                .collect();
            format!(
                r#"{{"total_bytes":{total_bytes},"available_bytes":{available_bytes},"tiers":[{}]}}"#,
                rows.join(",")
            )
        }
    };
    let mut windows = vec![window("last_interval", &labels, &series.trend())];
    windows.extend(
        WINDOWS
            .iter()
            .map(|(name, seconds)| window(name, &labels, &series.window(*seconds))),
    );
    Ok(format!(
        r#"{{"schema":1,"scope":"private_storage_tier_history","freshness":"{freshness}","last_sample_unix_seconds":{},"samples":{},"current":{current},"windows":[{}],"labels_from_input":true,"pool_identity_verified":false,"clock_trusted":false,"atomic_inventory":false,"forecast":false,"remediation_performed":false}}"#,
        last.at,
        series.samples().len(),
        windows.join(",")
    ))
}

pub fn growth(directory: &str) -> R<String> {
    let dir = PrivateDir::lock(Path::new(directory))?;
    let mut text = String::new();
    dir.open_file(FILE)?
        .take(MAX_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|_| BAD)?;
    if text.len() as u64 > MAX_BYTES {
        return Err("storage_history_too_large");
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "storage_history_clock_unavailable")?
        .as_secs();
    report(&text, now)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(at: u64, archive: u64, free: u64) -> String {
        format!(
            r#"{{"at":{at},"entries":3,"free":{free},"status":"observed","tiers":{{"host-b":{{"Archives":{{"allocated_bytes":0,"dirs":1,"files":0,"logical_bytes":0}}}},"host-a":{{"Archives":{{"allocated_bytes":{archive},"dirs":1,"files":1,"logical_bytes":{archive}}}}}}},"total":1000}}"#
        )
    }
    fn file(samples: &[String]) -> String {
        format!(
            r#"{{"samples":[{}],"schema":"{SCHEMA}","trend":{{"status":"ignored"}}}}"#,
            samples.join(",")
        )
    }

    #[test]
    fn windows_attribute_growth_inside_and_outside_tiers() {
        let rows: Vec<_> = (0..=96)
            .map(|n| sample(1000 + n * 900, n, 900 - 3 * n))
            .collect();
        let out = report(&file(&rows), 1000 + 96 * 900).unwrap();
        assert!(out.contains(r#""freshness":"observed""#));
        assert!(out.contains(r#""window":"last_interval","status":"compared","from_unix_seconds":86500,"to_unix_seconds":87400,"elapsed_seconds":900,"space_used_change_bytes":3,"tracked_tiers_change_bytes":1,"outside_tracked_tiers_change_bytes":2,"unchanged_tiers":1"#));
        assert!(out.contains(r#""window":"24_hours","status":"compared","from_unix_seconds":1000,"to_unix_seconds":87400,"elapsed_seconds":86400,"space_used_change_bytes":288,"tracked_tiers_change_bytes":96,"outside_tracked_tiers_change_bytes":192"#));
        assert!(out.contains(r#"{"window":"7_days","status":"insufficient_history"}"#));
        // Labels are matched by name, not by their order in the file.
        assert!(
            out.contains(r#""changed_tiers":[{"host":"host-a","tier":"Archives","files_change":0"#)
        );
    }

    #[test]
    fn unknown_samples_suppress_affected_windows_only() {
        let mut rows: Vec<_> = (0..=96).map(|n| sample(1000 + n * 900, 5, 900)).collect();
        rows[10] = format!(r#"{{"at":{},"status":"unknown"}}"#, 1000 + 10 * 900);
        let out = report(&file(&rows), 1000 + 96 * 900 + 1201).unwrap();
        assert!(out.contains(r#""freshness":"stale""#));
        assert!(out.contains(r#""window":"last_interval","status":"compared""#));
        assert!(out.contains(r#"{"window":"24_hours","status":"unknown_sample"}"#));
        let last = [
            sample(1000, 5, 900),
            r#"{"at":1900,"status":"unknown"}"#.into(),
        ];
        assert!(report(&file(&last), 1900).unwrap().contains(
            r#""freshness":"unknown","last_sample_unix_seconds":1900,"samples":2,"current":null"#
        ));
    }

    #[test]
    fn refuses_malformed_or_inconsistent_history() {
        let good = file(&[sample(1000, 5, 900)]);
        assert!(report(&good, 1000).is_ok());
        for (from, to) in [
            (SCHEMA, "other"),
            (r#""entries":3"#, r#""entries":4"#),
            (r#""free":900"#, r#""free":1001"#),
            (r#""free":900"#, r#""free":-1"#),
            (r#""free":900"#, r#""free":0900"#),
            (r#""free":900"#, r#""free":900.0"#),
            (r#""free":900"#, r#""free":true"#),
            (r#""free":900"#, r#""free":99999999999999999999"#),
            (r#""free":900"#, r#""free":900,"free":900"#),
            (r#""free":900"#, r#""free":900,"extra":1"#),
            (r#""free":900,"#, ""),
            ("observed", "guessed"),
            ("host-a", "host/a"),
            ("host-a", "host\\u0061"),
            ("host-a", "höst"),
            ("host-a", "host-b"),
        ] {
            assert!(good.contains(from), "{from}");
            assert!(report(&good.replace(from, to), 1000).is_err(), "{to}");
        }
        for text in [
            "",
            "{",
            "[]",
            "{}",
            &format!("{good}x"),
            &good[..good.len() - 1],
        ] {
            assert!(report(text, 1000).is_err());
        }
        assert!(report(&"[".repeat(5000), 1000).is_err());
    }

    #[test]
    fn refuses_unordered_oversized_or_rescoped_samples() {
        let one = sample(1000, 5, 900);
        assert!(report(&file(&[]), 1000).is_err());
        assert!(report(&file(&[one.clone(), one.clone()]), 1000).is_err());
        assert!(report(&file(&[sample(1900, 5, 900), one.clone()]), 1900).is_err());
        let many: Vec<_> = (0..673).map(|n| sample(1000 + n, 5, 900)).collect();
        assert!(report(&file(&many), 2000).is_err());
        assert!(report(&file(&many[1..]), 2000).is_ok());
        let renamed = sample(1900, 5, 900).replace("host-a", "host-c");
        assert_eq!(
            report(&file(&[one, renamed]), 1900),
            Err("storage_history_scope_changed")
        );
        assert_eq!(
            report(&file(&[r#"{"at":1,"status":"unknown"}"#.into()]), 1),
            Err("storage_history_has_no_observation")
        );
    }
}
