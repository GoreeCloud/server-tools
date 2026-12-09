//! Private, explicitly selected local queue. No arbitrary task execution.
#[cfg(target_os = "linux")]
mod linux {
    use crate::{bounded_read, evidence, snapshot};
    use rustix::fs::{
        fchmod, flock, open, openat, renameat, statat, unlinkat, AtFlags, Dir, FlockOperation,
        Mode, OFlags,
    };
    use std::{
        fs::{self, File},
        io::Write,
        os::unix::fs::MetadataExt,
        path::Path,
    };
    const MAX: usize = 128;
    const HEADER: &str = "gc-server-task-queue-v1\n";
    type R<T> = Result<T, &'static str>;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Kind {
        Snapshot,
        Diagnose,
    }
    impl Kind {
        fn parse(s: &str) -> R<Self> {
            match s {
                "snapshot" => Ok(Self::Snapshot),
                "diagnose" => Ok(Self::Diagnose),
                _ => Err("invalid_task_kind"),
            }
        }
        fn name(self) -> &'static str {
            match self {
                Self::Snapshot => "snapshot",
                Self::Diagnose => "diagnose",
            }
        }
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum State {
        Queued,
        Running,
        Completed,
        Failed,
        Cancelled,
        Interrupted,
    }
    impl State {
        fn parse(s: &str) -> R<Self> {
            match s {
                "queued" => Ok(Self::Queued),
                "running" => Ok(Self::Running),
                "completed" => Ok(Self::Completed),
                "failed" => Ok(Self::Failed),
                "cancelled" => Ok(Self::Cancelled),
                "interrupted" => Ok(Self::Interrupted),
                _ => Err("invalid_queue_state"),
            }
        }
        fn name(self) -> &'static str {
            match self {
                Self::Queued => "queued",
                Self::Running => "running",
                Self::Completed => "completed",
                Self::Failed => "failed",
                Self::Cancelled => "cancelled",
                Self::Interrupted => "interrupted",
            }
        }
    }
    #[derive(Clone, Debug)]
    struct Job {
        id: u64,
        kind: Kind,
        state: State,
        outcome: &'static str,
    }
    impl Job {
        fn json(&self) -> String {
            format!(
                r#"{{"id":{},"kind":"{}","state":"{}","outcome":"{}"}}"#,
                self.id,
                self.kind.name(),
                self.state.name(),
                self.outcome
            )
        }
    }
    fn outcome(kind: Kind, state: State, s: &str) -> R<&'static str> {
        match (kind, state, s) {
            (_, State::Queued | State::Running | State::Cancelled | State::Interrupted, "none") => {
                Ok("none")
            }
            (_, State::Failed, "unavailable") => Ok("unavailable"),
            (Kind::Snapshot, State::Completed, "snapshot_observed") => Ok("snapshot_observed"),
            (Kind::Diagnose, State::Completed, "critical_findings") => Ok("critical_findings"),
            (Kind::Diagnose, State::Completed, "attention") => Ok("attention"),
            (Kind::Diagnose, State::Completed, "unknown") => Ok("unknown"),
            (Kind::Diagnose, State::Completed, "no_flagged_findings") => Ok("no_flagged_findings"),
            _ => Err("invalid_queue_outcome"),
        }
    }
    fn decode(s: &str) -> R<Vec<Job>> {
        let text = s.strip_prefix(HEADER).ok_or("invalid_queue_header")?;
        if !text.is_empty() && !text.ends_with('\n') {
            return Err("invalid_queue_record");
        }
        let mut jobs = Vec::new();
        for line in text.lines() {
            if jobs.len() == MAX {
                return Err("queue_capacity");
            }
            let mut v = line.split('\t');
            let id = v
                .next()
                .ok_or("invalid_queue_record")?
                .parse::<u64>()
                .map_err(|_| "invalid_queue_id")?;
            if id != (jobs.len() as u64) + 1 {
                return Err("invalid_queue_id");
            }
            let kind = Kind::parse(v.next().ok_or("invalid_queue_record")?)?;
            let state = State::parse(v.next().ok_or("invalid_queue_record")?)?;
            let outcome = outcome(kind, state, v.next().ok_or("invalid_queue_record")?)?;
            if v.next().is_some() {
                return Err("invalid_queue_record");
            }
            jobs.push(Job {
                id,
                kind,
                state,
                outcome,
            });
        }
        if jobs.iter().filter(|j| j.state == State::Running).count() > 1 {
            return Err("invalid_queue_state");
        }
        Ok(jobs)
    }
    fn encode(jobs: &[Job]) -> String {
        let mut out = HEADER.to_string();
        use std::fmt::Write;
        for j in jobs {
            writeln!(
                &mut out,
                "{}\t{}\t{}\t{}",
                j.id,
                j.kind.name(),
                j.state.name(),
                j.outcome
            )
            .expect("String write");
        }
        out
    }

    const SCHEDULE_HEADER: &str = "gc-server-task-queue-v2\n";
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Schedule {
        kind: Kind,
        interval: u64,
        last: u64,
        next: u64,
    }
    fn canonical_u64(s: &str) -> R<u64> {
        let n = s.parse::<u64>().map_err(|_| "invalid_schedule_record")?;
        if n.to_string() != s {
            return Err("invalid_schedule_record");
        }
        Ok(n)
    }
    fn schedule_interval(s: &str) -> R<u64> {
        let n = canonical_u64(s).map_err(|_| "invalid_schedule_interval")?;
        if !(60..=86400).contains(&n) {
            return Err("invalid_schedule_interval");
        }
        Ok(n)
    }
    impl Schedule {
        fn new(kind: Kind, interval: u64, now: u64) -> R<Self> {
            let next = now.checked_add(interval).ok_or("schedule_clock_overflow")?;
            Ok(Self {
                kind,
                interval,
                last: now,
                next,
            })
        }
        fn record(self) -> String {
            format!(
                "schedule\t{}\t{}\t{}\t{}\n",
                self.kind.name(),
                self.interval,
                self.last,
                self.next
            )
        }
        fn parse(s: &str) -> R<Self> {
            let fields: Vec<_> = s.split('\t').collect();
            let ["schedule", kind, interval, last, next] = fields.as_slice() else {
                return Err("invalid_schedule_record");
            };
            let r = Self::new(
                Kind::parse(kind)?,
                schedule_interval(interval)?,
                canonical_u64(last)?,
            )?;
            if r.next != canonical_u64(next)? {
                return Err("invalid_schedule_record");
            }
            Ok(r)
        }
        fn json(self) -> String {
            format!(
                r#"{{"kind":"{}","interval_seconds":{},"last_committed_unix_seconds":{},"next_due_unix_seconds":{},"clock_trusted":false}}"#,
                self.kind.name(),
                self.interval,
                self.last,
                self.next
            )
        }
        fn decision(self, now: u64, jobs: &[Job]) -> R<&'static str> {
            if now < self.last {
                return Err("schedule_clock_regressed");
            }
            if now < self.next {
                return Ok("not_due");
            }
            if jobs
                .iter()
                .any(|j| j.kind == self.kind && matches!(j.state, State::Queued | State::Running))
            {
                return Ok("pending_job");
            }
            if jobs.len() >= MAX {
                return Err("queue_capacity");
            }
            Ok("enqueue")
        }
    }
    const DUAL_HEADER: &str = "gc-server-task-queue-v3\n";
    fn decode_state(s: &str) -> R<(Vec<Job>, Vec<Schedule>)> {
        if let Some(rest) = s.strip_prefix(DUAL_HEADER) {
            let (a, rest) = rest.split_once('\n').ok_or("invalid_schedule_record")?;
            let (b, body) = rest.split_once('\n').ok_or("invalid_schedule_record")?;
            let a = Schedule::parse(a)?;
            let b = Schedule::parse(b)?;
            if a.kind != Kind::Snapshot || b.kind != Kind::Diagnose {
                return Err("invalid_schedule_order");
            }
            return Ok((decode(&format!("{HEADER}{body}"))?, vec![a, b]));
        }
        if let Some(rest) = s.strip_prefix(SCHEDULE_HEADER) {
            let (line, body) = rest.split_once('\n').ok_or("invalid_schedule_record")?;
            return Ok((
                decode(&format!("{HEADER}{body}"))?,
                vec![Schedule::parse(line)?],
            ));
        }
        Ok((decode(s)?, vec![]))
    }
    fn encode_state(jobs: &[Job], rules: &[Schedule]) -> String {
        let data = encode(jobs);
        let body = data.strip_prefix(HEADER).expect("known header");
        match rules {
            [] => data,
            [r] => format!("{SCHEDULE_HEADER}{}{body}", r.record()),
            [a, b] => format!("{DUAL_HEADER}{}{}{body}", a.record(), b.record()),
            _ => unreachable!("bounded internal rule set"),
        }
    }
    fn next_rule(rules: &[Schedule], now: u64, jobs: &[Job]) -> R<(Option<usize>, &'static str)> {
        if rules.is_empty() {
            return Ok((None, "not_configured"));
        }
        if rules.iter().any(|r| now < r.last) {
            return Err("schedule_clock_regressed");
        }
        let mut chosen = None;
        let mut pending = false;
        for (i, r) in rules.iter().enumerate() {
            match r.decision(now, jobs)? {
                "enqueue" => {
                    if chosen.is_none_or(|j: usize| r.next < rules[j].next) {
                        chosen = Some(i);
                    }
                }
                "pending_job" => pending = true,
                _ => {}
            }
        }
        Ok((
            chosen,
            if chosen.is_some() {
                "enqueue"
            } else if pending {
                "pending_job"
            } else {
                "not_due"
            },
        ))
    }
    fn clock() -> R<u64> {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|t| t.as_secs())
            .map_err(|_| "schedule_clock_unavailable")
    }
    fn schedule_report(rules: &[Schedule], decision: &str, job: Option<&Job>) -> String {
        let single = if rules.len() == 1 {
            Some(rules[0])
        } else {
            None
        };
        format!(
            r#"{{"schema":1,"schedule":{},"schedules":[{}],"decision":"{decision}","job":{},"automatic_execution":false,"missed_intervals_coalesced":true,"host_mutation":false}}"#,
            single.map(Schedule::json).unwrap_or_else(|| "null".into()),
            rules
                .iter()
                .copied()
                .map(Schedule::json)
                .collect::<Vec<_>>()
                .join(","),
            job.map(Job::json).unwrap_or_else(|| "null".into())
        )
    }

    pub(crate) struct Queue {
        pub(crate) dir: File,
        uid: u32,
    }
    impl Queue {
        pub(crate) fn lock(path: &Path) -> R<Self> {
            use std::path::Component;
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            if !path.is_absolute()
                || path == Path::new("/")
                || fs::canonicalize(path).ok().as_deref() != Some(path)
            {
                return Err("private_absolute_queue_required");
            }
            let mut fd = open("/", flags, Mode::empty()).map_err(|_| "queue_unavailable")?;
            for component in path.components() {
                match component {
                    Component::RootDir => {}
                    Component::Normal(name) => {
                        fd = openat(&fd, name, flags, Mode::empty())
                            .map_err(|_| "queue_unavailable")?;
                    }
                    _ => return Err("private_absolute_queue_required"),
                }
            }
            let dir = File::from(fd);
            let uid = rustix::process::geteuid().as_raw();
            let m = dir.metadata().map_err(|_| "queue_unavailable")?;
            if !m.is_dir() || m.uid() != uid || m.mode() & 0o7777 != 0o700 {
                return Err("private_queue_mode_required");
            }
            flock(&dir, FlockOperation::NonBlockingLockExclusive)
                .map_err(|_| "queue_busy_or_lock_failed")?;
            Ok(Self { dir, uid })
        }
        fn name(name: &str) -> R<&str> {
            if name.is_empty()
                || name == "."
                || name == ".."
                || name.len() > 255
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            {
                return Err("invalid_private_name");
            }
            Ok(name)
        }
        pub(crate) fn present(&self, name: &str) -> R<bool> {
            match statat(&self.dir, Self::name(name)?, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(_) => Ok(true),
                Err(rustix::io::Errno::NOENT) => Ok(false),
                Err(_) => Err("queue_unavailable"),
            }
        }
        pub(crate) fn empty(&self) -> R<bool> {
            let iter = Dir::read_from(&self.dir).map_err(|_| "queue_unavailable")?;
            for entry in iter {
                let entry = entry.map_err(|_| "queue_unavailable")?;
                if !matches!(entry.file_name().to_bytes(), b"." | b"..") {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        pub(crate) fn open_file(&self, name: &str) -> R<File> {
            let name = Self::name(name)?;
            // O_PATH pins the exact inode without opening a FIFO/device for I/O.
            let fd = openat(
                &self.dir,
                name,
                OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| "queue_unavailable")?;
            let pinned = File::from(fd);
            let before = pinned.metadata().map_err(|_| "queue_unavailable")?;
            if !before.is_file()
                || before.uid() != self.uid
                || before.mode() & 0o7777 != 0o600
                || before.nlink() != 1
            {
                return Err("unsafe_queue_file");
            }
            use std::os::fd::AsRawFd;
            // Trusted Linux procfs: reopen the already checked inode, not its mutable name.
            let file = File::open(format!("/proc/self/fd/{}", pinned.as_raw_fd()))
                .map_err(|_| "queue_unavailable")?;
            let after = file.metadata().map_err(|_| "queue_unavailable")?;
            if !after.is_file()
                || after.uid() != self.uid
                || after.mode() & 0o7777 != 0o600
                || after.nlink() != 1
                || before.dev() != after.dev()
                || before.ino() != after.ino()
            {
                return Err("unsafe_queue_file");
            }
            Ok(file)
        }
        pub(crate) fn create(&self, name: &str) -> R<File> {
            let fd = openat(
                &self.dir,
                Self::name(name)?,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )
            .map_err(|_| "queue_create_failed")?;
            // Restore exact requested private mode even under a restrictive umask.
            fchmod(&fd, Mode::RUSR | Mode::WUSR).map_err(|_| "queue_create_failed")?;
            Ok(File::from(fd))
        }
        pub(crate) fn replace(&self, stage: &str, target: &str) -> R<()> {
            self.open_file(stage)?;
            self.open_file(target)?;
            renameat(
                &self.dir,
                Self::name(stage)?,
                &self.dir,
                Self::name(target)?,
            )
            .map_err(|_| "queue_replace_failed")
        }
        pub(crate) fn remove(&self, name: &str) -> R<()> {
            self.open_file(name)?;
            unlinkat(&self.dir, Self::name(name)?, AtFlags::empty())
                .map_err(|_| "queue_remove_failed")
        }
        #[cfg(test)]
        fn load(&self) -> R<Vec<Job>> {
            Ok(self.load_state()?.0)
        }
        fn load_state(&self) -> R<(Vec<Job>, Vec<Schedule>)> {
            decode_state(
                &bounded_read(self.open_file("queue.v1")?).map_err(|_| "invalid_queue_data")?,
            )
        }
        fn init(&self) -> R<()> {
            if !self.empty()? {
                return Err("queue_directory_not_empty");
            }
            let mut f = self.create("queue.v1").map_err(|_| "queue_init_failed")?;
            f.write_all(HEADER.as_bytes())
                .and_then(|_| f.sync_all())
                .and_then(|_| self.dir.sync_all())
                .map_err(|_| "queue_init_failed")
        }
        fn save(&self, jobs: &[Job]) -> R<()> {
            let rule = self.load_state()?.1;
            self.save_state(jobs, &rule)
        }
        fn save_state(&self, jobs: &[Job], rule: &[Schedule]) -> R<()> {
            self.open_file("queue.v1")?;
            let mut f = self
                .create("queue.next")
                .map_err(|_| "queue_stage_exists_or_unavailable")?;
            f.write_all(encode_state(jobs, rule).as_bytes())
                .and_then(|_| f.sync_all())
                .map_err(|_| "queue_write_failed")?;
            self.replace("queue.next", "queue.v1")?;
            self.dir.sync_all().map_err(|_| "queue_commit_uncertain")
        }
        fn recover_stage(&self) -> R<bool> {
            if !self.present("queue.next")? {
                return Ok(false);
            }
            self.remove("queue.next")?;
            self.dir
                .sync_all()
                .map_err(|_| "queue_stage_recovery_failed")?;
            Ok(true)
        }
    }
    const SEALED_HEADER: &str = "gc-server-task-sealed-v1\n";
    const ARCHIVE: &str = "queue.archive.v1";
    const SUCCESSOR: &str = "next-queue";
    fn digest(raw: &str) -> R<String> {
        crate::readiness::queue_sha256(raw.as_bytes()).ok_or("queue_digest_unavailable")
    }
    fn validate_digest(s: &str) -> R<()> {
        if s.len() != 64
            || !s
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("invalid_queue_digest");
        }
        Ok(())
    }
    fn terminal(raw: &str) -> R<Vec<Job>> {
        let (jobs, rules) = decode_state(raw)?;
        if encode_state(&jobs, &rules) != raw {
            return Err("noncanonical_queue");
        }
        if !rules.is_empty() {
            return Err("stop_schedules_before_rollover");
        }
        if jobs.is_empty() {
            return Err("empty_queue");
        }
        if jobs
            .iter()
            .any(|j| matches!(j.state, State::Queued | State::Running))
        {
            return Err("pending_jobs");
        }
        Ok(jobs)
    }
    fn read_named(q: &Queue, name: &str) -> R<String> {
        bounded_read(q.open_file(name)?).map_err(|_| "invalid_queue_data")
    }
    fn write_new(q: &Queue, name: &str, raw: &str) -> R<()> {
        let mut f = q.create(name)?;
        f.write_all(raw.as_bytes())
            .and_then(|_| f.sync_all())
            .and_then(|_| q.dir.sync_all())
            .map_err(|_| "rollover_write_uncertain")?;
        if read_named(q, name)? != raw {
            return Err("rollover_readback_failed");
        }
        Ok(())
    }
    fn verify_sealed(q: &Queue, raw: &str) -> R<(String, Vec<Job>)> {
        let (d, payload) = raw
            .strip_prefix(SEALED_HEADER)
            .ok_or("queue_not_sealed")?
            .split_once('\n')
            .ok_or("invalid_sealed_queue")?;
        validate_digest(d).map_err(|_| "invalid_sealed_queue")?;
        let jobs = terminal(payload)?;
        if digest(payload)? != d || read_named(q, ARCHIVE)? != payload {
            return Err("queue_archive_mismatch");
        }
        Ok((d.into(), jobs))
    }
    fn archive_report(q: &Queue, raw: &str) -> R<String> {
        let (d, jobs) = verify_sealed(q, raw)?;
        let successor = q.present(SUCCESSOR)?;
        Ok(format!(
            r#"{{"schema":1,"state":"sealed","sha256":"{d}","jobs":[{}],"successor_entry_present":{successor},"successor_verified":false,"authenticated":false,"backup_recovery_verified":false,"history_deleted":false}}"#,
            jobs.iter().map(Job::json).collect::<Vec<_>>().join(",")
        ))
    }
    fn rollover(q: &Queue, action: &str, extra: &[&str], raw: &str) -> R<String> {
        match action {
            "archive-inspect" => archive_report(q, raw),
            "rollover-plan" | "seal" => {
                let jobs = terminal(raw)?;
                if q.present("queue.next")? {
                    return Err("queue_stage_exists_or_unavailable");
                }
                if q.present(SUCCESSOR)? {
                    return Err("successor_entry_exists");
                }
                let d = digest(raw)?;
                if q.present(ARCHIVE)? && read_named(q, ARCHIVE)? != raw {
                    return Err("queue_archive_mismatch");
                }
                if action == "rollover-plan" {
                    return Ok(format!(
                        r#"{{"schema":1,"state":"eligible_for_explicit_seal","sha256":"{d}","terminal_jobs":{},"execution_authorized":false,"history_deleted":false}}"#,
                        jobs.len()
                    ));
                }
                if d != extra[0] {
                    return Err("queue_expected_digest_mismatch");
                }
                if !q.present(ARCHIVE)? {
                    write_new(q, ARCHIVE, raw)?;
                }
                if read_named(q, ARCHIVE)? != raw || read_named(q, "queue.v1")? != raw {
                    return Err("queue_archive_mismatch");
                }
                // Sync even a matching archive reused after an interrupted seal.
                q.open_file(ARCHIVE)?
                    .sync_all()
                    .and_then(|_| q.dir.sync_all())
                    .map_err(|_| "rollover_write_uncertain")?;
                let sealed = format!("{SEALED_HEADER}{d}\n{raw}");
                write_new(q, "queue.next", &sealed)?;
                q.replace("queue.next", "queue.v1")?;
                q.dir.sync_all().map_err(|_| "queue_commit_uncertain")?;
                archive_report(q, &read_named(q, "queue.v1")?)
            }
            "successor" => {
                let (d, _) = verify_sealed(q, raw)?;
                if d != extra[0] {
                    return Err("queue_expected_digest_mismatch");
                }
                if q.present("queue.next")? {
                    return Err("queue_stage_exists_or_unavailable");
                }
                if q.present(SUCCESSOR)? {
                    return Err("successor_entry_exists");
                }
                rustix::fs::mkdirat(&q.dir, SUCCESSOR, Mode::RWXU)
                    .map_err(|_| "successor_create_failed")?;
                let fd = openat(
                    &q.dir,
                    SUCCESSOR,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|_| "successor_creation_uncertain")?;
                let dir = File::from(fd);
                let meta = dir.metadata().map_err(|_| "successor_creation_uncertain")?;
                if meta.uid() != q.uid || meta.mode() & 0o7777 != 0o700 {
                    return Err("successor_creation_uncertain");
                }
                flock(&dir, FlockOperation::NonBlockingLockExclusive)
                    .map_err(|_| "successor_creation_uncertain")?;
                let child = Queue { dir, uid: q.uid };
                if !child.empty()? {
                    return Err("successor_creation_uncertain");
                }
                // Marker precedes queue creation; partial successor is never automatically replayed.
                write_new(
                    &child,
                    "predecessor.v1",
                    &format!("gc-server-predecessor-v1\n{d}\n"),
                )?;
                write_new(&child, "queue.v1", HEADER)?;
                q.dir
                    .sync_all()
                    .map_err(|_| "successor_creation_uncertain")?;
                Ok(format!(
                    r#"{{"schema":1,"state":"successor_created","relative_directory":"{SUCCESSOR}","predecessor_sha256":"{d}","capacity":{MAX},"jobs":0,"schedules":0,"activation_automatic":false,"history_deleted":false}}"#
                ))
            }
            _ => Err("invalid_task_arguments"),
        }
    }

    const PREDECESSOR_HEADER: &str = "gc-server-predecessor-v1\n";
    const MAX_CHAIN: usize = 16;
    fn marker(d: &str) -> String {
        format!("{PREDECESSOR_HEADER}{d}\n")
    }
    fn open_successor(q: &Queue) -> R<Queue> {
        let fd = openat(
            &q.dir,
            SUCCESSOR,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| "successor_unavailable")?;
        let dir = File::from(fd);
        let m = dir.metadata().map_err(|_| "successor_unavailable")?;
        if !m.is_dir() || m.uid() != q.uid || m.mode() & 0o7777 != 0o700 {
            return Err("unsafe_successor_directory");
        }
        flock(&dir, FlockOperation::NonBlockingLockExclusive)
            .map_err(|_| "successor_busy_or_lock_failed")?;
        Ok(Queue { dir, uid: q.uid })
    }
    fn verify_marker(child: &Queue, d: &str) -> R<()> {
        if read_named(child, "predecessor.v1")? != marker(d) {
            return Err("predecessor_digest_mismatch");
        }
        Ok(())
    }
    fn child_entries(child: &Queue) -> R<(bool, bool)> {
        let mut has_marker = false;
        let mut has_queue = false;
        for e in Dir::read_from(&child.dir).map_err(|_| "successor_unavailable")? {
            let e = e.map_err(|_| "successor_unavailable")?;
            match e.file_name().to_bytes() {
                b"." | b".." => {}
                b"predecessor.v1" => has_marker = true,
                b"queue.v1" => has_queue = true,
                _ => return Err("successor_recovery_extra_entries"),
            }
        }
        Ok((has_marker, has_queue))
    }
    fn recover_successor(q: &Queue, raw: &str, expected: &str) -> R<String> {
        let (d, _) = verify_sealed(q, raw)?;
        if d != expected {
            return Err("queue_expected_digest_mismatch");
        }
        if q.present("queue.next")? {
            return Err("queue_stage_exists_or_unavailable");
        }
        let child = open_successor(q)?;
        let (has_marker, has_queue) = child_entries(&child)?;
        // Only resume an unambiguous prefix created by successor; never adopt an
        // unmarked queue or modify a nonempty queue or a malformed marker.
        if !has_marker && has_queue {
            return Err("successor_unmarked_queue");
        }
        if has_marker {
            verify_marker(&child, &d)?;
        }
        if has_queue && read_named(&child, "queue.v1")? != HEADER {
            return Err("successor_not_empty");
        }
        if !has_marker {
            write_new(&child, "predecessor.v1", &marker(&d))?;
        }
        // Sync the marker even when resuming after a previous interruption.
        child
            .open_file("predecessor.v1")?
            .sync_all()
            .map_err(|_| "successor_creation_uncertain")?;
        child
            .dir
            .sync_all()
            .map_err(|_| "successor_creation_uncertain")?;
        if !has_queue {
            write_new(&child, "queue.v1", HEADER)?;
        }
        child
            .open_file("queue.v1")?
            .sync_all()
            .and_then(|_| child.dir.sync_all())
            .and_then(|_| q.dir.sync_all())
            .map_err(|_| "successor_creation_uncertain")?;
        verify_marker(&child, &d)?;
        if read_named(&child, "queue.v1")? != HEADER {
            return Err("successor_creation_uncertain");
        }
        Ok(format!(
            r#"{{"schema":1,"state":"successor_empty_verified","predecessor_sha256":"{d}","marker_created":{},"queue_created":{},"activation_automatic":false,"history_deleted":false}}"#,
            !has_marker, !has_queue
        ))
    }
    fn lineage(q: Queue) -> R<String> {
        let mut chain = Vec::new();
        let mut current = q;
        let mut ancestors = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        let has_marker = current.present("predecessor.v1")?;
        for depth in 0..MAX_CHAIN {
            let m = current.dir.metadata().map_err(|_| "queue_unavailable")?;
            if !seen.insert((m.dev(), m.ino())) {
                return Err("lineage_directory_cycle");
            }
            if current.present("queue.next")? {
                return Err("lineage_uncommitted_stage");
            }
            let raw = read_named(&current, "queue.v1")?;
            if raw.starts_with(SEALED_HEADER) {
                let (d, jobs) = verify_sealed(&current, &raw)?;
                let next = current.present(SUCCESSOR)?;
                chain.push(format!(r#"{{"depth":{depth},"state":"sealed","jobs":{},"sha256":"{d}","successor_entry_present":{next}}}"#,jobs.len()));
                if !next {
                    return Ok(lineage_report(&chain, "sealed_tip", has_marker));
                }
                if depth + 1 == MAX_CHAIN {
                    return Err("lineage_depth_limit");
                }
                let child = open_successor(&current)?;
                verify_marker(&child, &d)?;
                // Retain all ancestor locks through the complete observation.
                ancestors.push(current);
                current = child;
            } else {
                let (jobs, rules) = decode_state(&raw)?;
                if encode_state(&jobs, &rules) != raw {
                    return Err("noncanonical_queue");
                }
                if current.present(SUCCESSOR)? {
                    return Err("active_queue_has_successor");
                }
                if current.present(ARCHIVE)? {
                    return Err("lineage_unfinished_seal");
                }
                chain.push(format!(
                    r#"{{"depth":{depth},"state":"active","jobs":{},"schedules":{}}}"#,
                    jobs.len(),
                    rules.len()
                ));
                return Ok(lineage_report(&chain, "active_tip", has_marker));
            }
        }
        Err("lineage_depth_limit")
    }
    fn lineage_report(chain: &[String], state: &str, has_marker: bool) -> String {
        format!(
            r#"{{"schema":1,"state":"{state}","generations":{},"verified_links":{},"chain":[{}],"start_predecessor_marker_present":{has_marker},"start_predecessor_verified":false,"authenticated":false,"rollback_detection_supported":false,"backup_recovery_verified":false,"history_deleted":false}}"#,
            chain.len(),
            chain.len() - 1,
            chain.join(",")
        )
    }

    // Task-specific lock ordering: root first, then each fixed successor.
    // Other private directory consumers deliberately retain their own semantics.
    fn lock_task_chain(path: &Path) -> R<(Queue, Vec<Queue>)> {
        if !path.is_absolute() || fs::canonicalize(path).ok().as_deref() != Some(path) {
            return Err("private_absolute_queue_required");
        }
        let mut root = path;
        let mut depth = 0;
        while root.file_name().is_some_and(|n| n == SUCCESSOR) {
            depth += 1;
            if depth >= MAX_CHAIN {
                return Err("lineage_depth_limit");
            }
            root = root.parent().ok_or("private_absolute_queue_required")?;
        }
        let mut q = Queue::lock(root)?;
        if q.present("predecessor.v1")? {
            return Err("detached_successor");
        }
        let mut ancestors = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        let m = q.dir.metadata().map_err(|_| "queue_unavailable")?;
        seen.insert((m.dev(), m.ino()));
        for _ in 0..depth {
            if q.present("queue.next")? {
                return Err("lineage_uncommitted_stage");
            }
            let raw = read_named(&q, "queue.v1")?;
            let (d, _) = verify_sealed(&q, &raw)?;
            let child = open_successor(&q)?;
            let m = child.dir.metadata().map_err(|_| "queue_unavailable")?;
            if !seen.insert((m.dev(), m.ino())) {
                return Err("lineage_directory_cycle");
            }
            verify_marker(&child, &d)?;
            ancestors.push(q);
            q = child;
        }
        Ok((q, ancestors))
    }
    fn guard_active(q: &Queue, raw: &str, action: &str) -> R<()> {
        if q.present(SUCCESSOR)? {
            return Err("active_queue_has_successor");
        }
        if q.present(ARCHIVE)? {
            // A terminal archive may be a prefix of an interrupted seal.
            // Preserve that exact committed payload until sealing is completed.
            if read_named(q, ARCHIVE)? != raw {
                return Err("queue_archive_mismatch");
            }
            terminal(raw)?;
            if !matches!(action, "recover" | "list" | "capacity" | "schedule-status") {
                return Err("queue_seal_pending");
            }
        }
        Ok(())
    }

    fn id(s: &str) -> R<u64> {
        let n = s.parse::<u64>().map_err(|_| "invalid_task_id")?;
        if n == 0 || n > MAX as u64 || n.to_string() != s {
            return Err("invalid_task_id");
        }
        Ok(n)
    }
    fn result(j: &Job) -> String {
        format!(r#"{{"schema":1,"job":{},"host_mutation":false}}"#, j.json())
    }
    pub fn execute(args: &[&str]) -> R<String> {
        let (action, path, extra) = match args {
            [action, path, rest @ ..] => (*action, *path, rest),
            _ => return Err("invalid_task_arguments"),
        };
        // Validate the entire request before opening or modifying queue state.
        match (action, extra) {
            (
                "init" | "list" | "run-next" | "recover" | "schedule-status" | "schedule-tick"
                | "schedule-stop" | "capacity" | "checkpoint",
                [],
            ) => {}
            ("rollover-plan" | "archive-inspect" | "lineage", []) => {}
            ("seal" | "successor" | "successor-recover", [expected]) => validate_digest(expected)?,
            ("schedule-stop", [kind]) => {
                Kind::parse(kind)?;
            }
            ("schedule-set", [kind, interval]) => {
                Kind::parse(kind)?;
                schedule_interval(interval)?;
            }
            ("submit", [kind]) => {
                Kind::parse(kind)?;
            }
            ("cancel", [n]) => {
                id(n)?;
            }
            _ => return Err("invalid_task_arguments"),
        }
        // Explicit forward audit retains its historical ability to start at any generation.
        if action == "lineage" {
            return lineage(Queue::lock(Path::new(path))?);
        }
        let (q, ancestors) = lock_task_chain(Path::new(path))?;
        if matches!(action, "successor" | "successor-recover") && ancestors.len() + 1 >= MAX_CHAIN {
            return Err("lineage_depth_limit");
        }
        let _ancestor_locks = ancestors;
        if action == "init" && q.present("queue.v1")? {
            let raw = read_named(&q, "queue.v1")?;
            if raw.starts_with(SEALED_HEADER) {
                return Err("queue_sealed");
            }
        }
        if action == "init" {
            q.init()?;
            return Ok(r#"{"schema":1,"initialized":true}"#.into());
        }
        let raw = read_named(&q, "queue.v1")?;
        if action == "successor-recover" {
            return recover_successor(&q, &raw, extra[0]);
        }
        if matches!(
            action,
            "rollover-plan" | "seal" | "archive-inspect" | "successor"
        ) {
            return rollover(&q, action, extra, &raw);
        }
        if raw.starts_with(SEALED_HEADER) {
            return Err("queue_sealed");
        }
        guard_active(&q, &raw, action)?;
        let (mut jobs, mut rules) = decode_state(&raw)?;
        if action == "capacity" || action == "checkpoint" {
            let raw = bounded_read(q.open_file("queue.v1")?).map_err(|_| "invalid_queue_data")?;
            let (records, active) = decode_state(&raw)?;
            let pending = records
                .iter()
                .filter(|j| matches!(j.state, State::Queued | State::Running))
                .count();
            let stage = q.present("queue.next")?;
            let exists = q.present("queue.checkpoint.v1")?;
            if action == "checkpoint" {
                if stage {
                    return Err("queue_stage_exists_or_unavailable");
                }
                if exists {
                    return Err("queue_checkpoint_exists");
                }
                let mut f = q.create("queue.checkpoint.v1")?;
                f.write_all(raw.as_bytes())
                    .and_then(|_| f.sync_all())
                    .and_then(|_| q.dir.sync_all())
                    .map_err(|_| "queue_checkpoint_uncertain")?;
            }
            let checkpoint = if exists || action == "checkpoint" {
                let copy = bounded_read(q.open_file("queue.checkpoint.v1")?)
                    .map_err(|_| "invalid_queue_checkpoint")?;
                decode_state(&copy)?;
                if copy == raw {
                    "matches_current"
                } else {
                    "differs_from_current"
                }
            } else {
                "not_created"
            };
            if action == "checkpoint" && checkpoint != "matches_current" {
                return Err("queue_checkpoint_readback_failed");
            }
            return Ok(format!(
                r#"{{"schema":1,"capacity":{MAX},"jobs":{},"remaining_slots":{},"pending_jobs":{pending},"terminal_jobs":{},"active_schedules":{},"uncommitted_stage_present":{stage},"checkpoint_state":"{checkpoint}","pruning_supported":false,"backup_recovery_verified":false,"host_mutation":false}}"#,
                records.len(),
                MAX - records.len(),
                records.len() - pending,
                active.len()
            ));
        }
        if action.starts_with("schedule-") {
            return match action {
                "schedule-status" => Ok(schedule_report(&rules, "observed", None)),
                "schedule-set" => {
                    let kind = Kind::parse(extra[0])?;
                    if rules.iter().any(|r| r.kind == kind) {
                        return Err("schedule_already_configured");
                    }
                    let now = clock()?;
                    if rules.iter().any(|r| now < r.last) {
                        return Err("schedule_clock_regressed");
                    }
                    rules.push(Schedule::new(kind, schedule_interval(extra[1])?, now)?);
                    rules.sort_by_key(|r| r.kind != Kind::Snapshot);
                    q.save_state(&jobs, &rules)?;
                    Ok(schedule_report(&rules, "configured", None))
                }
                "schedule-stop" => {
                    let before = rules.len();
                    if let [kind] = extra {
                        let kind = Kind::parse(kind)?;
                        rules.retain(|r| r.kind != kind);
                    } else {
                        rules.clear();
                    }
                    if rules.len() != before {
                        q.save_state(&jobs, &rules)?;
                    }
                    Ok(schedule_report(&rules, "stopped", None))
                }
                "schedule-tick" => {
                    let now = if rules.is_empty() { 0 } else { clock()? };
                    let (choice, decision) = next_rule(&rules, now, &jobs)?;
                    let Some(i) = choice else {
                        return Ok(schedule_report(&rules, decision, None));
                    };
                    let r = rules[i];
                    rules[i] = Schedule::new(r.kind, r.interval, now)?;
                    let j = Job {
                        id: jobs.len() as u64 + 1,
                        kind: r.kind,
                        state: State::Queued,
                        outcome: "none",
                    };
                    let out = schedule_report(&rules, "enqueued", Some(&j));
                    jobs.push(j);
                    q.save_state(&jobs, &rules)?;
                    Ok(out)
                }
                _ => Err("invalid_task_arguments"),
            };
        }
        match action {
            "list" => Ok(format!(
                r#"{{"schema":1,"capacity":{MAX},"jobs":[{}]}}"#,
                jobs.iter().map(Job::json).collect::<Vec<_>>().join(",")
            )),
            "submit" => {
                if jobs.len() == MAX {
                    return Err("queue_capacity");
                }
                let j = Job {
                    id: jobs.len() as u64 + 1,
                    kind: Kind::parse(extra[0])?,
                    state: State::Queued,
                    outcome: "none",
                };
                let out = result(&j);
                jobs.push(j);
                q.save(&jobs)?;
                Ok(out)
            }
            "cancel" => {
                let n = id(extra[0])?;
                let j = jobs
                    .iter_mut()
                    .find(|j| j.id == n)
                    .ok_or("task_not_found")?;
                if j.state != State::Queued {
                    return Err("task_not_queued");
                }
                j.state = State::Cancelled;
                let out = result(j);
                q.save(&jobs)?;
                Ok(out)
            }
            "recover" => {
                let stage = q.recover_stage()?;
                let mut count = 0;
                for j in &mut jobs {
                    if j.state == State::Running {
                        j.state = State::Interrupted;
                        count += 1;
                    }
                }
                if count > 0 {
                    q.save(&jobs)?;
                }
                Ok(format!(
                    r#"{{"schema":1,"interrupted":{count},"discarded_uncommitted_stage":{stage},"automatically_retried":false}}"#
                ))
            }
            "run-next" => {
                if jobs.iter().any(|j| j.state == State::Running) {
                    return Err("recovery_required");
                }
                let Some(i) = jobs.iter().position(|j| j.state == State::Queued) else {
                    return Ok(r#"{"schema":1,"job":null}"#.into());
                };
                jobs[i].state = State::Running;
                q.save(&jobs)?;
                let (state, outcome) = match jobs[i].kind {
                    Kind::Snapshot => {
                        if snapshot().is_ok() {
                            (State::Completed, "snapshot_observed")
                        } else {
                            (State::Failed, "unavailable")
                        }
                    }
                    Kind::Diagnose => (State::Completed, evidence::collect().state()),
                };
                jobs[i].state = state;
                jobs[i].outcome = outcome;
                let out = result(&jobs[i]);
                q.save(&jobs)?;
                Ok(out)
            }
            _ => Err("invalid_task_arguments"),
        }
    }
    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn descriptor_survives_directory_rename() {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            let base = std::env::temp_dir().join(format!(
                "gc-private-anchor-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::DirBuilder::new().mode(0o700).create(&base).unwrap();
            let original = base.join("original");
            let moved = base.join("moved");
            fs::DirBuilder::new().mode(0o700).create(&original).unwrap();
            let q = Queue::lock(&original).unwrap();
            q.init().unwrap();
            fs::rename(&original, &moved).unwrap();
            fs::DirBuilder::new().mode(0o700).create(&original).unwrap();
            fs::write(original.join("queue.v1"), b"untouched").unwrap();
            fs::set_permissions(original.join("queue.v1"), fs::Permissions::from_mode(0o600))
                .unwrap();
            q.save(&[Job {
                id: 1,
                kind: Kind::Snapshot,
                state: State::Queued,
                outcome: "none",
            }])
            .unwrap();
            assert_eq!(q.load().unwrap().len(), 1);
            assert_eq!(fs::read(original.join("queue.v1")).unwrap(), b"untouched");
            assert!(fs::read_to_string(moved.join("queue.v1"))
                .unwrap()
                .contains("snapshot"));
            assert!(Queue::lock(&moved).is_err());
            assert!(q.create("../escape").is_err());
            drop(q);
            fs::remove_dir_all(base).unwrap();
        }

        #[test]
        fn schedule_format_and_legacy() {
            let r = Schedule::new(Kind::Snapshot, 60, 100).unwrap();
            let data = encode_state(&[], &[r]);
            assert_eq!(
                data,
                "gc-server-task-queue-v2\nschedule\tsnapshot\t60\t100\t160\n"
            );
            assert_eq!(decode_state(&data).unwrap().1, vec![r]);
            assert!(decode_state(HEADER).unwrap().1.is_empty());
            for s in [
                "schedule\tsnapshot\t59\t100\t159",
                "schedule\tsnapshot\t60\t0100\t160",
                "schedule\tsnapshot\t60\t100\t161",
                "schedule\tshell\t60\t100\t160",
                "schedule\tsnapshot\t86401\t100\t86501",
            ] {
                assert!(Schedule::parse(s).is_err());
            }
            assert!(Schedule::new(Kind::Snapshot, 60, u64::MAX).is_err());
        }
        #[test]
        fn dual_rules_and_fair_selection() {
            let a = Schedule::new(Kind::Snapshot, 60, 100).unwrap();
            let b = Schedule::new(Kind::Diagnose, 60, 90).unwrap();
            let rules = [a, b];
            let data = encode_state(&[], &rules);
            assert!(data.starts_with(DUAL_HEADER));
            assert_eq!(decode_state(&data).unwrap().1, rules);
            assert!(decode_state(&encode_state(&[], &[b, a])).is_err());
            assert!(decode_state(&encode_state(&[], &[a, a])).is_err());
            assert_eq!(next_rule(&rules, 160, &[]), Ok((Some(1), "enqueue")));
            let pending = Job {
                id: 1,
                kind: Kind::Diagnose,
                state: State::Queued,
                outcome: "none",
            };
            assert_eq!(next_rule(&rules, 160, &[pending]), Ok((Some(0), "enqueue")));
            assert_eq!(next_rule(&rules, 99, &[]), Err("schedule_clock_regressed"));
            assert_eq!(
                next_rule(
                    &[a, Schedule::new(Kind::Diagnose, 60, 100).unwrap()],
                    160,
                    &[]
                ),
                Ok((Some(0), "enqueue"))
            );
        }

        #[test]
        fn schedule_decisions() {
            let r = Schedule::new(Kind::Snapshot, 60, 100).unwrap();
            assert_eq!(r.decision(99, &[]), Err("schedule_clock_regressed"));
            assert_eq!(r.decision(159, &[]), Ok("not_due"));
            assert_eq!(r.decision(160, &[]), Ok("enqueue"));
            let j = Job {
                id: 1,
                kind: Kind::Snapshot,
                state: State::Queued,
                outcome: "none",
            };
            assert_eq!(
                r.decision(10000, std::slice::from_ref(&j)),
                Ok("pending_job")
            );
            let jobs = vec![
                Job {
                    state: State::Completed,
                    outcome: "snapshot_observed",
                    ..j
                };
                MAX
            ];
            assert_eq!(r.decision(10000, &jobs), Err("queue_capacity"));
        }

        #[test]
        fn rollover_only_terminal_canonical() {
            assert!(terminal(HEADER).is_err());
            assert_eq!(
                terminal("gc-server-task-queue-v1\n1\tsnapshot\tqueued\tnone\n").unwrap_err(),
                "pending_jobs"
            );
            assert_eq!(
                terminal("gc-server-task-queue-v1\n01\tsnapshot\tcancelled\tnone\n").unwrap_err(),
                "noncanonical_queue"
            );
            let j = terminal("gc-server-task-queue-v1\n1\tsnapshot\tcancelled\tnone\n").unwrap();
            assert_eq!(j.len(), 1);
            let rule = Schedule::new(Kind::Snapshot, 60, 100).unwrap();
            assert_eq!(
                terminal(&encode_state(&j, &[rule])).unwrap_err(),
                "stop_schedules_before_rollover"
            );
        }
        #[test]
        fn rollover_digest_full_queue() {
            let jobs = (1..=128)
                .map(|id| Job {
                    id,
                    kind: Kind::Diagnose,
                    state: State::Completed,
                    outcome: "no_flagged_findings",
                })
                .collect::<Vec<_>>();
            let raw = encode(&jobs);
            assert!(raw.len() > 4096 && raw.len() <= 8192);
            assert_eq!(terminal(&raw).unwrap().len(), 128);
            assert_eq!(digest(&raw).unwrap().len(), 64);
            assert!(validate_digest(&"0".repeat(64)).is_ok());
            assert!(validate_digest(&"A".repeat(64)).is_err());
        }

        #[test]
        fn roundtrip() {
            let j = decode("gc-server-task-queue-v1\n1\tdiagnose\tcompleted\tattention\n").unwrap();
            assert_eq!(
                encode(&j),
                "gc-server-task-queue-v1\n1\tdiagnose\tcompleted\tattention\n"
            );
        }
        #[test]
        fn corrupt() {
            for s in [
                "bad",
                "gc-server-task-queue-v1\n1\tshell\tqueued\tnone\n",
                "gc-server-task-queue-v1\n2\tsnapshot\tqueued\tnone\n",
                "gc-server-task-queue-v1\n1\tsnapshot\tcompleted\tattention\n",
                "gc-server-task-queue-v1\n1\tsnapshot\tqueued\tnone",
            ] {
                assert!(decode(s).is_err());
            }
        }
        #[test]
        fn multiple_running() {
            assert!(decode(
                "gc-server-task-queue-v1\n1\tsnapshot\trunning\tnone\n2\tdiagnose\trunning\tnone\n"
            )
            .is_err());
        }
        #[test]
        fn id_bounds() {
            for s in ["0", "129", "../1", "01", "-1"] {
                assert!(id(s).is_err());
            }
        }
        #[test]
        fn deny_before_open() {
            assert_eq!(execute(&["submit", "/", "shell"]), Err("invalid_task_kind"));
            assert_eq!(
                execute(&["run-next", "/", "extra"]),
                Err("invalid_task_arguments")
            );
        }
    }
}
#[cfg(target_os = "linux")]
pub use linux::execute;
#[cfg(target_os = "linux")]
pub(crate) use linux::Queue as PrivateDir;
#[cfg(not(target_os = "linux"))]
pub fn execute(_: &[&str]) -> Result<String, &'static str> {
    Err("unsupported_platform")
}
