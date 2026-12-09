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
        fn load(&self) -> R<Vec<Job>> {
            decode(&bounded_read(self.open_file("queue.v1")?).map_err(|_| "invalid_queue_data")?)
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
            self.open_file("queue.v1")?;
            let mut f = self
                .create("queue.next")
                .map_err(|_| "queue_stage_exists_or_unavailable")?;
            f.write_all(encode(jobs).as_bytes())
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
            ("init" | "list" | "run-next" | "recover", []) => {}
            ("submit", [kind]) => {
                Kind::parse(kind)?;
            }
            ("cancel", [n]) => {
                id(n)?;
            }
            _ => return Err("invalid_task_arguments"),
        }
        let q = Queue::lock(Path::new(path))?;
        if action == "init" {
            q.init()?;
            return Ok(r#"{"schema":1,"initialized":true}"#.into());
        }
        let mut jobs = q.load()?;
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
