# Automatic cleanup

`tools/gc_reclaim.py`, installed as `gc-reclaim`, keeps a server from running out of storage or memory. It is one Python file with no dependencies. It finds out by itself what a server has, so the same file works on any Linux server with systemd.

## When it acts

A timer checks every 10 minutes. Most checks only read two numbers and stop.

| Situation | What happens |
| --- | --- |
| Drive below 80 percent | One cleanup a day, between 01:00 and 04:00 server time |
| 80 to 89 percent | Cleanup now, then at most every 6 hours |
| 90 percent or more | Cleanup at the next check, whatever the wait was before, then at most every hour, and an alert. Replaced Cargo build folders may go too |
| A cleanup that gains under 200 MB | The wait doubles each time, up to one day, or 16 hours at 90 percent or more. Falling below 90 percent ends that longer wait |
| Memory really short | Idle build daemons are stopped; if none are found for about 30 minutes, an alert names the largest programs |

A state is left only when use is 2 points below its limit. Memory is short when under 10 percent is available, when programs wait for memory 20 percent of the time, or when swap is 85 percent full and under 25 percent of memory is available. Low free memory alone is normal, so caches are never dropped.

## What it may remove

- Go build cache files unused for 2 days, or 1 day while the drive is filling.
- Unused Docker build cache of the same age.
- Docker and Podman images with no name, no digest and no container that are older than 1 day. Removal is by exact ID and never forced.
- Build folders that Git ignores, in Git work folders idle for 7 or more days, or 2 or more days while the drive is at 80 percent or more.
- Only at 90 percent or more: a Cargo build folder that a newer one in the same folder has replaced, when none of its files was written or read for 1 day. Its name does not matter and it may lie outside Git, because Cargo marks its own output. Inside Git it must be ignored. The newest one always stays, whatever its age.

## What it never touches

Volumes, databases, backups, named images, containers, source, uncommitted work, other drives and mounted folders. A build folder also stays when it is in use, is mounted in a container, is a link, or holds a Git repository, a key, settings or a finished package. If a container engine does not answer, build folders stay and the run is reported as unfinished. Everything is checked again right before removal.

A replaced Cargo folder also stays when a running program, a service or a scheduled job names it. Its removal holds the locks of Cargo, so no build can start in it.

To keep a folder, put an empty file named `.gc-keep` in it or in its work folder. To keep an image, give it the label `gc.keep`.

## Memory

It sends a normal stop signal to Gradle and Kotlin build daemons of its own account, and only after 15 minutes with under 1 percent CPU, no client and no working child program. The next build starts a new one. It stops nothing else.

## Use

```
python3 -I -B tools/gc_reclaim.py install   # install for this account and start the timer
gc-reclaim status                           # use, state and the last runs
gc-reclaim run                              # show what could go; changes nothing
gc-reclaim run --apply                      # clean now
gc-reclaim run --full                       # show what could go at 90 percent or more
```

Install it on every new server when the server is set up. Lingering must be on for the account, or the timer stops at sign-out.

To turn it off, run `systemctl --user disable --now gc-reclaim.timer`. Removed files are not kept, because each can be rebuilt or downloaded again. `~/.local/state/gc-reclaim/` holds the history: `runs.jsonl` and `removed.tsv`.

## Limits

It runs as a normal account, so it does not clean system logs, system packages or other accounts. It does not delete anything that needs a decision; it sends an alert instead.

Whether a file was read is known only to the day on most drives, and not at all on a drive mounted with `noatime`. There, only writes count. A replaced folder can always be built again.
