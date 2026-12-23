# Attention, failed services, timers and restart checks

Four read-only commands answer everyday questions about one Linux server. They change nothing, send nothing and need no administrator rights.

| Command | Question it answers |
| --- | --- |
| `gc-server attention` | What needs attention now, most urgent first? |
| `gc-server service failures` | Which services failed, how and since when? |
| `gc-server service timers` | Which scheduled jobs are late, stuck or failing? |
| `gc-server host restart-check` | Is a restart needed, and what would it erase? |

## `attention`

Combines the checks below with root disk use and current memory, processor and disk strain. Each finding has a severity, a short sentence and the command that shows the detail.

| Finding | Severity |
| --- | --- |
| `storage_low` | warning from 80% used, critical from 90% |
| `resources_strained` | follows `health check` |
| `services_failed` | warning |
| `schedules_not_running` | warning |
| `restart_needed` | notice |

`nothing_found` means that these checks found nothing. It is not a statement that the server is healthy. A check that could not run is listed in `not_checked`, and the result is then never `nothing_found`.

The list contains counts, not unit names. The rules are fixed; no AI model is used.

## `service failures`

Reads the system service manager and the current user's own service manager. A manager that cannot be reached is shown as `unavailable`, and the coverage becomes `partial`. The manager's own failure count must agree with the list, so an empty list is a real answer.

## `service timers`

Lists only timers with an issue. The others are counted.

| Issue | Meaning |
| --- | --- |
| `overdue` | The planned time passed more than five minutes ago and the job is not running |
| `no_next_run` | The timer is active but has nothing planned |
| `running_over_24_hours` | A one-time job has not ended, so its timer cannot start it again |
| `last_run_failed` | The job's most recent run failed |
| `timer_failed` | The timer itself failed |

A timer that was meant to run once is counted as `finished`. A job without any timer cannot be found this way.

## `host restart-check`

- Compares the running kernel with the newest bootable kernel of the same type in `/boot`. Leftover module folders are ignored.
- Reads the restart flag that Debian and Ubuntu set after some updates, with the package names.
- If `/tmp` is kept in memory, reports how much it holds, because a restart erases it.

If neither source can decide, the state is `unknown`. The check does not look for running programs that still use old libraries, because that needs administrator rights. It never authorizes a restart.

## Privacy

`service failures` and `service timers` include unit names, and set `identity_included` to `true`. Unit names can describe private services, so review the output before you share it. The other two commands do not include unit names. `host restart-check` includes kernel and package names.

## Exit codes

0 for a report, 1 when no source was available and 2 for invalid arguments. Findings do not change the exit code.

## Tests

`tests/attention.py` compares the results with `systemctl`'s own tables and with the filesystem. Unit tests cover dates, time spans, lateness limits, both clocks, malformed input and kernel ordering.
