# Memory limits for Android emulators

`tools/gc_emulator.py`, installed as `gc-emulator`, gives every Android emulator its own memory limit. It is one Python file with no dependencies, for any Linux server with systemd and the Android SDK.

## Why

An emulator started from another program shares that program's fate. When a server runs out of memory, Linux ends one process, and systemd may then stop everything that belongs to the same service. One emulator too many can therefore end the others, and the work beside them.

## What it does

```bash
gc-emulator start AVD --port 5590 -- -no-window -no-audio   # refuses while too little memory is free
gc-emulator protect                                         # limits emulators that were started another way
gc-emulator list
gc-emulator stop 5590                                       # only one that `start` started
```

| Setting | Value |
| --- | --- |
| Limit for one emulator | The phone's memory plus 2,560 MB, and 512 MB of swap |
| Counted for a new emulator | The phone's memory plus 1,536 MB. One with 2,048 MB was measured at about 3,500 MB |
| Kept free for the server | 1,536 MB, after counting what running emulators may still take |
| Who ends first when memory is short | The emulator, before anything else |

Past its limit, only that emulator ends. `protect` moves a running emulator, and whatever it started, into its own group without a restart. It never sets a limit below what is in use, and never ends an emulator itself.

## Install

```bash
install -m 700 tools/gc_emulator.py ~/.local/bin/gc-emulator
install -m 600 tools/systemd/gc-emulator-protect.* ~/.config/systemd/user/
systemctl --user daemon-reload && systemctl --user enable --now gc-emulator-protect.timer
```

The timer runs `protect` every minute. To turn it off: `systemctl --user disable --now gc-emulator-protect.timer`. Running emulators keep their limit until they stop.

## Limits

- An emulator started directly is unprotected for up to a minute, and nothing checks the free memory first. Use `start` where possible.
- Memory that an emulator took before `protect` stays counted where it was. The limit covers what it takes afterward.
- It covers the emulators of one account.

## Tested

Ten isolated tests in `tests/gc_emulator.py`. On a real server with systemd, a small stand-in process was moved into its own group, went past its limit and ended, while the service that had started it kept running. A real emulator has not been pushed past its limit.
