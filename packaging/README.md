---
title: 'Packaging'
author: Rwx-G
---

# Packaging

What the Debian package installs beside the executables. Story 5.4 ships these files and their check;
Story 5.7 builds the package, which puts them in place, makes the directories below and enables the units.
Until then the release gates install them (`install_shipped` in `ci/vm/gates/common.sh`).

| File | Installed as |
|---|---|
| `systemd/*` | `/usr/lib/systemd/system/` |
| `sysusers.d/vilicus.conf` | `/usr/lib/sysusers.d/vilicus.conf` |
| `chrony/vilicus.conf` | `/etc/chrony/conf.d/vilicus.conf` |
| `lib/clock-check` | `/usr/lib/vilicus/clock-check` |

## The profile

`ci/unit_profiles.toml` declares every line of every unit file, and `ci/check_units.py` fails on any
difference: a change to a unit is a change to both files. Its rules also refuse a declaration weakened together
with its unit, but for the few keys it names, which the review of a change judges. No drop-in and no polkit rule is shipped.

## Units without a process

The Gateway, the audit writer and the egress proxy are placeholders in this version: their units run, and
the process does nothing but say so. Neither `vilicus-ai@` nor `vilicus-plugin@` has anything to run. Each of
these units says it in its `Description=`. `vilicus-gateway.socket` must not be enabled before the Gateway
exists (Story 7.1).

## Stopping and starting

Act on `vilicus.target`: `systemctl restart vilicus.target`, `systemctl stop vilicus.target`. systemd then does
it in one job, in which the Core ends before the audit writer that records its last actions. A stop returns once every
member ended; a start returns before they are ready, so ask `systemctl status 'vilicus-*'`. The host's own stop
keeps that order too. `systemctl stop` with several names makes a job of each: `systemctl stop vilicus-audit
vilicus-core` ends the audit writer while the Core still works.

The target holds the Core, the Gateway and its socket, the audit writer, the egress proxy and the units
helper's socket. The AI processes and the plugins are not in it: the Core has them started, and they stop with
the Core. `vilicus-clock-wait.service` runs once for each boot and has nothing to stop. A member that fails, or is
restarted by name, leaves the others running: the audit writer can restart without locking every member.

A member that fails is started again for as long as it fails, 30 seconds apart at most. `systemctl status` shows
it as `activating (auto-restart)`, not as `failed`, and the journal has each failure.

## What the installation must make

- `/var/lib/vilicus`, of `vilicus-core`, mode 0711, and `/var/lib/vilicus/audit`, of `vilicus-audit`, mode
  0700. Without them the Core and the audit writer do not start.
- `/usr/lib/vilicus/vilicus-units`, of root, which nobody else may write.
- No user of the host named `va-*` or `vp-*`: systemd would run an instance under it.

## chrony is required

The host's clock must be kept by chrony, with the limits of `chrony/vilicus.conf`, for two reasons.

**The rate.** The Core counts its security delays on a clock whose rate the time daemon sets (D165). A
hostile time server can keep that daemon speeding the clock up, which shortens a delay without any sign of
it. `maxslewrate 500` and `maxdrift 500` bound the two corrections chrony makes, so a delay ends 0.1 % early
at most: a minute and a half for 24 hours, ten minutes for 7 days. `maxslewrate` alone does not do it: with a
time server that ran 5 % fast, the clock of a Debian 13 guest ran 5 % fast under that line alone.
`systemd-timesyncd` has no such setting: it can shorten a delay by about 1.3 %, 18 minutes for 24 hours and
2 hours for 7 days.

A later line of the administrator, or a `chrony.conf` that no longer reads `conf.d`, undoes the limits without
a word. `/usr/lib/vilicus/clock-check`, run as root, warns of either and of a chrony that does not run. chrony reads its files
when it starts: restart it once the limits are installed or changed, then run the check. Nothing repeats the
check later.

**A large offset.** Under these limits chrony corrects 1.8 seconds in an hour: ten minutes take two weeks, and an
hour takes 83 days. Debian's configuration sets the clock at once only for an offset above a second in the first three
updates after chrony starts. For one found later, run `chronyc makestep` as root. This does not shorten a
security delay, which does not follow the time of day (D165).

**The start.** `vilicus-clock-wait.service` has the Core wait at the first start after a boot until chrony
has set the clock, for 60 seconds at most, so that a host without a battery-backed clock does not start in the
past. On a host without network the Core starts a minute later, once for each boot, on the clock the host has.
The host's own timers that
follow `time-sync.target` wait with it. Without chrony it does not wait. `systemd-time-wait-sync.service` must stay disabled: it waits for
`systemd-timesyncd`, without a bound.
