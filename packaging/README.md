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
difference. The check also holds the lines it asks of each unit, so a unit weakened together with its
declaration fails too: a change to a unit is a change to all three. The review of a change judges what the check
does not: `Description=`, and how large a time, a limit or another number marked `*` there is. No drop-in and no
polkit rule is shipped.

## Units without a process

The Gateway and the audit writer are placeholders in this version: their units run, and the process does nothing
but say so. Neither `vilicus-ai@` nor `vilicus-plugin@` has anything to run. Each of these units says it in its
`Description=`. `vilicus-gateway.socket` must not be enabled before the Gateway exists (Story 7.1).

## Stopping and starting

Act on `vilicus.target`: `systemctl restart vilicus.target`, `systemctl stop vilicus.target`. systemd then does
it in one job, in which the Core ends before the audit writer that records its last actions. A stop returns once every
member ended; a start returns before they are ready, so ask `systemctl status 'vilicus-*'`. The host's own stop
keeps that order too. `systemctl stop` with several names makes a job of each: `systemctl stop vilicus-audit
vilicus-core` ends the audit writer while the Core still works.

The target holds the Core, the Gateway and its socket, the audit writer, the egress proxy and the two sockets
of the units helper. The AI processes and the plugins are not in it: the Core has them started, and they stop with
the Core. `vilicus-clock-wait.service` runs once for each boot and has nothing to stop. A member that fails, or is
restarted by name, leaves the others running: the audit writer can restart without locking every member.

A service of the target that fails is started again for as long as it fails, after a delay that grows
exponentially from 1 to 30 seconds: 1, 2, 4, 8, 15, then 30. Each failure is in the journal; `systemctl status`
shows `activating (auto-restart)`, not `failed`.

- The delay does not shrink after a healthy time. After a series of failures, `systemctl restart vilicus.target`
  brings it back to 1 second.
- A socket is not started again by itself: one that fails stays down until the target is started again, or for
  the units helper's socket the Core.
- An attacker who can make a service fail may try again without end, every 30 seconds.
- Each such restart of the Core also starts an audit writer that was stopped by name.

## The host's CLI

`vilicus <noun> <verb>`, as root, asks the Core that runs. It needs a terminal when it has a question, and takes
no secret from an argument, a variable, a file or a pipe. Before it sends anything it checks that the Core's own
unit listens on the administration socket: when it refuses, look at `journalctl -u vilicus-core` before you try
again.

`vilicus clock acknowledge` ends a suspension of the security delays. It shows why and since when they are
suspended, and the clock of the host: set that clock right first. If the clock moves again by more than a
minute, or the Core restarts, while the question waits, nothing is acknowledged: run the command again.

A command that did what it was asked ends with status 0, one that was not understood with 2 and the usage, and
anything else with 1, "there is nothing to acknowledge" included.

If a command that asked for a secret is killed with `SIGKILL`, the terminal may stay without echo: `stty echo`
brings it back.

## The address filter is required

`IPAddressDeny=` does nothing on a host whose kernel or container cannot attach the filter, and systemd starts
the units all the same. So each start of the Core first runs `vilicus-filter-probe.service`, which has that line,
and `vilicus-filter-witness.service`, which has not: the first must be refused by the kernel when it sends a
datagram to the second, and the second must not hear it. While that fails the Core does not start, and
`journalctl -u vilicus-filter-probe -u vilicus-filter-witness` says why. The check is made again after 1, 2, 4, 8,
15, then every 30 seconds, and the Core starts by itself once it passes. Until then:

- The Core raises no alert: it does not run. `systemctl status vilicus-filter-probe` shows
  `activating (auto-restart)`, and `systemctl list-jobs` the start of the Core that waits.
- `systemctl start vilicus-core` waits as long. Add `--no-block`, or act on the target, which does not wait.

A filter lost while the Core runs is seen at its next start. `systemctl restart vilicus-filter-probe` or a stop of it
restarts or stops the Core, which locks every partition: use `systemctl start`, which makes the check and leaves the
Core alone.

## The egress proxy and the network of the host

- The group `vilicus-egress` opens the sockets of the proxy. The units that may use them have it; add no user to it.
- The proxy asks the DNS servers of `/etc/resolv.conf`, or those behind `systemd-resolved`. After installing or
  removing a manager of that file, `systemd-resolved` or NetworkManager for two, restart the proxy: it does not see a
  directory that was not there when it started.
- A host whose only DNS server is at a loopback or a link-local address, and is not `systemd-resolved`, needs
  another one.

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

A later line of the administrator, a `chrony.conf` that no longer reads `conf.d`, or an option given to chronyd
in `/etc/default/chrony` undoes the limits without a word. `/usr/lib/vilicus/clock-check`, run as root, warns of
each, of a chrony that does not run, and of files changed since it started, which it has not read: restart
chrony once the limits are installed or changed, then run the check. Nothing repeats the check later.

**A large offset.** Under these limits chrony corrects 1.8 seconds in an hour: ten minutes take two weeks, and an
hour takes 83 days. Debian's configuration sets the clock at once only for an offset above a second in the first
three updates after chrony starts. For one found later, run `chronyc makestep` as root. This shortens no
security delay. But when the step is above 60 seconds and a security delay is pending, the Core doubts its
clocks: the delays and tier 2 are suspended, and every adult is alerted, until an adult acknowledges it or root runs `vilicus clock acknowledge` (D165).

**The start.** `vilicus-clock-wait.service` has the Core wait at the first start after a boot until chrony
has set the clock, for 60 seconds at most, so that a host without a battery-backed clock does not start in the
past. On a host without network the Core starts a minute later, once for each boot, on the clock the host has.
The host's own timers that follow `time-sync.target` wait with it. Without chrony it does not wait.
`systemd-time-wait-sync.service` must stay disabled: it waits for `systemd-timesyncd`, without a bound.
