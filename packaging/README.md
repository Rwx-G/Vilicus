---
title: 'Packaging'
author: Rwx-G
---

# Packaging

What the Debian package installs beside the executables. Story 5.4 ships these files and their check;
Story 5.7 builds the package, which puts them in place, makes the directories below and enables the units.
Until then the release gates install them (`ci/vm/gates/install.sh`).

| File | Installed as |
|---|---|
| `systemd/*` | `/usr/lib/systemd/system/` |
| `sysusers.d/vilicus.conf` | `/usr/lib/sysusers.d/vilicus.conf` |
| `chrony/vilicus.conf` | `/etc/chrony/conf.d/vilicus.conf` |

## The profile

`ci/unit_profiles.toml` declares every line of every unit file, and `ci/check_units.py` fails on any
difference: a change to a unit is a change to both files. No drop-in and no polkit rule is shipped.

## Units without a process

The Gateway, the audit writer and the egress proxy are placeholders in this version: their units run, and
the process does nothing but say so. Neither `vilicus-ai@` nor `vilicus-plugin@` has anything to run. Each of
these units says it in its `Description=`. `vilicus-gateway.socket` must not be enabled before the Gateway
exists (Story 7.1).

## Stopping the audit writer

The Core must end before the audit writer, which records its last actions. systemd sees to it when it stops
both in one job, as when the host stops. `systemctl stop` with several names makes a job of each, in their
order: name the Core first, `systemctl stop vilicus-core vilicus-audit`. The other way round the audit writer
is gone while the Core still ends. No setting of systemd 257 helps: `PartOf=` and `StopPropagatedFrom=` would
stop the Core, and lock every member, at each restart of the audit writer too, one after a failure included.

## What the installation must make

- `/var/lib/vilicus`, of `vilicus-core`, mode 0711, and `/var/lib/vilicus/audit`, of `vilicus-audit`, mode
  0700. Without them the Core and the audit writer do not start.
- `/usr/lib/vilicus/vilicus-units`, of root, which nobody else may write.

## chrony is required

The host's clock must be kept by chrony, with the limits of `chrony/vilicus.conf`, for two reasons.

**The rate.** The Core counts its security delays on a clock whose rate the time daemon sets (D165). A
hostile time server can keep that daemon speeding the clock up, which shortens a delay without any sign of
it. `maxslewrate 500` and `maxdrift 500` bound the two corrections chrony makes, so a delay ends 0.1 % early
at most: a minute and a half for 24 hours, ten minutes for 7 days. `maxslewrate` alone does not do it: with a
time server that ran 5 % fast, the clock of a Debian 13 guest ran 5 % fast under that line alone.
`systemd-timesyncd` has no such setting: it can shorten a delay by about 1.3 %, 18 minutes for 24 hours and
2 hours for 7 days. `chronyd -p` prints the configuration chrony loads, where a later line of the
administrator could undo these.

**The start.** `vilicus-clock-wait.service` has the Core wait at the first start after a boot until chrony
has set the clock, for 60 seconds at most, so that a host without a battery-backed clock does not start in the
past. On a host without network the Core starts a minute later, once for each boot, on the clock the host has.
Without chrony it does not wait. `systemd-time-wait-sync.service` must stay disabled: it waits for
`systemd-timesyncd`, without a bound.
