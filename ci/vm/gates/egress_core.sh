# Story 5.5, AC5 and AC12: the shipped Core and the shipped egress proxy, the check of the address filter before
# the Core, and the socket of the units helper that answers the proxy.
. "$(dirname "$0")/common.sh"

egress=vilicus-egress.service
witness=vilicus-filter-witness.service
filter=vilicus-filter-probe.service
id vilicus-gate-user >/dev/null 2>&1 || sudo useradd --system vilicus-gate-user
lines() { journal_of "$1" | grep -cE -- "$2" || true; }

# --- AC5: the check, at each start of the Core
works='^vilicus-units: the address filter of systemd works$'
works_at() { test "$(lines "$1" "$works")" = "$2"; }
for count in 1 2; do
  sudo systemctl restart $core
  for unit in $witness $filter; do
    wait_for "$unit" works_at $unit $count
    echo "ok: $unit says so at start $count"
  done
done
unit_holds $filter
unit_holds $witness
# More starts than the five in ten seconds systemd allows by default: a Core that fails again and again comes back.
for _ in $(seq 8); do sudo systemctl restart $core; done
echo "ok: the check sets no limit to the starts of the Core"

# The Core waits while the check fails, and starts by itself once it passes, whoever started it.
refusals() { lines "$1" "^vilicus-units: IPAddressDeny= is not known to work on this host, so the Core does not start yet: $2"; }
# Two refusals: the check is made again.
refused_twice() { test "$(refusals "$1" "$2")" -ge $((before + 2)); }
core_waits() {
  for _ in $(seq 60); do refused_twice "$3" "$2" && break; sleep 1; done
  refused_twice "$3" "$2" || failed "$1: no reason, or no second check"
  echo "ok: $1: the log says why, and the check is made again"
  is "$1: the Core does not run" "$(main_pid $core)" 0
}
core_refused() {
  before=$(refusals "$3" "$2")
  sudo systemctl --no-block restart $core
  core_waits "$@"
}
mended() {
  sudo systemctl daemon-reload
  for _ in $(seq 60); do test "$(systemctl is-active $core)" != active || break; sleep 1; done
  is "$1: the Core starts by itself once the check passes" "$(systemctl is-active $core)" active
}
# A host that does not enforce the line, played by a unit without it: its datagram leaves and arrives.
override $filter IPAddressDeny=
arrived="the datagram of a filtered unit arrived"
core_refused "a filter that lets a datagram through" "$arrived" $filter
sudo rm -rf "$overrides/$filter.d"
mended "a filter that lets a datagram through"
# The same while systemd starts a Core that crashed: nobody is there to start it by hand.
override $filter IPAddressDeny=
before=$(refusals $filter "$arrived")
sudo systemctl kill --kill-whom=main --signal=KILL $core
core_waits "a crash while the check fails" "$arrived" $filter
sudo rm -rf "$overrides/$filter.d"
mended "a crash while the check fails"
# A stop of the target ends it all.
override $filter IPAddressDeny=
core_refused "a check that fails before a stop" "$arrived" $filter
sudo systemctl stop vilicus.target
before=$(refusals $filter "$arrived")
sleep 35
is "no check after a stop of the target" "$(refusals $filter "$arrived")" "$before"
is "nor a Core" "$(systemctl is-active $core || true)" inactive
sudo rm -rf "$overrides/$filter.d"
sudo systemctl daemon-reload
sudo systemctl start vilicus.target
mended "a start of the target after it"
# Another line refuses the socket: no proof of the filter.
override $filter RestrictAddressFamilies= RestrictAddressFamilies=AF_UNIX
core_refused "a socket refused by another line" "Address family not supported by protocol" $filter
sudo rm -rf "$overrides/$filter.d"
mended "a socket refused by another line"
# A witness that hears nothing proves nothing.
override $witness IPAddressDeny=any
core_refused "a deaf witness" "Operation not permitted" $witness
sudo rm -rf "$overrides/$witness.d"
mended "a deaf witness"
# Nor does one that cannot start, for want of space or during an upgrade: the probe has nobody to ask, and tries
# again. It says nothing where the directory of the two is not there, so systemd's word counts.
retries() { lines $filter '^vilicus-filter-probe\.service: Scheduled restart job'; }
override $witness ExecStart= ExecStart=/usr/lib/none
before=$(retries)
sudo systemctl kill --kill-whom=main --signal=KILL $core
for _ in $(seq 60); do test "$(retries)" -lt $((before + 2)) || break; sleep 1; done
test "$(retries)" -ge $((before + 2)) || failed "a crash without a witness: no second check"
echo "ok: a crash without a witness: the check is made again"
is "a crash without a witness: the Core does not run" "$(main_pid $core)" 0
sudo rm -rf "$overrides/$witness.d"
mended "a crash without a witness"

# --- AC1: the rules of the shipped Core. It has its own socket, and may reach nothing yet
sudo systemctl start $egress
unit_holds $egress
given() { test "$(lines $egress '^vilicus egress: control: rules in force, callers=1$')" -ge "$1"; }
wait_for "the rules" given 1
is "the Core's socket" "$(sudo ls /run/vilicus/egress/data)" vilicus-core.sock
sudo systemctl restart $egress
wait_for "the rules after a restart of the proxy" given 2
sudo systemctl restart $core
wait_for "the rules after a restart of the Core" given 3
echo "ok: the proxy has its rules again after a restart of either"

# Story 11.6: the Core starts after the proxy, for the last record of its stop. A proxy that hangs before it is ready
# holds it for the limit of its own unit, and not for the 90 seconds of systemd.
override $egress ExecStart= "ExecStart=/usr/bin/sleep infinity" ExecPaths=/usr/bin/sleep
sudo systemctl stop vilicus.target
began=$SECONDS
sudo systemctl --no-block start vilicus.target
for _ in $(seq 80); do test "$(systemctl is-active $core)" != active || break; sleep 1; done
took=$((SECONDS - began))
is "the Core starts beside a proxy that hangs" "$(systemctl is-active $core)" active
test "$took" -ge 10 -a "$took" -lt 60 || failed "it took $took seconds"
echo "ok: after $took seconds"
sudo rm -rf "$overrides/$egress.d"
sudo systemctl daemon-reload
before=$(lines $egress '^vilicus egress: control: rules in force, callers=1$')
sudo systemctl restart $egress
wait_for "the rules once the proxy starts again" given $((before + 1))

# --- AC12: the helper's second socket
socket=/run/vilicus/units/egress.sock
ask_egress() { sudo -u "$1" perl -e "$client" $socket "$2
"; }
path=$(systemctl show --property=ControlGroup --value $core)
is "the socket of the proxy" "$(sudo stat -c '%a %U' $socket)" "600 vilicus-egress"
is "the cgroup of the Core" "$(ask_egress vilicus-egress "cgroup $core")" "active $path"
for unit in $core vilicus-gateway.service $egress vilicus-plugin@a.service vilicus-ai@a.service ssh.service; do
  for verb in start stop restart cgroup; do
    test "$verb $unit" != "cgroup $core" || continue
    is "$verb $unit" "$(ask_egress vilicus-egress "$verb $unit")" refused
  done
done
is "the Core still runs" "$(systemctl is-active $core)" active
is "the Core's user" "$(ask_egress vilicus-core "cgroup $core")" "Permission denied"
is "another user" "$(ask_egress vilicus-gate-user "cgroup $core")" "Permission denied"
is "the proxy on the Core's socket" "$(ask_as vilicus-egress "stop vilicus-plugin@a.service
")" "Permission denied"
sudo chmod 0666 $socket
is "the Core's user on an open socket" "$(ask_egress vilicus-core "cgroup $core")" refused
is "another user on an open socket" "$(ask_egress vilicus-gate-user "cgroup $core")" refused
sudo chmod 0600 $socket

# --- AC5: three failed checks, the first within 30 seconds of the end of the proxy
alert='^vilicus core: alert to the instance admin: the egress proxy does not work'
is "no alert until now" "$(lines $core "$alert")" 0
sudo systemctl stop $egress
sleep 50
is "no alert before the third check" "$(lines $core "$alert")" 0
sleep 50
is "one alert after three checks" "$(lines $core "$alert")" 1
# Root alone can put a socket there beside the proxy: the Core gives its rules to the owner of the directory only.
sudo systemd-run --quiet --unit=vilicus-gate-other-listener "$opt/python3" -c '
import os, socket
path = "/run/vilicus/egress/control.sock"
os.unlink(path)
listening = socket.socket(socket.AF_UNIX)
listening.bind(path)
os.chmod(path, 0o666)
listening.listen()
print("heard", len(listening.accept()[0].recv(4096)), flush=True)
'
wait_for "the Core's connection" said vilicus-gate-other-listener '^heard '
said vilicus-gate-other-listener '^heard 0$' || failed "the Core spoke to a listener of another user"
echo "ok: a listener of another user hears nothing"
sudo systemctl start $egress
# The Core says it at the next check that passes.
sleep 35
wait_for "the proxy is back" said $core '^vilicus core: egress: the proxy is back, and has its rules$'
