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
for count in 1 2; do
  sudo systemctl restart $core
  for unit in $witness $filter; do
    wait_for "$unit" test "$(lines $unit "$works")" = $count
    echo "ok: $unit says so at start $count"
  done
done
unit_holds $filter
unit_holds $witness
# More starts than the five in ten seconds systemd allows by default: a Core that fails again and again comes back.
for _ in $(seq 8); do sudo systemctl restart $core; done
echo "ok: the check sets no limit to the starts of the Core"

core_refused() {
  if sudo systemctl restart $core 2>/dev/null; then failed "the Core started: $1"; fi
  is "$1: the Core does not run" "$(systemctl is-active $core || true)" inactive
  said $3 "^vilicus-units: IPAddressDeny= is not known to work on this host, so the Core does not start: $2" ||
    failed "$1: no reason"
  echo "ok: $1: the log says why"
}
# A host that does not enforce the line, played by a unit without it: its datagram leaves and arrives.
override $filter IPAddressDeny=
core_refused "a filter that lets a datagram through" "the datagram of a filtered unit arrived" $filter
# Refused by something else than the filter.
override $filter RestrictAddressFamilies= RestrictAddressFamilies=AF_UNIX
core_refused "a datagram refused by another line" "a filtered unit sent a datagram: another error" $filter
sudo rm -rf "$overrides/$filter.d"
# A witness that hears nothing proves nothing.
override $witness IPAddressDeny=any
core_refused "a deaf witness" "Operation not permitted" $witness
sudo rm -rf "$overrides/$witness.d"
sudo systemctl daemon-reload
sudo systemctl restart $core
echo "ok: the Core starts once the filter is there"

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
wait_for "the proxy is back" said $core '^vilicus core: egress: the proxy is back, and has its rules$'
