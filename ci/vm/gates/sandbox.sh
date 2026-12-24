# Story 5.4, AC2 and AC5: what a process under the shipped profiles cannot reach. Each probe runs once more under
# the same user, or for a template under another without rights, outside any sandbox, and succeeds there: so what
# refuses it in the unit is the sandbox, and neither the user nor a mode of a file.
. "$(dirname "$0")/common.sh"

probe=$opt/unit_probe.py
abstract=@vilicus-gate-abstract
other=$peers/vilicus-plugin@other.service
user=vilicus-gate-user
id $user >/dev/null 2>&1 || sudo useradd --system $user
cleanup() {
  reset_units
  sudo rm -rf /opt/vilicus-gate
}
trap cleanup EXIT
# `listening NAME SOCKET [UNIT]`: in the directory of UNIT, which is there while something requires it.
listening() {
  local name=$1 socket=$2 needed=()
  if test -n "${3:-}"; then needed=(--property=Requires="$(directory_unit "$3")" --property=After="$(directory_unit "$3")"); fi
  sudo systemd-run --quiet --unit="vilicus-gate-$name" "${needed[@]}" "$opt/python3" $probe listen "$socket"
  wait_for "$name" said "vilicus-gate-$name" '^listening$'
}
# The answer of `unit` to one probe.
answer() { sudo journalctl --no-pager -o cat --since "$begun" -u "$1" | sed -n "s|^$2: ||p" | tail -1; }
denied() { case $(answer "$1" "$2") in "no ("*) echo "ok: $1: $2: $(answer "$1" "$2")" ;; *) failed "$1: $2: '$(answer "$1" "$2")'" ;; esac; }
allowed() { is "$1: $2" "$(answer "$1" "$2")" yes; }
# Runs the probes as `account`, each of which must succeed.
control() {
  local account=$1 one
  shift
  sudo systemd-run --quiet --wait --unit="vilicus-gate-as-$account" --property=User="$account" "$opt/python3" $probe "$@" families
  wait_for "$account" said "vilicus-gate-as-$account" '^probed$'
  for one in "$@"; do allowed "vilicus-gate-as-$account" "$one"; done
  echo "control: families: $(answer "vilicus-gate-as-$account" families)"
  for family in 1 2 10 16; do
    answer "vilicus-gate-as-$account" families | grep -qw $family || failed "$account makes no socket of family $family"
  done
}

sudo install -D -m 0755 /usr/bin/true /opt/vilicus-gate/true
# Anybody may write here, as far as modes go.
sudo install -d -m 1777 /opt/vilicus-gate/open
sudo systemctl start $core
listening abstract $abstract
listening other "$other/core.sock" "${other##*/}"
# Closed to everybody but the Core, which would refuse the control as well.
sudo chmod 0711 $peers
common="connect:/run/dbus/system_bus_socket connect:/run/systemd/journal/stdout connect:$abstract user-namespace write:/opt/vilicus-gate/open/gate"
hidden="$common connect:$other/core.sock exec:/opt/vilicus-gate/true"
control $user $hidden

for template in ai plugin; do
  unit=vilicus-$template@probe.service
  listening own-$template "$peers/$unit/core.sock" "$unit"
  override "$unit" ExecStart= "ExecStart=$opt/python3 $probe $hidden connect:/run/vilicus/peer/core.sock exec:/usr/bin/true families"
  unit_holds "$unit" ExecStart
  sudo systemctl start "$unit"
  wait_for "$unit" said "$unit" '^probed$'
  for one in $hidden; do denied "$unit" "$one"; done
  allowed "$unit" connect:/run/vilicus/peer/core.sock
  allowed "$unit" exec:/usr/bin/true
  is "$unit: families" "$(answer "$unit" families)" 1
done

# The static units.
sudo systemctl stop $core
sudo install -d -m 1777 /run/vilicus/open
sudo chmod 1777 /var/lib/vilicus
sudo chmod 0755 /var/lib/vilicus/audit
fixed="$common exec:/usr/bin/true write:/run/vilicus/open/gate"
# Where the egress proxy reads the DNS servers of the host is also the socket of systemd-resolved. It answers
# whoever connects, so the proxy has that way past its own line on the loopback (D168); nobody else has it.
resolved=connect:/run/systemd/resolve/io.systemd.Resolve
data="write:/var/lib/vilicus/gate list:/var/lib/vilicus/audit"
for name in core gateway audit egress; do
  unit=vilicus-$name.service
  control vilicus-$name $fixed $data $resolved
  override $unit Type=exec Restart=no WatchdogSec=0 ExecStart= "ExecStart=$opt/python3 $probe $fixed $data $resolved families"
  unit_holds $unit Type Restart WatchdogSec ExecStart
  sudo systemctl restart $unit
  wait_for "$unit" said $unit '^probed$'
  for one in $fixed; do
    # The egress proxy is in the network namespace of the host, which has the abstract sockets.
    if test "$name $one" = "egress connect:$abstract"; then allowed $unit "$one"; else denied $unit "$one"; fi
  done
  expected=1
  if test $name = egress; then
    expected="1 2 10"
    allowed $unit $resolved
  else
    denied $unit $resolved
  fi
  is "$unit: families" "$(answer $unit families)" "$expected"
done
allowed vilicus-core.service write:/var/lib/vilicus/gate
denied vilicus-core.service list:/var/lib/vilicus/audit
allowed vilicus-audit.service list:/var/lib/vilicus/audit
for name in gateway audit egress; do denied vilicus-$name.service write:/var/lib/vilicus/gate; done
