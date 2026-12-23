# Story 5.4, AC2 and AC5: what a process under the shipped profiles cannot reach, each beside a control
# outside any sandbox that reaches it.
. "$(dirname "$0")/common.sh"

probe=$opt/unit_probe.py
abstract=@vilicus-gate-abstract
other=$run/peer/vilicus-plugin@other.service
listening() { sudo systemd-run --quiet --unit="vilicus-gate-$1" "$opt/python3" $probe listen "$2"; wait_for "$1" said "vilicus-gate-$1" '^listening$'; }
# The answer of `unit` to one probe.
answer() { sudo journalctl --no-pager -o cat --since "$begun" -u "$1" | sed -n "s|^$2: ||p" | tail -1; }
denied() { case $(answer "$1" "$2") in "no ("*) echo "ok: $1: $2: $(answer "$1" "$2")" ;; *) failed "$1: $2: '$(answer "$1" "$2")'" ;; esac; }
allowed() { is "$1: $2" "$(answer "$1" "$2")" yes; }
control() {
  name=$1
  shift
  sudo systemd-run --quiet --wait --unit="vilicus-gate-$name" "$opt/python3" $probe "$@"
  wait_for "$name" said "vilicus-gate-$name" '^probed$'
}

sudo systemctl start $core
listening abstract $abstract
sudo mkdir -p "$other"
listening other "$other/core.sock"
hidden="connect:/run/dbus/system_bus_socket connect:/run/systemd/journal/stdout connect:/run/systemd/private connect:$abstract connect:$other/core.sock user-namespace exec:/opt/vilicus-gate/true write:/var/lib/vilicus-gate"
sudo install -D -m 0755 /usr/bin/true /opt/vilicus-gate/true
control control $hidden families
for one in $hidden; do allowed vilicus-gate-control "$one"; done
echo "control: families: $(answer vilicus-gate-control families)"
for family in 1 2 10 16 17; do
  answer vilicus-gate-control families | grep -qw $family || failed "the control makes no socket of family $family"
done

for template in ai plugin; do
  unit=vilicus-$template@probe.service
  sudo mkdir -p "$run/peer/$unit"
  listening own-$template "$run/peer/$unit/core.sock"
  override "$unit" ExecStart= "ExecStart=$opt/python3 $probe $hidden connect:/run/vilicus/peer/core.sock exec:/usr/bin/true families"
  unit_holds "$unit" ExecStart
  sudo systemctl start "$unit"
  wait_for "$unit" said "$unit" '^probed$'
  for one in $hidden; do denied "$unit" "$one"; done
  allowed "$unit" connect:/run/vilicus/peer/core.sock
  allowed "$unit" exec:/usr/bin/true
  is "$unit: families" "$(answer "$unit" families)" 1
done

# The static units, whose own executable has nothing to do with these probes.
sudo systemctl stop $core
sudo mkdir -p /run/vilicus/units
fixed="connect:/run/dbus/system_bus_socket connect:/run/systemd/journal/stdout connect:/run/systemd/private user-namespace exec:/usr/bin/true write:/run/vilicus/units/gate write:/usr/gate write:/etc/gate"
data="write:/var/lib/vilicus/gate list:/var/lib/vilicus/audit"
control control-static $fixed $data
for one in $fixed $data; do allowed vilicus-gate-control-static "$one"; done
for name in core gateway audit egress; do
  unit=vilicus-$name.service
  override $unit Type=exec Restart=no WatchdogSec=0 ExecStart= "ExecStart=$opt/python3 $probe $fixed $data families"
  unit_holds $unit Type Restart WatchdogSec ExecStart
  sudo systemctl restart $unit
  wait_for "$unit" said $unit '^probed$'
  for one in $fixed; do denied $unit "$one"; done
  expected=1
  test $name != egress || expected="1 2 10"
  is "$unit: families" "$(answer $unit families)" "$expected"
done
allowed vilicus-core.service write:/var/lib/vilicus/gate
denied vilicus-core.service list:/var/lib/vilicus/audit
denied vilicus-audit.service write:/var/lib/vilicus/gate
allowed vilicus-audit.service list:/var/lib/vilicus/audit
for name in gateway egress; do
  for one in $data; do denied vilicus-$name.service "$one"; done
done
