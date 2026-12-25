# Story 5.4, AC1, AC4 and AC6: the shipped units as systemd loads and runs them. Those of a process that is
# not built run a placeholder, or cannot start: each says so.
. "$(dirname "$0")/common.sh"

verified=$(systemd-analyze verify "$files"/packaging/systemd/* 2>&1 || true)
echo "$verified"
# Of the instance systemd-analyze makes up: no plugin exists in this version.
is "systemd finds nothing else to say of the unit files" \
  "$(echo "$verified" | grep -E 'vilicus' | grep -vc 'Command /usr/lib/vilicus/plugins/.* is not executable' || true)" 0
static="core gateway audit egress"
sudo systemctl start vilicus.target
sockets="gateway.socket gateway-content.socket gateway-setup.socket units.socket units-egress.socket units-audit.socket"
for name in $static $sockets; do wait_for "vilicus-$name" systemctl is-active --quiet vilicus-$name; done
# systemd shows the watchdog of a unit that runs only.
python3 "$files/ci/check_units.py" --loaded --security || failed "the profile"
users=
for name in $static; do
  systemctl is-active --quiet vilicus-$name || failed "$name does not run"
  user=$(ps -o user:32= -p "$(main_pid vilicus-$name)")
  is "vilicus-$name runs under its user" "$user" vilicus-$name
  test "$(id -u "$user")" -lt 1000 || failed "$user is not a system user"
  users="$users $(id -u "$user")"
done
is "each under a user of its own" "$(echo $users | tr ' ' '\n' | sort -u | wc -l)" 4
wait_for "the Gateway is ready" said vilicus-gateway "ready, with no instance certificate"
is "the helper's socket runs" "$(systemctl is-active vilicus-units.socket)" active
is "root's directory, the Core's socket" "$(sudo stat -c '%a %U' /run/vilicus/units /run/vilicus/units/units.sock | xargs)" \
  "755 root 600 vilicus-core"

# However often the target is started, nothing of it is given up. One socket has the limit systemd gives by
# default, over a longer time, to show that these starts are enough to reach it.
limited=vilicus-units-audit.socket
often() { for _ in $(seq 7); do sudo systemctl stop vilicus.target; sudo systemctl start vilicus.target || true; done; }
state() { systemctl show --property=ActiveState,Result --value "$1" | sort | xargs; }
often
for unit in $(cd "$files/packaging/systemd" && ls vilicus-*.socket); do
  # Those of the Gateway listen once its addresses are known, after the start of the target returned.
  wait_for "$unit after many starts" systemctl is-active --quiet "$unit"
  is "$unit after many starts" "$(state "$unit")" "active success"
done
for name in $static; do wait_for "vilicus-$name runs after many starts" systemctl is-active --quiet vilicus-$name; done
sudo mkdir -p "$overrides/$limited.d"
printf '%s\n' '[Unit]' StartLimitIntervalSec=600 StartLimitBurst=5 | sudo tee "$overrides/$limited.d/gate.conf" >/dev/null
sudo systemctl daemon-reload
often
is "control: with a limit the socket stays failed" "$(state $limited)" "failed start-limit-hit"
sudo rm -rf "${overrides:?}/$limited.d"
sudo systemctl daemon-reload
sudo systemctl reset-failed $limited
sudo systemctl start vilicus.target
wait_for "vilicus-gateway.socket after the control" systemctl is-active --quiet vilicus-gateway.socket

sudo systemctl stop vilicus-gateway
is "the Gateway does not run before somebody connects" "$(systemctl is-active vilicus-gateway || true)" inactive
python3 -c 'import socket; socket.create_connection(("127.0.0.1", 443)).close()'
wait_for "a connection starts the Gateway" systemctl is-active --quiet vilicus-gateway
echo "ok: a connection starts the Gateway"
sudo systemctl stop vilicus-gateway.socket
is "the Gateway stops with its socket" "$(systemctl is-active vilicus-gateway || true)" inactive
sudo systemctl start vilicus-gateway
is "and has it started with it" "$(systemctl is-active vilicus-gateway vilicus-gateway.socket | xargs)" "active active"

for template in ai plugin; do
  unit=vilicus-$template@none.service
  sudo systemctl start "$unit" 2>/dev/null || true
  sleep 1
  is "$unit has nothing to run" "$(systemctl is-active "$unit" || true)" inactive
done

sudo systemctl start vilicus-gateway
sudo systemctl stop vilicus.target
for name in $static $sockets; do
  is "vilicus-$name stopped with the target" "$(systemctl is-active vilicus-$name || true)" inactive
done

# The check of the address filter takes half a second at least. A stop in the middle of it ends the witness too, which
# the next start would wait for in vain.
sudo systemctl start vilicus.target
wait_for "the check of the address filter" systemctl is-active --quiet vilicus-filter-witness
sudo systemctl stop vilicus.target
is "the witness stopped with the target" "$(systemctl is-active vilicus-filter-witness || true)" inactive
sudo systemctl start vilicus.target
wait_for "the Core runs" systemctl is-active --quiet $core
# The stop ended the check before with a signal.
if said vilicus-filter-probe "result 'exit-code'"; then failed "a check that had to be made again"; fi
echo "ok: the next check has a witness of its own"
