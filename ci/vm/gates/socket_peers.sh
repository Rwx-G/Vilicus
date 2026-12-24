# Story 5.3, AC1 to AC4 and AC6 to AC8, and Story 5.4, AC5 and AC10: who the Core lets in on its sockets, seen
# by systemd's own cgroups. Each check prints its name:
#
# - the directories and sockets with their owner and modes;
# - the unit is served;
# - refused by the Core, each with the pid the intruder printed: another unit, one of the very user the
#   unit runs as, a delegated cgroup whose last part is the unit's name, a process outside any unit, and
#   the unit of a user manager that has the system unit's name (AC8);
# - a process connects and exits, and one of the expected unit has its pid when the Core looks: the
#   testbed's Core waits while the file `hold` exists, and the unit forks until a child has the pid;
# - root alone on the administration socket, also where the Core's own user can connect;
# - the process verified ends, and the child it left sees the connection close;
# - restart_core_alone_same_plugin_served_again;
# - a second Core started by hand is refused and takes nothing from the first, and after a SIGKILL
#   systemd starts the next one;
# - the peer's unit restarted alone is served again, by its new process;
# - of the plugin template: the double loads its libraries, an executable outside /usr does not start, and
#   two instances run under two users.
#
# The directory of a peer's socket is closed to everybody else, so the intruders get it by a mount the
# gate makes as root: what refuses them then is the Core. They come 11 seconds apart, since the Core
# writes one line in 10 about one refusal on one socket.
. "$(dirname "$0")/common.sh"

ref=vilicus-plugin@ref.service
reuse=vilicus-plugin@reuse.service
fork=vilicus-plugin@fork.service
neighbour=vilicus-plugin@neighbour.service
outside=vilicus-plugin@outside.service
gate=/run/vilicus-gate
double=$opt/vilicus-double-plugin
served() { sudo journalctl --no-pager -o cat -u $ref | grep -c '^served$'; }
again() { test "$(served)" -gt "$before"; }
restarted() { test "$(systemctl show --property=NRestarts --value $core)" -ge 1; }
uid_of() { stat -c %u "/proc/$(main_pid "$1")"; }
refused() { wait_for "$1" said $core "^vilicus core: $2: refused $3, pid $4,"; echo "ok: $1"; }
pid_in() { echo "$1" | sed -n 's/^refused, pid \([0-9]*\):.*/\1/p'; }
intruder_refused() { echo "$2"; pid=$(pid_in "$2"); test -n "$pid" || failed "$1"; refused "$1" "peer/$ref" other-unit "$pid"; sleep 11; }
cleanup() {
  sudo umount $gate/ref $gate/reuse 2>/dev/null || true
  sudo loginctl disable-linger vilicus-gate-user 2>/dev/null || true
  reset_units
  sudo rm -rf --one-file-system $gate
  sudo rmdir /sys/fs/cgroup/vilicus-gate-outside 2>/dev/null || true
}
trap cleanup EXIT
sudo install -m 0755 -t $opt "$testbed/vilicus-testbed" "$testbed/vilicus-double-plugin"
sudo install -D -m 0755 -t /opt/vilicus-gate "$testbed/vilicus-double-plugin"
id vilicus-gate-user >/dev/null 2>&1 || sudo useradd --create-home vilicus-gate-user
sudo mkdir -p $gate
# `hold` lies outside what the Core sees of /run.
override $core ExecStart= "ExecStart=$opt/vilicus-testbed core --peers $ref $reuse $fork $neighbour $outside" \
  BindReadOnlyPaths=$gate
override $ref ExecStart= "ExecStart=$double stay /run/vilicus/peer/core.sock %n"
override $neighbour ExecStart= "ExecStart=$double stay /run/vilicus/peer/core.sock %n"
override $outside ExecStart= "ExecStart=/opt/vilicus-gate/vilicus-double-plugin stay /run/vilicus/peer/core.sock %n"
override $fork KillMode=process ExecStart= "ExecStart=$double leave-a-child /run/vilicus/peer/core.sock %n"
unit_holds $ref ExecStart
# This one makes pids until it has a given one, which no profile allows: a unit file of its own.
printf '%s\n' '#!/bin/bash' "wanted=\$(cat $gate/pid)" 'for _ in $(seq 2000); do' \
  'echo $((wanted - 1)) > /proc/sys/kernel/ns_last_pid; sleep 300 &' \
  "if [ \$! = \$wanted ]; then touch $gate/reused; wait; fi" 'kill $!; done' \
  | sudo tee $opt/reuse >/dev/null
sudo chmod 0755 $opt/reuse
made=$(directory_unit $reuse)
printf '%s\n' '[Unit]' "Requires=$core $made" "After=$core $made" '[Service]' "ExecStart=$opt/reuse" \
  | sudo tee $overrides/$reuse >/dev/null
sudo systemctl daemon-reload
sudo systemctl start $core
unit_holds $core ExecStart BindReadOnlyPaths
sudo systemctl stop vilicus-units.socket
sudo systemctl start $ref
has_socket() { sudo test -S "$peers/$1/core.sock"; }
wait_for "the Core makes the socket of the unit" has_socket $ref
modes=$(cd / && sudo stat -c '%a %U %G %n' /run/vilicus $peers $peers/$ref $peers/$ref/core.sock $run/admin $run/admin/admin.sock)
echo "$modes"
test "$modes" = "755 root root /run/vilicus
710 root vilicus-core $peers
775 root vilicus-core $peers/$ref
666 vilicus-core vilicus-core $peers/$ref/core.sock
700 vilicus-core vilicus-core $run/admin
600 vilicus-core vilicus-core $run/admin/admin.sock" || failed modes
wait_for "no helper" said $core "^vilicus core: peer/$ref: refused cgroup-unknown \\(errno 2\\), pid $(main_pid $ref),"
echo "ok: without the units helper nobody is let in"
wait_for "the Core says so" said $core "^vilicus core: the units helper is away:"
sudo systemctl start vilicus-units.socket
wait_for "the unit is served" said $ref '^served$'
echo "ok: the unit is served"
wait_for "the Core says it is back" said $core "^vilicus core: the units helper is back:"
sudo systemctl start $outside 2>/dev/null || true
wait_for "an executable outside /usr" said $outside "status=203/EXEC"
sudo systemd-run --quiet --wait /opt/vilicus-gate/vilicus-double-plugin || failed "it does not start without the profile either"
echo "ok: an executable outside /usr does not start"
sudo systemctl start $neighbour
test "$(uid_of $neighbour)" != "$(uid_of $ref)" || failed "two instances under one user"
echo "ok: each instance runs under a user of its own"
# That of `reuse` is there from now on, with the socket, and before its unit.
sudo systemd-run --quiet --unit=vilicus-gate-keeps --property=Requires="$made" --property=After="$made" sleep infinity
wait_for "the Core makes the other socket" has_socket $reuse
for unit in ref reuse; do
  sudo mkdir -p $gate/$unit
  sudo mount --bind $peers/vilicus-plugin@$unit.service $gate/$unit
done
socket=$gate/ref/core.sock
intrude() { name=$1; shift; sudo systemd-run --quiet --wait --pipe --unit=vilicus-gate-$name "$@"; }
answer=$(intrude other --property=User=vilicus-gate-user $double once $socket $ref)
intruder_refused "another unit" "$answer"
answer=$(intrude same-uid --property=DynamicUser=yes --property=User=vp-ref bash -c "id -u; $double once $socket $ref")
echo "$answer" | grep -qx "$(stat -c %u /proc/$(main_pid $ref))" || failed "not the user of the unit: $answer"
intruder_refused "another unit of the same user" "$answer"
answer=$(intrude leaf --property=User=vilicus-gate-user --property=Delegate=yes bash -c "
  own=/sys/fs/cgroup\$(cut -d: -f3 /proc/self/cgroup); mkdir \$own/$ref; echo 0 > \$own/$ref/cgroup.procs
  cut -d: -f3 /proc/self/cgroup; $double once $socket $ref")
echo "$answer" | grep -q "/vilicus-gate-leaf.service/$ref" || failed "no cgroup of the same name: $answer"
intruder_refused "a cgroup of the same name" "$answer"
answer=$(sudo bash -c "mkdir -p /sys/fs/cgroup/vilicus-gate-outside; echo 0 > /sys/fs/cgroup/vilicus-gate-outside/cgroup.procs; $double once $socket $ref")
intruder_refused "a process outside any unit" "$answer"
sudo loginctl enable-linger vilicus-gate-user
user=$(id -u vilicus-gate-user)
wait_for "the user manager" systemctl is-active --quiet user@$user.service
answer=$(sudo -u vilicus-gate-user env XDG_RUNTIME_DIR=/run/user/$user systemd-run --user --quiet --wait --pipe \
  --unit=$ref --property=Delegate=yes bash -c "cut -d: -f3 /proc/self/cgroup; $double once $socket $ref")
echo "$answer" | grep -q "/user@$user.service/.*/$ref" || failed "no unit of the same name: $answer"
intruder_refused "a user manager's unit of the same name" "$answer"
sudo touch $gate/hold
sudo bash -c "$double knock $gate/reuse/core.sock & echo \$! > $gate/pid; wait"
sudo systemctl start $reuse
wait_for "the pid is reused" test -e $gate/reused
grep -qx "$(cat $gate/pid)" /sys/fs/cgroup$(systemctl show --property=ControlGroup --value $reuse)/cgroup.procs || failed "the pid is not the unit's"
sudo rm $gate/hold
refused "a pid reused by the expected unit" "peer/$reuse" peer-exited "$(cat $gate/pid)"
answer=$(sudo $double once $run/admin/admin.sock cli admin)
test "$answer" = served || failed "root: $answer"
sudo -u vilicus-gate-user $double once $run/admin/admin.sock cli admin | grep -q "Permission denied" || failed "admin directory"
answer=$(sudo -u vilicus-core $double once $run/admin/admin.sock cli admin)
refused "root alone on the administration socket" admin not-root "$(pid_in "$answer")"
for who in "socket of $ref: .* another unit;" "administration socket: .* not root's;"; do
  test "$(sudo journalctl -o cat -u $core | grep -c "alert to .* $who")" = 1 || failed "alerts: $who"
done
sudo systemctl start $fork
wait_for "the child sees the end" said $fork '^the child saw the end$'
echo "ok: the connection ends with the process verified"
pid=$(main_pid $ref)
inode=$(sudo stat -c %i $peers/$ref)
before=$(served)
sudo systemctl restart --job-mode=ignore-dependencies $core
wait_for "the plugin is served again" again
test "$(main_pid $ref)" = "$pid" || failed "another process of the plugin"
test "$(sudo stat -c %i $peers/$ref)" = "$inode" || failed "another directory"
echo "ok: the Core restarted alone, and the same plugin is served again"
before=$(served)
second=$(sudo -u vilicus-core timeout 20 $opt/vilicus-testbed core --peers $ref 2>&1) && failed "a second Core"
echo "$second" | grep -q "not started: the sockets: $run is another Core" || failed "a second Core: $second"
test "$(sudo $double once $run/admin/admin.sock cli admin)" = served || failed "the first Core lost its socket"
sudo systemctl kill --signal=KILL $core
wait_for "systemd starts it again" restarted
wait_for "served after a kill" again
echo "ok: one Core at a time, and the next one after a kill"
before=$(served)
sudo systemctl restart $ref
wait_for "served after its restart" again
echo "ok: the unit restarted alone is served again"
sudo systemctl stop $ref $neighbour $reuse $fork $core
sudo journalctl --no-pager -o cat -u $core | grep 'vilicus core'
wait_for "an orderly end" said $core '^vilicus core: stopped$'
