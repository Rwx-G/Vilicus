# Story 5.6: the host's CLI as root uses it, and who cannot. The Core and the CLI are the shipped ones; the
# testbed's Core only starts the security delay no command of this version can, and leaves it in core.db.
#
# - no unit of Vilicus but the Core opens the administration socket, run by root or not, where root outside a
#   sandbox does; nor does a user of the host, who is told why;
# - `vilicus clock acknowledge`: nothing without a terminal, a suspension or a confirmation; the end of the
#   suspension it showed, with the new ends;
# - whoever else listens gets no byte: a process of the Core's user outside its unit, and one a link leads to.
. "$(dirname "$0")/common.sh"

admin=$run/admin/admin.sock
probe=$opt/unit_probe.py
user=vilicus-gate-user
key=/etc/credstore/vilicus.instance-key
audit_key=/etc/credstore/vilicus.audit-key
audit=vilicus-audit.service
id $user >/dev/null 2>&1 || sudo useradd --system $user
chrony=$(systemctl is-active chrony || true)
moved=0
cleanup() {
  reset_units
  sudo rm -f $key $audit_key
  # Back by what the gate added, and then the time daemon's.
  test $moved = 0 || sudo date --set="-$moved seconds" >/dev/null
  test "$chrony" != active || sudo systemctl start chrony
  sudo rm -rf --one-file-system /var/lib/vilicus/core.db* /var/lib/vilicus/instance-key /var/lib/vilicus/audit
}
trap cleanup EXIT

# The operator: root on a terminal of its own.
operator() { sudo python3 "$here/pty_driver.py" "$@" -- /usr/bin/vilicus clock acknowledge; }
ends() { grep -q -- "^-- exited $1, echo on" || failed "$2: it did not end with $1"; }
# Runs the command with the steps that follow the status, and prints what the terminal showed.
runs() {
  local name=$1 status=$2 shown
  shift 2
  shown=$(operator "$@") || failed "$name: $shown"
  echo "$shown"
  echo "$shown" | ends "$status" "$name"
  echo "ok: $name"
}

# What each unit can open, its own executable replaced by the probe. As root as well: the mode of the socket
# is then no answer, and the sandbox is what refuses.
sudo systemctl start $core
control() {
  sudo systemd-run --quiet --wait --pipe --property=User="$1" "$opt/python3" $probe "connect:$admin" | head -1
}
is "root opens it" "$(control root)" "connect:$admin: yes"
is "a user of the host does not" "$(control $user)" "connect:$admin: no (EACCES)"
for unit in vilicus-gateway vilicus-audit vilicus-egress vilicus-ai@probe vilicus-plugin@probe; do
  unit=$unit.service
  sudo install -d -o vilicus-core -m 0755 "$run/peer/$unit"
  for account in own root; do
    who=
    test $account = own || who="User=root"
    begun=$(date '+%Y-%m-%d %H:%M:%S.%6N')
    override "$unit" Type=exec Restart=no WatchdogSec=0 $who ExecStart= "ExecStart=$opt/python3 $probe connect:$admin"
    test $account != own || unit_holds "$unit" Type Restart WatchdogSec ExecStart
    sudo systemctl restart "$unit"
    wait_for "$unit" said "$unit" '^probed$'
    answer=$(sudo journalctl --no-pager -o cat --since "$begun" -u "$unit" | sed -n "s|^connect:$admin: ||p" | tail -1)
    case $answer in "no ("*) echo "ok: $unit, as $account: $answer" ;; *) failed "$unit, as $account: '$answer'" ;; esac
  done
done
begun=$(date '+%Y-%m-%d %H:%M:%S')

status=0
said=$(sudo -u $user /usr/bin/vilicus clock acknowledge 2>&1) || status=$?
echo "$said"
is "the status of a user of the host" "$status" 4
echo "$said" | grep -q "root" || failed "a user of the host is not told why: $said"
echo "ok: a user of the host is refused"
runs "without core.db" 1 expect "core.db"

# A delay, in the core.db of the shipped Core.
sudo systemctl stop $core
sudo install -m 0755 -t $opt "$testbed/vilicus-testbed"
sudo systemd-run --quiet --wait --pipe --property=User=vilicus-core --property=UMask=0077 --property=LimitMEMLOCK=64M \
  $opt/vilicus-testbed core --create-core-db /var/lib/vilicus
sudo install -d -m 0700 /etc/credstore
sudo mv /var/lib/vilicus/instance-key $key
sudo chown root:root $key
# An audit log of its own (Story 6.2): the Core does nothing that is not recorded.
head -c 32 /dev/urandom | sudo tee $audit_key >/dev/null
sudo chmod 0600 $audit_key
sudo install -m 0600 -o vilicus-audit -g vilicus-audit /dev/null /var/lib/vilicus/audit/new-log
# The shipped writer again, after the probe.
sudo systemctl stop $audit
sudo rm -rf "$overrides/$audit.d"
sudo systemctl daemon-reload
entries() { sudo $opt/vilicus-testbed audit --status /run/vilicus/audit/admin/admin.sock | sed -n 's/^audit: log .* at //p'; }
override $core ExecStart= "ExecStart=$opt/vilicus-testbed core --pending-delay"
sudo systemctl start $core
wait_for "a delay" said $core '^a delay is pending: true$'
sudo systemctl stop $core
sudo rm -rf "$overrides/$core.d"
sudo systemctl daemon-reload
sudo systemctl start $core
unit_holds $core
runs "without a suspension" 1 expect "the security delays are not suspended"

# The clock jumps while the Core runs.
test "$chrony" != active || sudo systemctl stop chrony
moved=86400
sudo date --set="+$moved seconds" >/dev/null
sleep 2
wait_for "the suspension" said $core 'suspend'
if said=$(sudo /usr/bin/vilicus clock acknowledge </dev/null 2>&1); then failed "without a terminal: $said"; fi
echo "$said" | grep -q "there is no terminal to ask on" || failed "without a terminal: $said"
echo "ok: it is not acknowledged without a terminal"
runs "it is not acknowledged without a confirmation" 1 expect "Type yes to go on: " send 'no\n' expect "Nothing was changed"
# The log is lost while the operator reads: the writer runs again without one, and answers. Nothing is acknowledged.
log=/var/lib/vilicus/audit
restart_writer() {
  sudo systemctl kill -s KILL $audit
  "$@"
  sudo systemctl reset-failed $audit
  sudo systemctl start $audit
}
lose() { sudo sh -c "mkdir $log/lost && mv $log/audit.db* $log/lost/"; }
put_back() { sudo sh -c "rm -f $log/audit.db*; mv $log/lost/* $log/ && rmdir $log/lost"; }
held=$(entries)
(sleep 10; restart_writer lose) &
runs "without an audit log nothing is acknowledged" 1 expect "Type yes to go on: " sleep 30 send 'yes\n' \
  expect "The audit writer records nothing now"
wait
said $audit 'No log is begun by itself' || failed "the writer does not miss its log"
restart_writer put_back
# Story 6.3: the entry of the refusal waited in the spool.
all_recorded() { test "$(entries)" = $((held + 2)); }
wait_for "the state shown and the refusal have an entry each" all_recorded
recorded=$(entries)
shown=$(runs "the suspension shown is acknowledged" 0 expect "Cause: the clock of this host jumped" \
  expect "Pending security delays" expect "veto a change of rights" expect "Type yes to go on: " \
  sleep 65 send 'yes\n' expect "Acknowledged." expect "veto a change of rights")
echo "$shown"
is "the state and the acknowledgement have an entry each" "$(entries)" $((recorded + 2))
veto=$(echo "$shown" | tr -d '\r' | sed -n 's/^  \([^ ]*\)  the time any adult has to veto.*/\1/p')
test "$(echo "$veto" | wc -l)" = 2 || failed "the ends: $veto"
before=$(date -d "$(echo "$veto" | head -1)" +%s)
after=$(date -d "$(echo "$veto" | tail -1)" +%s)
# The clock moved by a day and the Core did not run for one: the delay ends about a day later.
test $((after - before)) -gt $((moved - 600)) || failed "the delay ends no later: $veto"
echo "ok: the new end is after the whole duration"
runs "it is acknowledged once" 1 expect "the security delays are not suspended"
sudo systemctl stop $core

# Somebody else at the path, once the Core is gone: it keeps what it is sent.
sudo install -d -o vilicus-core -g vilicus-core -m 0700 $run $run/admin
sudo rm -f $admin
heard=/run/vilicus-gate-heard
listen='import os, socket, sys
s = socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen(); print("listening", flush=True)
while True:
    c = s.accept()[0]; print("heard:", c.recv(100), flush=True)'
impostor() { sudo systemd-run --quiet --unit="$1" --property=User=vilicus-core "$opt/python3" -c "$listen" "$2"; wait_for "$1" said "$1" '^listening$'; }
nothing_heard() { wait_for "$1" said "$2" "^heard: b''\$"; if said "$2" "^heard: b'.+'\$"; then failed "$1: a byte was sent"; fi; echo "ok: $1"; }
impostor vilicus-gate-impostor $admin
begun=$(date '+%Y-%m-%d %H:%M:%S')
runs "a process of the Core's user outside a unit that does not run" 1 expect "is not known to be the Core"
nothing_heard "it got no byte" vilicus-gate-impostor
sudo systemctl stop vilicus-gate-impostor
sudo rm -f $admin
sudo systemctl start $core
sudo mv $admin $run/admin/real.sock
impostor vilicus-gate-impostor-2 $admin
runs "a process of the Core's user beside its unit" 1 expect "is not known to be the Core"
nothing_heard "nor did this one" vilicus-gate-impostor-2
sudo systemctl stop vilicus-gate-impostor-2
sudo mv $admin $run/admin/other.sock
sudo ln -s real.sock $admin
runs "a link, even to the Core's own socket" 1 expect "link"
sudo rm $admin
sudo mv $run/admin/real.sock $admin
runs "the Core's own socket again" 1 expect "the security delays are not suspended"
