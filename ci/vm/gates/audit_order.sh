# Story 5.4, AC8 (AD-17): the operator or the host stops the Core and the audit writer, during an action. The Core
# ends first, so the writer still takes the entry of that action. Story 6.1, AC6: also when the writer alone is told
# to stop first. Story 6.2, AC5: the entry is the one the Core makes of the action. The writer
# is the shipped one; the Core is the testbed's, but for the end, where the shipped one is.
. "$(dirname "$0")/common.sh"
. "$here/instance.sh"

audit=vilicus-audit.service
socket=/run/vilicus/audit/append.sock
sudo install -m 0755 -t $opt "$testbed/vilicus-testbed"
# shellcheck disable=SC2086
at_a_terminal "an instance" 0 "${to_zone[@]}" send 'Europe/Paris\n' expect "The instance is made" $create
# How many entries the log had when the writer last opened it.
opened() { journal_of $audit | sed -n 's/^vilicus audit: the log .* is open, entries=\([0-9]*\)$/\1/p' | tail -n 1; }
override $core ExecStart= "ExecStart=$opt/vilicus-testbed core --stop-during-a-call /var/lib/vilicus/work $socket"

# Starts all of Vilicus, and waits for the action.
begin() {
  sudo systemctl stop vilicus.target
  sudo rm -rf --one-file-system /var/lib/vilicus/work
  sudo install -d -o vilicus-core -m 0700 /var/lib/vilicus/work
  begun=$(date '+%Y-%m-%d %H:%M:%S.%6N')
  sudo systemctl start vilicus.target
  wait_for "the audit writer came with the Core" said $audit '^vilicus audit: the log .* is open, entries='
  entries=$(opened)
  wait_for "the action" said $core '^the call runs$'
  # Not before it runs: systemd shows no watchdog for a unit it never started.
  unit_holds $core ExecStart
}
# Looks for the entry once both ended, and for the order in which systemd says it stopped them.
recorded() {
  local name=$1
  entries=$((entries + 1))
  wait_for "$name: the Core ended" said $core '^vilicus core: stopped$'
  wait_for "$name: the audit writer ended" said $audit '^Stopped vilicus-audit'
  sudo journalctl --no-pager -o short-precise --since "$begun" -u $core -u $audit
  said $core '^committed: true, keys wiped: true$' || failed "$name: the action was not committed"
  if said $core 'is not known to be recorded'; then failed "$name: the entry was not acknowledged"; fi
  said $audit "^vilicus audit: the log is closed, entries=$entries\$" || failed "$name: the log does not end with it"
  if said $audit 'is served no more'; then failed "$name: the writer did not wait for the Core"; fi
  local order=${2:-Stopping vilicus-core Stopped vilicus-core Stopping vilicus-audit Stopped vilicus-audit}
  is "$name: the order" "$(sudo journalctl --no-pager -o cat --since "$begun" -u $core -u $audit \
    | sed -n 's/^\(Stopped\|Stopping\) \(vilicus-[a-z]*\).*/\1 \2/p' | head -n $(($(wc -w <<<"$order") / 2)) | xargs)" "$order"
}
# One round: a command while the action runs, then the entry and the order.
round() {
  local name=$1
  shift
  begin
  "$@"
  recorded "$name"
}

stop_target() { sudo systemctl stop vilicus.target; left=$(systemctl is-active $core $audit | xargs); }
round "the stop of the target" stop_target
is "the stop of the target waited for its members" "$left" "inactive inactive"
round "the restart of the target" sudo systemctl restart vilicus.target
wait_for "the Core runs again" systemctl is-active --quiet $core
is "the audit writer runs again" "$(systemctl is-active $audit)" active
starts=$(sudo journalctl --no-pager -o cat --since "$begun" -u $core -u $audit | sed -n 's/^Started \(vilicus-[a-z]*\).*/\1/p' | tail -n +3 | head -n 2 | xargs)
is "it started before the Core" "$starts" "vilicus-audit vilicus-core"
round "the Core named first" sudo systemctl stop $core $audit
# As the host does: one job, of a target that conflicts with both, the audit writer first.
printf '%s\n' '[Unit]' "Conflicts=$audit $core" | sudo tee $overrides/vilicus-gate-shutdown.target >/dev/null
sudo systemctl daemon-reload
round "the end of the host" sudo systemctl start vilicus-gate-shutdown.target

# The writer is told to stop while the Core has its connection: it takes nobody new, and stays for the Core.
begin
sudo systemctl stop --no-block $audit
wait_for "the writer stops" said $audit '^vilicus audit: stopping: no new connection is taken$'
closed() { ! sudo $opt/vilicus-testbed audit --append $socket | grep -v 'Connection refused'; }
wait_for "it takes no new connection" closed
is "it waits for the Core" "$(systemctl is-active $audit $core | xargs)" "deactivating active"
sudo systemctl stop $core
# The two end within a moment of each other, the writer once the Core's process left: systemd may name either first.
recorded "the writer named first" "Stopping vilicus-audit Stopping vilicus-core"

# The writer alone fails, then restarts: the Core stays, and its keys with it (AD-17).
override $core
sudo systemctl start vilicus.target
sudo systemctl start $audit $core
main=$(main_pid $core)
writer=$(main_pid $audit)
# Story 6.2: the shipped Core tells the shipped writer that the instance was made, once.
counted() { sudo $opt/vilicus-testbed audit --status /run/vilicus/audit/admin/admin.sock | sed -n 's/^audit: log .* at //p'; }
made() { test "$(counted)" = $((entries + 1)); }
wait_for "the entry of the new instance" made
replaced() { local now; now=$(main_pid $audit); test "$now" != 0 && test "$now" != "$writer"; }
sudo systemctl kill --signal=KILL $audit
wait_for "the audit writer is started again" replaced
sleep 1
is "a crash of the audit writer leaves the Core" "$(systemctl is-active $core) $(main_pid $core)" "active $main"
writer=$(main_pid $audit)
sudo systemctl restart $audit
wait_for "the audit writer restarted" replaced
sleep 1
is "a restart of the audit writer leaves the Core" "$(systemctl is-active $core) $(main_pid $core)" "active $main"
is "the entry is recorded once" "$(counted)" $((entries + 1))
# The Core connects again by itself, and records on.
at_a_terminal "a command after the restart" 1 expect "the security delays are not suspended" -- /usr/bin/vilicus clock acknowledge
is "the command has its entry" "$(counted)" $((entries + 2))
# Story 6.3, AC1: while the writer is down the entry of a command that changes nothing waits in the spool, also
# through a restart of the Core, and each is recorded once the writer is back.
override $audit Type=exec WatchdogSec=0 ExecStart= "ExecStart=$opt/python3 $opt/unit_probe.py listen @vilicus-gate-audit"
sudo systemctl restart $audit
spool=/var/lib/vilicus/audit-spool
without_the_writer() { at_a_terminal "$1" 1 expect "the security delays are not suspended" -- /usr/bin/vilicus clock acknowledge; }
without_the_writer "a command without the audit writer"
without_the_writer "another"
said $core 'the audit writer does not record' || failed "the instance admin is not told"
is "the spool is the Core's" "$(sudo stat -c '%U %G %a' $spool)" "vilicus-core vilicus-core 600"
if sudo grep -aq 'clock\.' $spool; then failed "an entry is in clear"; fi
sudo systemctl restart $core
wait_for "the Core runs again without the writer" systemctl is-active --quiet $core
without_the_writer "a command of the next Core"
override $audit
sudo systemctl restart $audit
all_recorded() { test "$(counted)" = $((entries + 5)); }
wait_for "what waited is recorded" all_recorded
at_a_terminal "a command with the writer back" 1 expect "the security delays are not suspended" -- /usr/bin/vilicus clock acknowledge
is "its entry comes after them, and none twice" "$(counted)" $((entries + 6))
# The chain holds over what was recorded late, from the first entry to the last.
status=0
shown=$(sudo /usr/bin/vilicus audit verify </dev/null 2>&1) || status=$?
echo "$shown"
is "the chain is whole after the replay" "$status" 0
is "up to its last entry" "$(sed -n 's/^  Entry count: //p' <<<"$shown")" $((entries + 6))
