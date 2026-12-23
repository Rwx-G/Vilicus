# Story 5.4, AC8 (AD-17): the operator or the host stops the Core and the audit writer, during an action. The Core
# ends first, so the writer still takes the entry of that action. The writer is not built: a double under its
# shipped unit records what it is sent, and ends at once when it is told to.
. "$(dirname "$0")/common.sh"

audit=vilicus-audit.service
entries=/var/lib/vilicus/audit/entries
socket=/run/vilicus/audit/audit.sock
sudo install -m 0755 -t $opt "$testbed/vilicus-testbed"
override $audit RuntimeDirectory=vilicus/audit BindPaths=/run/vilicus/audit ExecStart= \
  "ExecStart=$opt/python3 $opt/unit_probe.py record $socket $entries"
override $core ExecStart= "ExecStart=$opt/vilicus-testbed core --stop-during-a-call /var/lib/vilicus/work $socket"

# One round: starts all of Vilicus, runs a command while the action runs, and looks for the entry and the order.
round() {
  local name=$1
  shift
  sudo systemctl stop vilicus.target
  sudo rm -rf --one-file-system /var/lib/vilicus/work $entries
  sudo install -d -o vilicus-core -m 0700 /var/lib/vilicus/work
  begun=$(date '+%Y-%m-%d %H:%M:%S.%6N')
  sudo systemctl start vilicus.target
  wait_for "the audit writer came with the Core" said $audit '^listening$'
  wait_for "the action" said $core '^the call runs$'
  # Not before it runs: systemd shows no watchdog for a unit it never started.
  unit_holds $core ExecStart
  sudo test ! -e $entries || failed "an entry before the end of the action"
  "$@"
  wait_for "$name: the Core ended" said $core '^vilicus core: stopped$'
  wait_for "$name: the audit writer ended" said $audit '^Stopped vilicus-audit'
  sudo journalctl --no-pager -o short-precise --since "$begun" -u $core -u $audit
  said $core '^committed: true, keys wiped: true$' || failed "$name: the action was not committed"
  said $core '^entry: recorded$' || failed "$name: the entry was not acknowledged"
  is "$name: the entry" "$(sudo head -n 1 $entries)" "an entry of the testbed"
  is "$name: the order" "$(sudo journalctl --no-pager -o cat --since "$begun" -u $core -u $audit \
    | sed -n 's/^\(Stopped\|Stopping\) \(vilicus-[a-z]*\).*/\1 \2/p' | head -n 4 | xargs)" \
    "Stopping vilicus-core Stopped vilicus-core Stopping vilicus-audit Stopped vilicus-audit"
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

# The writer alone fails, then restarts: the Core stays, and its keys with it (AD-17).
override $core
sudo systemctl start vilicus.target
sudo systemctl start $audit $core
main=$(main_pid $core)
writer=$(main_pid $audit)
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
