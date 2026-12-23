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

# One round: starts both, and stops them by the command it is given while the action runs.
round() {
  local name=$1
  shift
  sudo rm -rf --one-file-system /var/lib/vilicus/work $entries
  sudo install -d -o vilicus-core -m 0700 /var/lib/vilicus/work
  begun=$(date '+%Y-%m-%d %H:%M:%S.%6N')
  sudo systemctl start $core
  unit_holds $core ExecStart
  wait_for "the audit writer came with the Core" said $audit '^listening$'
  wait_for "the action" said $core '^the call runs$'
  sudo test ! -e $entries || failed "an entry before the end of the action"
  "$@"
  wait_for "$name: both ended" ended
  sudo journalctl --no-pager -o short-precise --since "$begun" -u $core -u $audit
  said $core '^committed: true, keys wiped: true$' || failed "$name: the action was not committed"
  said $core '^entry: recorded$' || failed "$name: the entry was not acknowledged"
  is "$name: the entry" "$(sudo cat $entries)" "an entry of the testbed"
  is "$name: the order" "$(sudo journalctl --no-pager -o cat --since "$begun" -u $core -u $audit \
    | sed -n 's/^\(Stopped\|Stopping\) \(vilicus-[a-z]*\).*/\1 \2/p' | xargs)" \
    "Stopping vilicus-core Stopped vilicus-core Stopping vilicus-audit Stopped vilicus-audit"
}
ended() { ! systemctl is-active --quiet $audit && ! systemctl is-active --quiet $core; }

round "the operator" sudo systemctl stop $core $audit
# As the host does: one job, of a target that conflicts with both, the audit writer first.
printf '%s\n' '[Unit]' "Conflicts=$audit $core" | sudo tee $overrides/vilicus-gate-shutdown.target >/dev/null
sudo systemctl daemon-reload
round "the end of the host" sudo systemctl start vilicus-gate-shutdown.target
