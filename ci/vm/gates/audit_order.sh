# Story 5.4, AC8 (AD-17): the operator or the host stops the Core and the audit writer, during an action. The Core
# ends first, so the writer still takes the entry of that action. Story 6.1, AC6: also when the writer alone is told
# to stop first. The writer is the shipped one; the Core is the testbed's, which sends it one entry.
. "$(dirname "$0")/common.sh"
. "$here/instance.sh"

audit=vilicus-audit.service
socket=/run/vilicus/audit/append.sock
sudo install -m 0755 -t $opt "$testbed/vilicus-testbed"
# shellcheck disable=SC2086
at_a_terminal "an instance" 0 "${to_zone[@]}" send 'Europe/Paris\n' expect "The instance is made" $create
entries=0
override $core ExecStart= "ExecStart=$opt/vilicus-testbed core --stop-during-a-call /var/lib/vilicus/work $socket"

# Starts all of Vilicus, and waits for the action.
begin() {
  sudo systemctl stop vilicus.target
  sudo rm -rf --one-file-system /var/lib/vilicus/work
  sudo install -d -o vilicus-core -m 0700 /var/lib/vilicus/work
  begun=$(date '+%Y-%m-%d %H:%M:%S.%6N')
  sudo systemctl start vilicus.target
  wait_for "the audit writer came with the Core" said $audit "^vilicus audit: the log .* is open, entries=$entries\$"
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
  said $core "^entry: recorded at $entries\$" || failed "$name: the entry was not acknowledged"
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
