# Story 6.4: `vilicus audit verify` and `vilicus audit compare` of the shipped CLI, over the shipped audit writer and
# the shipped Core: the status of each end, what the Core records, and what only an earlier note shows.
. "$(dirname "$0")/common.sh"
. "$here/instance.sh"

audit=vilicus-audit.service
logs=$data/audit
user=vilicus-gate-user
kept=$(sudo mktemp -d)
sudo install -m 0755 -t $opt "$testbed/vilicus-testbed"
id $user >/dev/null 2>&1 || sudo useradd --system $user
# shellcheck disable=SC2086
at_a_terminal "an instance" 0 "${to_zone[@]}" send 'Europe/Paris\n' expect "The instance is made" $create
sudo systemctl start vilicus.target

# Starts everything again. This gate does so more often than the five times in ten seconds that systemd allows the
# sockets of the units helper, without which the writer knows no Core: the count begins anew each time. They are
# named, since a pattern passes over the units that are stopped.
starts() {
  sudo systemctl reset-failed vilicus-units.socket vilicus-units-audit.socket vilicus-units-egress.socket
  sudo systemctl start vilicus.target
  wait_for "the Core runs" systemctl is-active --quiet $core
}
entries() { sudo $opt/vilicus-testbed audit --status /run/vilicus/audit/admin/admin.sock | sed -n 's/^audit: log .* at //p'; }
has() { test "$(entries)" = "$1"; }
# The Core sends what it owes every 30 seconds.
owed() {
  for _ in $(seq 45); do has "$2" && echo "ok: $1" && return 0; sleep 1; done
  failed "$1: the log has $(entries) entries, wanted $2"
}
# Runs the check as `who`, without a terminal, and leaves what it showed in `shown`: `verifies NAME STATUS [WHO]`.
verifies() {
  local status=0
  shown=$(sudo -u "${3:-root}" /usr/bin/vilicus audit verify </dev/null 2>&1) || status=$?
  echo "$shown"
  is "$1" "$status" "$2"
}
shows() { echo "$shown" | grep -qF -- "$1" || failed "it does not show '$1'"; echo "ok: it shows '$1'"; }
# How often the Core said that the log lost the last entry it knew in it.
lost_ends() { journal_of $core | grep -c "the audit log had [0-9]* entries, and it has not the last"; }
ends_lost() { is "$1" "$(lost_ends)" "$2"; }
told_ends() { test "$(lost_ends)" = "$1"; }
count() { echo "$shown" | sed -n 's/^  Entry count: //p'; }
hash() { echo "$shown" | sed -n 's/^  Head hash:   //p'; }

# --- AC1: a whole log, and AC3: the check has its entry
wait_for "the entry of the new instance" has 1
verifies "a whole log" 0
is "its entry count" "$(count)" 1
is "its head hash" "$(hash | grep -cE '^[0-9a-f]{72}$')" 1
shows "This does not show that the end of the log was cut, or an older copy put back"
is "the check has its entry" "$(entries)" 2
wait_for "the writer's journal has it" said $audit '^vilicus audit: root had the chain checked: the log .* is whole, entries=1$'

# --- Who may not ask
verifies "a user of the host" 4 $user
shows "Only root"
status=0
sudo -u $user /usr/bin/vilicus audit compare </dev/null || status=$?
is "nor compare, and it asks for no note" "$status" 4
is "it left no entry" "$(entries)" 2
status=0
said=$(sudo /usr/bin/vilicus audit 2>&1) || status=$?
echo "$said"
is "the role is not taken for the command" "$status" 1
is "the writer still serves" "$(entries)" 2

# --- The writer is away: that is no broken chain, and the Core has the entry for later
override $audit Restart=no
sudo systemctl kill --signal=KILL $audit
ended() { ! systemctl is-active --quiet $audit; }
wait_for "the writer is dead" ended
verifies "without the audit writer" 1
shows "the audit writer does not run"
verifies "a user of the host, without it" 4 $user
override $audit
sudo systemctl start $audit
owed "the entry comes once the writer is back" 3

# --- An older copy, put back while the writer was stopped (R68)
sudo systemctl stop vilicus.target $audit
sudo cp -p $logs/audit.db "$kept/older"
starts
verifies "one" 0
verifies "two" 0
verifies "three" 0
noted_count=$(count)
noted_hash=$(hash)
is "the note is of a later end" "$noted_count" 5
compare() {
  at_a_terminal "$1" "$2" expect "entry count" send "$noted_count\\n" expect "head hash" send "$noted_hash\\n" \
    expect "$3" -- /usr/bin/vilicus audit compare
}
compare "the log has what was noted" 0 "It still has entry 5 as it was noted."
ends_lost "nothing is lost for the Core, though it and the writer were stopped" 0
sudo systemctl stop vilicus.target $audit
sudo cp -p $logs/audit.db "$kept/whole"
sudo cp -p "$kept/older" $logs/audit.db
starts
wait_for "the Core notices it by itself" said $core 'the audit log had 7 entries, .*: it has 3 now'
verifies "the older copy holds by itself" 0
is "with the count it had" "$(count)" 3
# The last check added its own entry.
compare "the note shows it" 3 "whole up to entry 4, and it ends before entry 5"
is "the Core has it recorded" "$(entries)" 5

# --- AC2, AC3: a page that was changed. No log takes the entry: the Core keeps it.
sudo systemctl stop vilicus.target $audit
sudo cp -p "$kept/whole" $logs/audit.db
sudo dd if=/dev/urandom of=$logs/audit.db bs=4096 count=1 conv=notrunc status=none
damaged=$(sudo sha256sum $logs/audit.db)
starts
verifies "a damaged log" 3
shows "THE CHAIN OF THE AUDIT LOG IS BROKEN at entry 0"
shows "The audit log does not have it yet"
is "the log is as it was" "$(sudo sha256sum $logs/audit.db)" "$damaged"
sudo systemctl stop vilicus.target $audit
sudo cp -p "$kept/whole" $logs/audit.db
starts
# The copy has seven, the last one of the first comparison.
owed "the entry of the broken log is recorded once a log takes it" 8
verifies "the log that was put back" 0
is "its entry count" "$(count)" 8
# When the writer answers before core.db is open, the Core compares about a second later.
wait_for "the Core notices the log that took its place" told_ends 2
ends_lost "the Core told of the older copy once, and of the log that took its place" 2

# --- The log is taken away: a break for the writer that had it open, and after a restart for a note alone
sudo mkdir "$kept/away"
sudo find $logs -name 'audit.db*' -exec mv -t "$kept/away" {} +
verifies "a log taken away under the writer" 3
shows "audit.db is not there, and it was"
sudo systemctl stop vilicus.target $audit
starts
verifies "no log, and nobody knows of one" 1
shows "there is no audit log"
compare "a note knows of one" 3 "audit.db is not there, and it was"
sudo systemctl stop vilicus.target $audit
sudo find "$kept/away" -name 'audit.db*' -exec mv -t $logs {} +
starts
# Nine with the last check, and the three that no log took.
owed "the entries of the checks without a log are recorded" 12
ends_lost "a log that was away and is put back has lost nothing" 2

# --- D178: the loss is told again after a day, though the Core was restarted since, until root acknowledges it.
chrony=$(systemctl is-active chrony || true)
moved=0
back() {
  test $moved = 0 || sudo date --set="-$moved seconds" >/dev/null
  moved=0
  test "$chrony" != active || sudo systemctl start chrony
}
trap 'reset_units; back' EXIT
test "$chrony" != active || sudo systemctl stop chrony
moved=86400
sudo date --set="+$moved seconds" >/dev/null
wait_for "the loss is told again after a day" said $core '^vilicus core: not acknowledged yet: .*the audit log had 5 entries, .*: it has [78] now'
starts
held=$(entries)
status=0
said=$(sudo -u $user /usr/bin/vilicus audit acknowledge </dev/null 2>&1) || status=$?
is "a user of the host does not acknowledge it" "$status" 4
echo "$said" | grep -q "Only root" || failed "a user of the host is not told why: $said"
status=0
said=$(sudo /usr/bin/vilicus audit acknowledge </dev/null 2>&1) || status=$?
is "nor root without a terminal" "$status" 1
echo "$said" | grep -q "there is no terminal to ask on" || failed "without a terminal: $said"
# The Core has core.db open, since it knew the loss.
ends_lost "a start does not tell it again" 3
back
# The larger of the two losses is that of the copy that grew: the whole log took its place, and it is not known how
# many of its five entries went. Each step of root has its entry.
of_root="-- /usr/bin/vilicus audit acknowledge"
# shellcheck disable=SC2086
at_a_terminal "nor without a confirmation" 1 expect "Type yes to go on: " send 'no\n' expect "Nothing was changed" $of_root
is "the loss was shown twice" "$(entries)" $((held + 2))
# shellcheck disable=SC2086
at_a_terminal "the loss shown is acknowledged" 0 expect "Entries it had:             5" \
  expect "it is not known how many are gone" expect "2 losses" expect "Type yes to go on: " send 'yes\n' \
  expect "Acknowledged." $of_root
is "with an entry for what was shown and one for the acknowledgement" "$(entries)" $((held + 4))
wait_for "the journal of the Core has it" said $core 'the instance admin acknowledged that the audit log lost its end: it had 5 entries, and then [78], times=2'
starts
# shellcheck disable=SC2086
at_a_terminal "it is acknowledged once" 1 expect "no loss of the audit log that waits to be acknowledged" $of_root
ends_lost "the acknowledged loss is told no more" 3

# --- D178: a new log, which root permits, waits for the acknowledgement as well, and is said to be what to expect.
sudo systemctl stop vilicus.target $audit
held=$(sudo mktemp -d -p "$kept")
sudo find $logs -name 'audit.db*' -exec mv -t "$held" {} +
sudo install -m 0600 -o vilicus-audit -g vilicus-audit /dev/null $logs/new-log
starts
wait_for "the Core tells of the new log" said $core 'root began a new log with the permit .new-log.; if nobody did'
# shellcheck disable=SC2086
at_a_terminal "the new log is shown as that" 1 expect "Another audit log took the place of the last one" \
  expect "this is what to expect" expect "Type yes to go on: " send 'no\n' expect "Nothing was changed" $of_root
ends_lost "a new log is no lost end" 3
# Its end is cut before anybody acknowledged that: that is told as a cut, and shown beside it.
sudo systemctl stop vilicus.target $audit
sudo cp -p $logs/audit.db "$held/new"
starts
verifies "the new log" 0
sudo systemctl stop vilicus.target $audit
sudo cp -p "$held/new" $logs/audit.db
starts
wait_for "the cut is told at once" told_ends 4
# shellcheck disable=SC2086
at_a_terminal "both are acknowledged" 0 expect "The audit log has not the last entry any more" \
  expect "Another audit log took the place of the last one" expect "that explains the new log, and not the lost end" \
  expect "Type yes to go on: " send 'yes\n' expect "Acknowledged." $of_root
# shellcheck disable=SC2086
at_a_terminal "once as well" 1 expect "no loss of the audit log that waits to be acknowledged" $of_root
