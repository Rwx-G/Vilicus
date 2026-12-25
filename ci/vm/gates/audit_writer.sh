# Story 6.1, AC1, AC2 and AC5: the shipped audit writer, whom it serves, and when it begins a log. A client of the
# testbed speaks its protocol, from the units and as the users named here.
. "$(dirname "$0")/common.sh"
. "$here/instance.sh"

audit=vilicus-audit.service
logs=$data/audit
append=/run/vilicus/audit/append.sock
admin=/run/vilicus/audit/admin/admin.sock
asker=$opt/vilicus-testbed
kept=$(sudo mktemp -d)
sudo install -m 0755 -t $opt "$testbed/vilicus-testbed"
id vilicus-gate-user >/dev/null 2>&1 || sudo useradd --system vilicus-gate-user

# What the writer answers a process outside every unit of Vilicus: `as USER GROUPS --append|--status SOCKET`.
as() { sudo systemd-run --quiet --wait --pipe --property=User="$1" --property=SupplementaryGroups="$2" $asker audit "$3" "$4" || true; }
status() { as root "" --status $admin; }
# What a unit is answered, its executable replaced by the client: `unit_asks UNIT --append|--status SOCKET [LINE]`.
unit_asks() {
  local since
  since=$(date '+%Y-%m-%d %H:%M:%S.%6N')
  override "$1" Type=oneshot Restart=no WatchdogSec=0 ${4:-} ExecStart= "ExecStart=-$asker audit $2 $3"
  test -n "${4:-}" || unit_holds "$1" Type Restart WatchdogSec ExecStart >&2
  sudo systemctl restart "$1"
  sudo journalctl --no-pager -o cat --since "$since" -u "$1" | grep '^audit: ' || true
}
refusals() { journal_of $audit | grep -cE "^vilicus audit: $1: refused, not " || true; }
# Whether an answer is a refusal, by whoever.
refused() { case $2 in "audit: refused: "*) echo "ok: $1: $2" ;; *) failed "$1: '$2'" ;; esac; }

# --- Before there is an instance: no key, and no log
sudo systemctl start $audit
unit_holds $audit
wait_for "the missing key is said" said $audit '^vilicus audit: nothing is recorded: there is no audit key'
is "root is told" "$(status)" "audit: audit.no_key"
is "so is the Core" "$(unit_asks $core --append $append)" "audit: audit.no_key"
is "nothing is made" "$(sudo ls -A $logs)" ""
sudo systemctl stop vilicus.target $core $audit

# --- AC2: the log of a new instance
# shellcheck disable=SC2086
at_a_terminal "an instance" 0 "${to_zone[@]}" send 'Europe/Paris\n' expect "The instance is made" $create
is "a log may begin" "$(sudo stat -c '%n %U %a %s' $logs/new-log)" "$logs/new-log vilicus-audit 600 0"
sudo systemctl start $audit
begun_log=$(status)
case $begun_log in "audit: log "*" at 0") echo "ok: $begun_log" ;; *) failed "a new log: '$begun_log'" ;; esac
one_entry="${begun_log% 0} 1"
sudo test ! -e $logs/new-log || failed "the permit stays"
is "the log is the writer's" "$(sudo stat -c '%U %G %a' $logs $logs/audit.db | xargs)" \
  "vilicus-audit vilicus-audit 700 vilicus-audit vilicus-audit 600"
if sudo head -c 16 $logs/audit.db | grep -q SQLite; then failed "the log is in clear"; fi
echo "ok: the log is not in clear"

# --- AC1: whom it serves
is "the sockets" "$(sudo stat -c '%a %U %G' ${append%/*} $append ${admin%/*} $admin | xargs)" \
  "750 vilicus-audit vilicus-audit 660 vilicus-audit vilicus-audit 700 vilicus-audit vilicus-audit 600 vilicus-audit vilicus-audit"
is "the Core adds an entry" "$(unit_asks $core --append $append)" "audit: recorded at 1"
is "root sees it" "$(status)" "$one_entry"
refused "the Core on the socket of root" "$(unit_asks $core --status $admin)"
sudo systemctl stop $core
# The kernel refuses who has not the group.
for user in vilicus-gateway vilicus-egress vilicus-gate-user; do
  for asked in "--append $append" "--status $admin"; do
    # shellcheck disable=SC2086
    answer=$(as $user "" $asked)
    case $answer in *"Permission denied"*) echo "ok: $user: $asked: $answer" ;; *) failed "$user: $asked: '$answer'" ;; esac
  done
done
# The writer refuses who has it by a mistake of the host, the Core's own user and root outside the Core's unit.
before=$(refusals append)
for user in root vilicus-core vilicus-gateway vilicus-egress vilicus-gate-user; do
  refused "$user with the group" "$(as $user vilicus-audit --append $append)"
done
is "the writer refused each" "$(refusals append)" $((before + 5))
before=$(refusals admin)
refused "the writer's own user on the socket of root" "$(as vilicus-audit "" --status $admin)"
is "the writer refused it" "$(refusals admin)" $((before + 1))
# The other units, as they are shipped and as root. An instance of a template runs beside a Core only.
override $core Type=exec Restart=no WatchdogSec=0 ExecStart= "ExecStart=$opt/python3 $opt/unit_probe.py listen @vilicus-gate-core"
sudo systemctl start $core
for unit in vilicus-gateway vilicus-egress vilicus-ai@probe vilicus-plugin@probe; do
  unit=$unit.service
  sudo install -d -o vilicus-core -m 0755 "$run/peer/$unit"
  for who in "" User=root; do
    for asked in "--append $append" "--status $admin"; do
      # shellcheck disable=SC2086
      refused "$unit ${who:-as shipped}: $asked" "$(unit_asks "$unit" $asked $who)"
    done
  done
done
sudo systemctl stop $core
# The directories of the probes are root's, which the Core refuses.
sudo rm -rf --one-file-system "$run/peer"
is "none of them added an entry" "$(status)" "$one_entry"

# --- AC5: the socket of the units helper for the writer
socket=/run/vilicus/units/audit.sock
ask_audit() { sudo -u "$1" perl -e "$client" $socket "$2
"; }
override $core
sudo systemctl start $core
path=$(systemctl show --property=ControlGroup --value $core)
is "the helper's socket" "$(sudo stat -c '%a %U' $socket)" "600 vilicus-audit"
is "the cgroup of the Core" "$(ask_audit vilicus-audit "cgroup $core")" "active $path"
for unit in $core vilicus-gateway.service $audit vilicus-plugin@a.service vilicus-ai@a.service ssh.service; do
  for verb in start stop restart cgroup; do
    test "$verb $unit" != "cgroup $core" || continue
    is "$verb $unit" "$(ask_audit vilicus-audit "$verb $unit")" refused
  done
done
is "the Core still runs" "$(systemctl is-active $core)" active
# Story 6.2: it is the shipped Core, which sent the entry of the new instance.
one_entry="${begun_log% 0} 2"
recorded() { test "$(status)" = "$one_entry"; }
wait_for "the shipped Core adds its entry" recorded
for user in vilicus-core vilicus-egress vilicus-gate-user; do
  is "$user" "$(ask_audit $user "cgroup $core")" "Permission denied"
done
sudo chmod 0666 $socket
for user in vilicus-core vilicus-egress vilicus-gate-user; do
  is "$user on an open socket" "$(ask_audit $user "cgroup $core")" refused
done
sudo chmod 0600 $socket

# --- The log outlives its writer, and a lost one is not replaced
main=$(main_pid $audit)
sudo systemctl kill --signal=KILL $audit
replaced() { local now; now=$(main_pid $audit); test "$now" != 0 && test "$now" != "$main" && systemctl is-active --quiet $audit; }
wait_for "the writer is started again" replaced
is "a killed writer lost nothing" "$(status)" "$one_entry"
sudo systemctl stop vilicus.target $audit
sudo mv $logs/audit.db "$kept/"
is "a stopped writer leaves one file" "$(sudo ls -A $logs)" ""
sudo systemctl start $audit
is "a lost log is said" "$(status)" "audit: audit.no_log"
is "nothing takes its place" "$(sudo ls -A $logs)" ""
wait_for "the operator is told how to begin one" said $audit 'have root make the file new-log in /var/lib/vilicus/audit'
# What SQLite kept beside it is a lost log too, whatever root allows.
sudo install -m 0600 -o vilicus-audit -g vilicus-audit /dev/null $logs/audit.db-wal
sudo install -m 0600 -o vilicus-audit -g vilicus-audit /dev/null $logs/new-log
is "a write-ahead log alone is a lost log" "$(status)" "audit: audit.no_log"
wait_for "it is named" said $audit "audit.db is missing, and $logs/audit.db-wal is left of it"
is "nothing takes its place either" "$(sudo ls -A $logs | xargs)" "audit.db-wal new-log"
sudo find $logs -mindepth 1 -delete
# As packaging/README.md says.
sudo install -m 0600 -o vilicus-audit -g vilicus-audit /dev/null $logs/new-log
another=$(status)
case $another in
  "$begun_log") failed "the log has the id of the lost one" ;;
  "audit: log "*" at 0") echo "ok: another log, without a restart" ;;
  *) failed "another log: '$another'" ;;
esac
sudo systemctl stop $audit
sudo cp -p "$kept/audit.db" $logs/audit.db
sudo systemctl start $audit
is "the first log is back" "$(status)" "$one_entry"

# --- The files are those of the writer for as long as it runs
sudo cp -p "$kept/audit.db" "$kept/older"
is "an entry" "$(unit_asks $core --append $append)" "audit: recorded at 3"
three_entries="${begun_log% 0} 3"
sudo mv $logs/audit.db-wal "$kept/wal"
is "a write-ahead log that is gone is said" "$(status)" "audit: audit.damaged"
wait_for "its entries are saved" said $audit 'audit.db-wal was removed or replaced, and what it held is now in audit.db'
is "the Core is not told that an entry is kept" "$(unit_asks $core --append $append)" "audit: audit.damaged"
sudo systemctl restart $audit
is "no entry was lost" "$(status)" "$three_entries"
sudo cp "$kept/older" $logs/audit.db
is "an older log written over it is said" "$(unit_asks $core --append $append)" "audit: audit.damaged"
sudo systemctl stop $audit
sudo cmp "$kept/older" $logs/audit.db || failed "the writer changed the file that was put there"
echo "ok: the writer left the file that was put there"

# --- A stop at any moment of a start leaves the log as it was, and nothing beside it
sudo find $logs -mindepth 1 -delete
sudo cp -p "$kept/older" $logs/audit.db
older=$(sudo sha256sum $logs/audit.db)
since=$(date '+%Y-%m-%d %H:%M:%S.%6N')
# The log is opened at the end of a start, which takes this many milliseconds.
started=$(date +%s%3N)
sudo systemctl start $audit
whole=$(($(date +%s%3N) - started))
sudo systemctl stop $audit
test $whole -lt 1000 || whole=999
for earlier in $(seq 0 119); do
  moment=$(printf '0.%03d' $((whole > earlier / 2 ? whole - earlier / 2 : 0)))
  sudo systemctl start --no-block $audit
  sleep "$moment"
  sudo systemctl stop $audit
  left=$(sudo ls -A $logs | xargs)
  test "$left" = audit.db || failed "a stop after $moment s leaves '$left'"
done
is "the log after the stops" "$(sudo sha256sum $logs/audit.db)" "$older"
taken_back=$(sudo journalctl --no-pager -o cat --since "$since" -u $audit | grep -c "this process is told to stop" || true)
echo "ok: $taken_back of them came before the log was open"
sudo systemctl start $audit
is "it opens after them" "$(status)" "$one_entry"
sudo systemctl stop $audit

# --- A damaged log stays as it is, with the entries a crash left beside it, and uses up the permit
sudo find $logs -mindepth 1 -delete
sudo cp -p "$kept/older" $logs/audit.db
override $audit Restart=no
sudo systemctl start $audit
is "an entry after the copy" "$(unit_asks $core --append $append)" "audit: recorded at 3"
sudo systemctl kill --signal=KILL $audit
ended() { ! systemctl is-active --quiet $audit; }
wait_for "the writer is dead" ended
sudo test -s $logs/audit.db-wal || failed "the crash left no write-ahead log"
override $audit
sudo dd if=/dev/urandom of=$logs/audit.db bs=4096 count=1 conv=notrunc status=none
sudo install -m 0600 -o vilicus-audit -g vilicus-audit /dev/null $logs/new-log
damaged=$(sudo sha256sum $logs/audit.db $logs/audit.db-wal)
sudo systemctl start $audit
is "a damaged log is said" "$(status)" "audit: audit.damaged"
is "the Core is told" "$(unit_asks $core --append $append)" "audit: audit.damaged"
sudo test ! -e $logs/new-log || failed "the permit stays beside a damaged log"
sudo systemctl stop $audit
is "it stays as it is" "$(sudo sha256sum $logs/audit.db $logs/audit.db-wal)" "$damaged"
