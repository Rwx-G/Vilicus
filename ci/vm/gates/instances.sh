# Story 10.1: the instances of an AI process and of a plugin, played by the doubles, from their start by the Core
# to their end.
#
# - AC1: the Core has systemd start and stop both, the plugin from the shipped unit without a line changed;
# - AC2 and AC5: the plugin is greeted and served, and what breaks the protocol, a request of MCP among it, has its
#   connection closed;
# - AC3: the AI process lists and calls its tool over MCP, and each request that is not of a closed type is refused;
# - AC4 and AC5: a process of another unit is refused, MCP on the socket of the AI process included, and the audit
#   log has it;
# - AC6: the Core's user, which may put a link to /run or / in the place of nothing systemd mounts; the
#   arrangement before D175, set up beside it, gives an instance what the link leads to;
# - Story 10.13, AC1: what the plugin stores is encrypted in the directory of the Core, and there for its next run;
# - Story 10.9, AC4: `vilicus killswitch` has both stopped, and a Core that starts anew starts neither;
# - AC8: one slice bounds the tasks and the memory of all instances, and one mount what the Core puts in their
#   directories, which systemd removes itself;
# - nothing is left in a directory over a restart of its instance or of the Core, and an instance that the Core which
#   runs did not start is stopped.
. "$(dirname "$0")/common.sh"
. "$here/instance.sh"

gate=/run/vilicus-gate
plugins=/usr/lib/vilicus/plugins
plugin=vilicus-plugin@double.service
# The name the Core makes of the role, the member and the provider of the testbed.
ai=vilicus-ai@planner-bqgaoomp-double.service
double=$opt/vilicus-double-plugin
slice=vilicus-instances.slice
bounds=/sys/fs/cgroup/vilicus.slice/$slice
audited=/run/vilicus/audit/admin/admin.sock
cleanup() {
  sudo systemctl revert $slice >/dev/null 2>&1 || true
  reset_units
  sudo rm -rf --one-file-system $gate $plugins
}
trap cleanup EXIT
sudo install -m 0755 -t $opt "$testbed/vilicus-testbed" "$testbed/vilicus-double-plugin" "$testbed/vilicus-double-ai"
sudo install -D -m 0755 "$testbed/vilicus-double-plugin" $plugins/double
id vilicus-gate-user >/dev/null 2>&1 || sudo useradd --system vilicus-gate-user
# shellcheck disable=SC2086
at_a_terminal "an instance" 0 "${to_zone[@]}" send 'Europe/Paris\n' expect "The instance is made" $create
entries() { sudo $opt/vilicus-testbed audit --status $audited | sed -n 's/^audit: log .* at //p'; }
gone() { ! sudo test -e "$1"; }
of_core() { sudo -u vilicus-core -g vilicus-core "$@" 2>/dev/null; }

# --- AC1: started by the Core
sudo mkdir -p $gate
# Both files lie outside what the Core sees of /run.
override $core ExecStart= "ExecStart=$opt/vilicus-testbed core --instances $gate/unlock $gate/stop double" BindReadOnlyPaths=$gate
override $ai ExecStart= "ExecStart=$opt/vilicus-double-ai stay $peers/core.sock"
sudo systemctl start vilicus.target
wait_for "the Core started the plugin" said $core "^vilicus core: $plugin: started\$"
wait_for "the Core started the AI process" said $core "^vilicus core: $ai: started\$"
is "both run" "$(systemctl is-active $plugin $ai | xargs)" "active active"
unit_holds $plugin
unit_holds $ai ExecStart
unit_holds "$(directory_unit $plugin)"
unit_holds $slice
is "the modes" "$(cd / && sudo stat -c '%a %U %G' $peers $peers/$plugin $peers/$plugin/core.sock | xargs)" \
  "710 root vilicus-core 775 root vilicus-core 666 vilicus-core vilicus-core"

# --- AC2 and AC5
wait_for "the plugin is served" said $plugin '^served$'
echo "ok: the plugin is greeted and served"
# Story 10.3: nothing is done for a member who is locked, and both go on once they are unlocked.
wait_for "the plugin is refused before the unlock" said $plugin '^before the unlock: module_unavailable$'
wait_for "and so is the AI process" said $ai '^before the unlock: "module_unavailable"$'
sudo touch $gate/unlock
wait_for "the AI process is served" said $ai '^served$'
# The numbers are those the protocol gives.
is "what the AI process is answered" "$(journal_of $ai | sed -n '/^discover: /,/^an unknown method: /p')" 'discover: "2026-07-28"
another version: -32022
tools: "reference.list_items"
call: []
another tool: "scope.action"
no tool: -32602
an unknown argument: -32602
an argument twice: -32602
an unknown parameter: -32602
an unknown method: -32601'
# Story 10.2: each is given a token as it connects, and nothing is done without it.
is "the tokens of the AI process" "$(journal_of $ai | sed -n '/^a token: /p; /^without a token: /p; /^another token: /p')" \
  'a token: 32 digits
without a token: "token.missing"
another token: "token.unknown"'
wait_for "the plugin calls a tool" said $plugin '^call: {"more":false,"read":\[\],"records":\[\]}$'
wait_for "and none its token is not for" said $plugin '^another tool: scope.action$'
wait_for "nor one there is not" said $plugin '^no tool: call.invalid$'
wait_for "and none without its token" said $plugin '^without a token: token.missing$'
# Story 10.13: what it stores is in the directory of the Core, encrypted, and it has none to write in.
wait_for "the plugin stores something" said $plugin '^state: absent, then stored$'
stores=/var/lib/vilicus/plugins
store=$(sudo find $stores -name '*.db')
is "one store, for the household" "$(basename "$store")" state.home.db
is "the modes of its directory" "$(sudo stat -c '%a %U' $stores "$(dirname "$store")" | xargs)" "700 vilicus-core 700 vilicus-core"
sudo grep -rqE "a-secret-of-the-double|kept" $stores && failed "the store of the plugin is readable"
echo "ok: nothing of it is readable on the disk"
group=$(systemctl show --property=ControlGroup --value $plugin)
is "the plugin is in the slice" "$group" "/vilicus.slice/$slice/$plugin"
is "the AI process is in the slice" "$(systemctl show --property=ControlGroup --value $ai)" "/vilicus.slice/$slice/$ai"
# A process of the very unit, so that the Core hears it.
broken=$(sudo bash -c "echo 0 >/sys/fs/cgroup$group/cgroup.procs; exec $double break $peers/$plugin/core.sock $plugin")
echo "$broken"
is "what breaks the protocol" "$broken" "another first frame: closed
a frame too large: closed
MCP in a frame: closed
MCP without a frame: closed
MCP after a Hello: closed"
for why in not-hello frame-too-large invalid-message; do
  wait_for "$why" said $core "^vilicus core: peer/$plugin: refused $why,"
done

# --- AC4
before=$(entries)
for _ in 1 2 3; do
  answer=$(sudo systemd-run --quiet --wait --pipe $double once $peers/$plugin/core.sock $plugin)
  case $answer in "refused, pid "*) echo "ok: $answer" ;; *) failed "another unit: '$answer'" ;; esac
done
wait_for "the Core refuses it" said $core "^vilicus core: peer/$plugin: refused other-unit, pid"
# MCP on the socket of the AI process, from the unit of the plugin among others.
for unit in $plugin ""; do
  answer=$(sudo bash -c "test -z '$unit' || echo 0 >/sys/fs/cgroup$group/cgroup.procs; exec $opt/vilicus-double-ai once $peers/$ai/core.sock")
  is "MCP from ${unit:-no unit}" "$answer" refused
done
wait_for "the Core refuses it" said $core "^vilicus core: peer/$ai: refused other-unit, pid"
recorded() { test "$(entries)" = $((before + 2)); }
wait_for "the audit log has the refusals" recorded
sleep 1
is "it has one for each socket" "$(entries)" $((before + 2))

# --- Over a restart: a directory is new, and what this Core did not start is stopped
times() { journal_of $core | grep -cE -- "$1" || true; }
twice() { test "$(times "^vilicus core: $1: started\$")" = 2; }
stopped_last() { journal_of $core | grep -E "^vilicus core: $1: (started|stopped)\$" | tail -1 | grep -q 'stopped$'; }
# The Core looks every half a minute.
within_a_minute() {
  local what=$1
  shift
  for _ in $(seq 120); do "$@" && { echo "ok: $what"; return 0; }; sleep 0.5; done
  failed "$what"
}
ended() { test "$(systemctl is-active "$1")" = inactive; }
leaves() { of_core touch "$peers/$1/left" || failed "the Core's user writes nothing for $1"; }
stranger=vilicus-plugin@stranger.service
override $stranger ExecStart= "ExecStart=/usr/bin/sleep 600"
sudo systemctl start $stranger
leaves $stranger
sudo systemctl restart $stranger
is "a restarted instance finds nothing" "$(sudo ls -A $peers/$stranger)" ""
within_a_minute "the Core stops an instance it did not start" ended $stranger
said $core "^vilicus core: $stranger: runs, and this Core does not serve it\$" || failed "it does not say so"
is "and no other" "$(systemctl is-active $plugin $ai | xargs)" "active active"
sudo systemctl start $stranger
for unit in $plugin $ai $stranger; do leaves "$unit"; done
sudo systemctl kill --signal=KILL $core
for unit in $plugin $ai; do
  within_a_minute "the next Core started $unit" twice "$unit"
  is "with nothing of the last one" "$(sudo ls -A "$peers/$unit")" core.sock
done
wait_for "the plugin finds what it stored" said $plugin '^state: kept, then stored$'
within_a_minute "it stops the one nobody asked it for" ended $stranger
is "and no other" "$(systemctl is-active $plugin $ai | xargs)" "active active"
sudo rm -rf "${overrides:?}/$stranger.d"

# --- AC1: stopped by the Core
sudo touch $gate/stop
for unit in $plugin $ai; do
  within_a_minute "the Core stops $unit" ended "$unit"
  wait_for "it knows that $unit ended" stopped_last "$unit"
done
for unit in $plugin $ai; do wait_for "the directory of $unit goes with it" gone "$peers/$unit"; done
echo "ok: their directories went with them"
sudo systemctl stop $core

# --- Story 10.9, AC4: root stops everything, as the shipped command does it
started_times() { test "$(times "^vilicus core: $2: started\$")" = "$1"; }
refused_by_the_switch() { said $core "^vilicus core: .*${1%.service}.*: not started: the kill switch holds"; }
sudo rm $gate/stop
sudo systemctl start $core
for unit in $plugin $ai; do
  within_a_minute "$unit runs again" started_times 3 "$unit"
done
sudo /usr/bin/vilicus killswitch </dev/null || failed "vilicus killswitch"
for unit in $plugin $ai; do within_a_minute "the kill switch stops $unit" ended "$unit"; done
for unit in $plugin $ai; do wait_for "the directory of $unit goes with it" gone "$peers/$unit"; done
sudo systemctl restart $core
for unit in $plugin $ai; do
  within_a_minute "the next Core starts no $unit" refused_by_the_switch "$unit"
  is "it does not run" "$(systemctl is-active "$unit" || true)" inactive
  is "it was not started" "$(times "^vilicus core: $unit: started\$")" 3
done
sudo systemctl stop $core

# --- AC6: an instance shows what it finds where its directory is mounted
override $core Type=exec Restart=no WatchdogSec=0 ExecStart= "ExecStart=/usr/bin/vilicus --version" ExecStart= \
  "ExecStart=$opt/python3 $opt/unit_probe.py listen @vilicus-gate-core"
sudo systemctl start $core
shows=vilicus-plugin@shows.service
finds() {
  local since
  since=$(date '+%Y-%m-%d %H:%M:%S.%6N')
  sudo systemctl restart $shows
  sudo journalctl --no-pager -o cat --since "$since" -u $shows | sed -n 's/^found://p' | sort | xargs
}
lists="ExecStart=/usr/bin/find /run/vilicus/peer -mindepth 1 -maxdepth 1 -printf found:%%f\\\\n"
old=$run/peer/$shows
for target in /run /; do
  # What only the target has.
  test $target = /run && mark=systemd || mark=etc
  override $shows ExecStart= "$lists" Type=oneshot RemainAfterExit=yes
  unit_holds $shows ExecStart Type
  sudo systemctl stop $shows
  wait_for "no directory" gone "$peers/$shows"
  if of_core ln -s $target $peers/$shows; then failed "the Core's user puts a link before the start"; fi
  if of_core mkdir $peers/$shows; then failed "the Core's user makes the directory"; fi
  # It tries all along the starts too.
  sudo -u vilicus-core -g vilicus-core bash -c "while test -e $gate -a ! -e $gate/enough; do
    rmdir $peers/$shows; mv -T $peers/$shows $peers/moved; ln -sfT $target $peers/$shows; done" >/dev/null 2>&1 &
  trying=$!
  for _ in $(seq 10); do is "a link to $target: what the instance finds" "$(finds)" ""; done
  # In its directory the Core writes, and what a link there leads to is looked for in the instance.
  of_core ln -s $target $peers/$shows/link || failed "the Core's user does not write in the directory"
  if of_core rmdir $peers/$shows || of_core mv -T $peers/$shows $peers/moved; then failed "the Core's user moves it"; fi
  is "the directory is still root's" "$(sudo stat -c '%F %U' $peers/$shows)" "directory root"
  is "and above it nothing is but that of the Gateway" "$(sudo ls -A $peers | grep -vx vilicus-gateway.service)" "$shows"
  sudo touch $gate/enough
  wait $trying || true
  sudo rm $gate/enough

  # The arrangement before D175: the directory above is the Core's.
  override $shows ExecStart= "$lists" Type=oneshot RemainAfterExit=yes BindPaths= "BindPaths=$run/peer/%n:/run/vilicus/peer"
  sudo install -d -o vilicus-core -g vilicus-core -m 0700 $run/peer
  of_core ln -sfn $target $old || failed "the old arrangement refuses the link"
  found=$(finds)
  case " $found " in *" $mark "*) echo "ok: control: the old arrangement gives $target: $found" ;; *) failed "control: a link to $target gave '$found'" ;; esac
  sudo rm $old
done
sudo systemctl stop $shows
sudo rm -rf "${overrides:?}/$shows.d"
sudo systemctl daemon-reload

# --- AC8: systemd removes a directory itself, whatever the Core's user put there. Without a bound 60000 levels took
# 200 MB of its memory, which it kept, and as many descriptors.
nest='import os, sys
at = os.open(sys.argv[1], os.O_RDONLY)
made = 0
try:
    while made < 5000:
        os.mkdir("d", dir_fd=at)
        above, at = at, os.open("d", os.O_RDONLY, dir_fd=at)
        os.close(above)
        made += 1
except OSError as error:
    print(error.strerror, end=" ")
print("under 1024" if made < 1024 else made)'
memory_of_systemd() { sed -n 's/^VmHWM:[^0-9]*\([0-9]*\) kB/\1/p' /proc/1/status; }
deep=vilicus-plugin@deep.service
override $deep ExecStart= "ExecStart=/usr/bin/sleep 600"
sudo systemctl start $deep
is "the mount" "$(findmnt --noheadings --output FSTYPE $peers)" tmpfs
unit_holds $peers_mount
before=$(memory_of_systemd)
is "how deep the Core's user gets" "$(of_core python3 -c "$nest" $peers/$deep)" "No space left on device under 1024"
sudo systemctl stop $deep
wait_for "the directory is gone" gone "$peers/$deep"
grown=$(($(memory_of_systemd) - before))
test $grown -lt 8192 || failed "systemd took $grown kB"
echo "ok: systemd took $grown kB to remove it"
of_core mkdir $run/deep
is "control: where nothing bounds it" "$(of_core python3 -c "$nest" $run/deep)" 5000
sudo rm -rf $run/deep
sudo systemctl start $deep
is "the next one has room again" "$(systemctl is-active $deep) $(sudo ls -A $peers/$deep)" "active "
sudo systemctl stop $deep
sudo rm -rf "${overrides:?}/$deep.d"
sudo systemctl daemon-reload

# --- AC8: the kernel holds the declared bounds, and they are of all instances together
declared() { sed -n "s/^$1=//p" "$files/packaging/systemd/$slice"; }
memory=$(declared MemoryMax)
sudo systemctl start vilicus-plugin@double.service
is "the tasks of all instances" "$(cat $bounds/pids.max)" "$(declared TasksMax)"
is "the memory of all instances" "$(cat $bounds/memory.max)" $((${memory%M} * 1024 * 1024))
sudo systemctl stop vilicus-plugin@double.service
# Lower ones, which two instances within their own reach.
sudo systemctl set-property --runtime $slice TasksMax=20 MemoryMax=80M
one=vilicus-plugin@one.service
two=vilicus-plugin@two.service
for unit in $one $two; do
  override $unit ExecStart= "ExecStart=/usr/bin/bash -c 'for _ in {1..12}; do sleep 600 & done; echo forked; wait'"
  sudo systemctl start $unit
  sleep 1
done
of() { sed -n "s/^$3 //p" "$1/$2"; }
wait_for "the bound on the tasks" test "$(of $bounds pids.events max)" -ge 1
test "$(cat $bounds/pids.current)" -le 20 || failed "more tasks than the bound"
wait_for "the first has all its tasks" said $one '^forked$'
is "neither reached its own bound" "$(for unit in $one $two; do of "$bounds/$unit" pids.events max; done | xargs)" "0 0"
echo "ok: one bound on the tasks of all instances"
sudo systemctl stop $one $two
for unit in $one $two; do
  override $unit ExecStart= "ExecStart=$opt/python3 -c 'import time; held = bytearray(b\"x\" * (48 << 20)); print(\"held\", flush=True); time.sleep(600)'"
  sudo systemctl start $unit
done
killed() { test "$(of $bounds memory.events oom_kill)" -ge 1; }
wait_for "the bound on the memory" killed
is "one instance is left" "$(systemctl is-active $one $two | grep -c '^active$')" 1
echo "ok: one bound on the memory of all instances"
