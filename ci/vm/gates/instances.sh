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
# - AC8: one slice bounds the tasks and the memory of all instances.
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
# `stop` lies outside what the Core sees of /run.
override $core ExecStart= "ExecStart=$opt/vilicus-testbed core --instances $gate/stop double" BindReadOnlyPaths=$gate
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
wait_for "the AI process is served" said $ai '^served$'
# The numbers are those the protocol gives.
is "what the AI process is answered" "$(journal_of $ai | sed -n '/^discover: /,/^an unknown method: /p')" 'discover: "2026-07-28"
another version: -32022
tools: "repeat"
call: "milk"
an unknown argument: -32602
an argument twice: -32602
an unknown parameter: -32602
an unknown method: -32601'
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

# --- AC1: stopped by the Core
sudo touch $gate/stop
wait_for "the Core stopped the plugin" said $core "^vilicus core: $plugin: stopped\$"
wait_for "the Core stopped the AI process" said $core "^vilicus core: $ai: stopped\$"
is "neither runs" "$(systemctl is-active $plugin $ai | xargs)" "inactive inactive"
for unit in $plugin $ai; do wait_for "the directory of $unit goes with it" gone "$peers/$unit"; done
echo "ok: their directories went with them"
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
  sudo -u vilicus-core -g vilicus-core bash -c "while test ! -e $gate/enough; do
    rmdir $peers/$shows; mv -T $peers/$shows $peers/moved; ln -sfn $target $peers/$shows; ln -sfT $target $peers/$shows; done" 2>/dev/null &
  trying=$!
  for _ in $(seq 10); do is "a link to $target: what the instance finds" "$(finds)" ""; done
  # In its directory the Core writes, and what a link there leads to is looked for in the instance.
  of_core ln -s $target $peers/$shows/link || failed "the Core's user does not write in the directory"
  if of_core rmdir $peers/$shows || of_core mv -T $peers/$shows $peers/moved; then failed "the Core's user moves it"; fi
  is "the directory is still root's" "$(sudo stat -c '%F %U' $peers/$shows)" "directory root"
  is "and above it nothing else is" "$(sudo ls -A $peers)" "$shows"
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
