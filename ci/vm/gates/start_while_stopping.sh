# Story 5.4, AC3: the operator stops a Core that may be compromised, and it asks the units helper to start or stop
# an instance before it ends, or a request of it is served after. The Core stays down, and what stopped with it.
. "$(dirname "$0")/common.sh"

unit=vilicus-plugin@told.service
sudo install -m 0755 -t $opt "$testbed/vilicus-testbed"
# A Core whose end takes the two seconds of an action.
override $core ExecStart= "ExecStart=$opt/vilicus-testbed core --stop-during-a-call /var/lib/vilicus/work"
override $unit ExecStart= 'ExecStart=/usr/bin/sleep 600'
state() { systemctl show --property=ActiveState --value "$1"; }
ending() { test "$(state $core)" = deactivating; }
ended() { test "$(state $core)" = inactive; }

# Stops the unit $1 during the action; $2 and $3 are the answers to a start and a stop meanwhile.
round() {
  local stopped=$1
  sudo rm -rf --one-file-system /var/lib/vilicus/work
  sudo install -d -o vilicus-core -m 0700 /var/lib/vilicus/work
  # Without an audit writer, the entry of the action has its place in the spool of a core.db.
  sudo systemd-run --quiet --wait --pipe --property=User=vilicus-core --property=UMask=0077 \
    --property=LimitMEMLOCK=64M $opt/vilicus-testbed core --create-core-db /var/lib/vilicus/work
  begun=$(date '+%Y-%m-%d %H:%M:%S.%6N')
  sudo systemctl start vilicus.target
  sudo mkdir -p "$run/peer/$unit"
  wait_for "the action" said $core '^the call runs$'
  is "$stopped: a start while the Core runs" "$(ask "start $unit")" queued
  wait_for "the instance" systemctl is-active --quiet $unit
  sudo systemctl stop --no-block "$stopped"
  wait_for "the instance stops with the Core" said $unit '^Stopped vilicus-plugin@told'
  wait_for "$stopped: the Core is ending" ending
  is "$stopped: a start meanwhile" "$(ask "start $unit")" "$2"
  is "$stopped: a stop meanwhile" "$(ask "stop $unit")" "$3"
  is "$stopped: the Core still ends" "$(state $core)" deactivating
  wait_for "$stopped: the Core ended" ended
  sleep 3
  is "$stopped: the Core stays down" "$(state $core) $(state $unit)" "inactive inactive"
}

round $core failed queued
# The request that is served once the Core ended.
is "a start after the end" "$(ask "start $unit")" queued
sleep 2
is "it starts neither the instance nor the Core" "$(state $core) $(state $unit)" "inactive inactive"
# The helper's socket is to stop too, once the Core ended: systemd closes each connection without an answer.
round vilicus.target '' ''
is "the audit writer stays down" "$(state vilicus-audit.service)" inactive
