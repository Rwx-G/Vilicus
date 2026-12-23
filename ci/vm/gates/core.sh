# Stories 5.1 and 5.4, AC7 and AC10: the Core under its shipped unit.
. "$(dirname "$0")/common.sh"

sudo systemctl start $core
main=$(main_pid $core)
status() { sudo sed -n "s/^$1:[[:space:]]*//p" /proc/"$main"/status; }
limit() { sudo sed -n "s/^$1 \\{2,\\}\\([^ ]*\\) .*/\\1/p" /proc/"$main"/limits; }
is "no capability" "$(for set in Inh Prm Eff Bnd Amb; do status Cap$set; done | sort -u)" 0000000000000000
is "no new privileges" "$(status NoNewPrivs)" 1
is "locked memory" "$(limit "Max locked memory")" "$(systemctl show --property=LimitMEMLOCK --value $core)"
is "no core file" "$(limit "Max core file size")" 0
# Longer than its watchdog.
sleep 35
is "the same process past its watchdog" "$(systemctl is-active $core) $(main_pid $core)" "active $main"
is "it opened no core.db without a key" "$(sudo ls /var/lib/vilicus | xargs)" audit
sudo systemctl stop $core
wait_for "an orderly end" said $core '^vilicus core: stopped$'
is "systemd saw it" "$(systemctl show --property=Result --value $core)" success

# It fails more often than systemd lets a unit by default, and runs once the fault is gone.
settings=/etc/vilicus/vilicus.toml
sudo test ! -e /etc/vilicus
trap 'sudo rm -rf /etc/vilicus; reset_units' EXIT
sudo install -d -m 0755 /etc/vilicus
echo 'backup_schedule = 0' | sudo tee $settings >/dev/null
override $core RestartMaxDelaySec=1
sudo systemctl start $core 2>/dev/null || true
restarts() { test "$(systemctl show --property=NRestarts --value $core)" -ge 7; }
for _ in 1 2 3; do restarts && break; sleep 5; done
restarts || failed "systemd gave the Core up: $(systemctl show --property=NRestarts,ActiveState,Result $core | xargs)"
sudo rm -rf /etc/vilicus
wait_for "the Core runs once the fault is gone" systemctl is-active --quiet $core
echo "ok: the Core is started again until the fault is gone"
sudo systemctl stop $core

# Everything but the runtime directory.
override $core RuntimeDirectory= BindPaths= BindReadOnlyPaths= Restart=no
if sudo systemctl start $core; then failed "it started without its runtime directory"; fi
wait_for "the reason" said $core '^vilicus core: not started: the sockets: /run/vilicus/core '
echo "ok: it does not start without its runtime directory"
