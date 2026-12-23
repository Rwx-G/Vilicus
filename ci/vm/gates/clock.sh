# Story 5.4, AC9: the limits chrony loads, and the wait of the Core for the clock.
. "$(dirname "$0")/common.sh"

conf=/etc/chrony/chrony.conf
kept=/etc/chrony/chrony.conf.kept
options=/etc/default/chrony
drift=/var/lib/chrony/gate.drift
# Its unit takes a few starts in a row only.
restart_chrony() { sudo systemctl reset-failed chrony && sudo systemctl restart chrony; }
restore() {
  reset_units
  sudo test ! -e $kept || sudo mv $kept $conf
  sudo test ! -e $options.kept || sudo mv $options.kept $options
  sudo systemctl stop vilicus-gate-time 2>/dev/null || true
  restart_chrony
  sudo rm -f $drift /etc/chrony/conf.d/zz-gate.conf /etc/chrony/gate.conf
}
trap restore EXIT
sudo cp -a $conf $kept
sudo cp -a $options $options.kept
restart_chrony

check=/usr/lib/vilicus/clock-check
later=/etc/chrony/conf.d/zz-gate.conf
warns() {
  local name=$1 said
  if said=$(sudo $check 2>&1); then failed "the check says nothing of $name"; fi
  echo "$said" | grep -q "^vilicus: .*$2" || failed "the check of $name says: $said"
  echo "ok: the check warns of $name"
}
passes() { sudo env "$@" $check || failed "the check warns of a chrony that has both limits"; }
passes
passes PATH=/usr/bin
echo "ok: chrony loads both limits"
for limit in maxslewrate maxdrift; do
  echo "$limit 1000" | sudo tee $later >/dev/null
  warns "a later line for $limit" "takes $limit '1000'"
done
echo "maxdrift 4e2" | sudo tee $later >/dev/null
warns "files changed since chrony started" "changed since it started"
restart_chrony
passes
sudo rm $later

# What the options of the daemon change, its files left as they are.
echo "maxdrift 1000" | sudo tee /etc/chrony/gate.conf >/dev/null
for option in "-f /etc/chrony/gate.conf" -x "'maxdrift 1000'"; do
  echo "DAEMON_OPTS=\"-F 1 $option\"" | sudo tee $options >/dev/null
  restart_chrony
  first=${option%% *}
  warns "a chronyd with $option" "chronyd runs with '${first#\'}'"
done
sudo cp -a $options.kept $options
sudo rm /etc/chrony/gate.conf
restart_chrony
passes
echo "ok: the check is silent again"

started_in() { before=$(date +%s); sudo systemctl start "$1"; echo $(($(date +%s) - before)); }
configure() {
  sudo systemctl stop $core vilicus-clock-wait time-sync.target
  printf '%s\n' "driftfile $drift" "confdir /etc/chrony/conf.d" "$@" | sudo tee $conf >/dev/null
  restart_chrony
}
sudo sed -i '/^confdir/d' $conf
warns "a configuration without conf.d" "takes maxdrift 'its default'"
sudo cp -a $kept $conf

# With a time server whose clock runs 5 % fast, which a hostile one can make as fast as it wants.
sudo systemd-run --quiet --unit=vilicus-gate-time "$opt/python3" $opt/unit_probe.py time 11123 0.05
wait_for "the time server" said vilicus-gate-time '^listening$'
configure "server 127.0.0.1 port 11123 iburst minpoll 0 maxpoll 0"
seconds=$(started_in $core)
test "$seconds" -lt 15 || failed "a set clock delayed the Core by $seconds s"
echo "ok: a set clock delays the Core by $seconds s"
is "the wait succeeded" "$(systemctl show --property=ExecMainStatus --value vilicus-clock-wait)" 0

sleep 15
rate=$(python3 $opt/unit_probe.py rate 15)
# Above what one of the two limits gives, so both corrections are at work.
test "$rate" -gt 600 && test "$rate" -le 1020 || failed "the clock runs $rate millionths fast"
echo "ok: the clock runs $rate millionths fast at most"

# Nothing to set the clock by, as without network.
configure
seconds=$(started_in $core)
test "$seconds" -ge 55 && test "$seconds" -le 75 || failed "without a time source the Core started after $seconds s"
echo "ok: without a time source the Core starts after $seconds s"
is "the wait ended at its bound" "$(systemctl show --property=ExecMainStatus --value vilicus-clock-wait)" 124
is "and the Core runs" "$(systemctl is-active $core)" active
sudo systemctl stop $core
seconds=$(started_in $core)
test "$seconds" -lt 10 || failed "a restart waited again, $seconds s"
echo "ok: a restart of the Core does not wait again"

sudo systemctl stop $core vilicus-clock-wait chrony
warns "a chrony that does not run" "does not run"
seconds=$(started_in $core)
test "$seconds" -lt 15 || failed "without chrony the Core waited $seconds s"
echo "ok: without chrony the Core does not wait"
