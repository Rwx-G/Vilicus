# Story 5.4, AC9: the limits chrony loads, and the wait of the Core for the clock.
. "$(dirname "$0")/common.sh"

conf=/etc/chrony/chrony.conf
kept=/etc/chrony/chrony.conf.kept
drift=/var/lib/chrony/gate.drift
restore() {
  reset_units
  sudo test ! -e $kept || sudo mv $kept $conf
  sudo systemctl stop vilicus-gate-time 2>/dev/null || true
  sudo systemctl restart chrony
  sudo rm -f $drift
}
trap restore EXIT
sudo systemctl restart chrony

# The last line counts, wherever chrony read it.
loaded=$(sudo chronyd -p)
for limit in maxslewrate maxdrift; do
  value=$(echo "$loaded" | awk -v key=$limit 'tolower($1) == key { value = $2 } END { print value }')
  test -n "$value" && test "$value" -le 500 || failed "chrony loads $limit '$value'"
  echo "ok: chrony loads $limit $value"
done

started_in() { before=$(date +%s); sudo systemctl start "$1"; echo $(($(date +%s) - before)); }
configure() {
  sudo systemctl stop $core vilicus-clock-wait time-sync.target
  printf '%s\n' "driftfile $drift" "confdir /etc/chrony/conf.d" "$@" | sudo tee $conf >/dev/null
  sudo systemctl restart chrony
}
sudo cp -a $conf $kept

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
seconds=$(started_in $core)
test "$seconds" -lt 15 || failed "without chrony the Core waited $seconds s"
echo "ok: without chrony the Core does not wait"
