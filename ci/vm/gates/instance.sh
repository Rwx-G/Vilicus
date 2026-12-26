# What the gates on the installation and on the TPM share, sourced after common.sh (Story 5.7).

data=/var/lib/vilicus
store=/etc/credstore.encrypted
sealed=$store/vilicus.instance-key
zone='The time zone of the household'
# What the command shows and asks before the time zone: on a guest without a TPM, whether to go on without one.
# The device tells, since systemd says that a TPM is missing something until the package brings its libraries.
if test -e /dev/tpmrm0; then
  has_tpm=yes
  to_zone=(expect "sealed to the TPM" expect "$zone")
elif compgen -G '/dev/tpmrm*' >/dev/null; then
  # The gate of the TPM took it from its driver, which gave it another number since: systemd asks for the first.
  has_tpm=
  to_zone=(expect "a TPM that cannot be used" expect "Go on without the TPM?" send 'yes\n' expect "$zone")
else
  has_tpm=
  to_zone=(expect "sees no TPM" expect "Go on without the TPM?" send 'yes\n' expect "$zone")
fi

# Every file of the household and of its keys: what it is, whose, and what it holds. The paths given are left out.
household() {
  local path but=
  for path in "$@"; do but="$but ! -path '$path'"; done
  sudo sh -c "find $data /etc/credstore $store $but -printf '%p %y %m %U %G %l\n' | sort
    find $data /etc/credstore $store -type f $but -exec sha256sum {} + | sort -k 2"
}
# With the Core stopped: one that runs has a write-ahead log beside core.db.
unchanged() {
  local now
  sudo systemctl stop vilicus.target 2>/dev/null || true
  now=$(household "${@:3}")
  test "$2" = "$now" || failed "$1: $(diff <(echo "$2") <(echo "$now") || true)"
  echo "ok: $1"
}

# Runs a command of root at a terminal of its own, with the steps of pty_driver.py, and prints what it showed.
at_a_terminal() {
  local name=$1 status=$2 shown
  shift 2
  shown=$(sudo python3 "$here/pty_driver.py" "$@") || failed "$name: $shown"
  echo "$shown"
  echo "$shown" | grep -q -- "^-- exited $status, echo on" || failed "$name: it did not end with $status"
  echo "ok: $name"
}
create="-- /usr/bin/vilicus instance create"
# `vilicus status` at a terminal, which alone shows a setup code: `status_at_a_terminal NAME STATUS` leaves it in `shown`.
status_at_a_terminal() {
  shown=$(sudo python3 "$here/pty_driver.py" -- /usr/bin/vilicus status | tr -d '\r') || failed "$1: $shown"
  echo "$shown"
  echo "$shown" | grep -q -- "^-- exited $2, echo on" || failed "$1: it did not end with $2"
  echo "ok: $1"
}
# What `vilicus status` says to a script has `1` in it, whatever its status. A gate that fails shows what it said last.
is_pending() {
  status_said=$(sudo /usr/bin/vilicus status </dev/null 2>&1) || true
  grep -qF -- "$1" <<<"$status_said"
}
# After a start the Core hears within seconds that the Gateway serves, and `vilicus status` has something to see to
# until then.
is_heard() { is_pending "Processes" && ! grep -qF "DOES NOT SAY THAT IT SERVES" <<<"$status_said"; }

# The Core opened core.db: the command asks it something only core.db tells.
opens() {
  sudo systemctl start vilicus.target
  wait_for "$1: the Core runs" systemctl is-active --quiet $core
  at_a_terminal "$1: core.db is open" 1 expect "the security delays are not suspended" -- /usr/bin/vilicus clock acknowledge
}
