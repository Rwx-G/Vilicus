# What the gates on the shipped units share, sourced by each of them. ci/release_gates.py copies packaging/
# and these files into the guest, beside the artefacts.

set -eu
here=$(cd "$(dirname "$0")" && pwd)
. "$here/logs.sh"
files=$(cd "$here/../.." && pwd)
package=$(cd "$files/../package" && pwd)
testbed=$files/../testbed
# Under /usr/lib, which the shipped units may execute. Nothing else of the gates is in reach of a unit.
opt=/usr/lib/vilicus-gate
overrides=/run/systemd/system
core=vilicus-core.service
run=/run/vilicus/core
# Where systemd makes the directory of each instance, by a unit the instance requires, on a mount of its own.
peers=/run/vilicus/peer
peers_mount=run-vilicus-peer.mount
directory_unit() { echo "vilicus-peer-directory@$1"; }

failed() {
  echo "FAILED: $1"
  test -z "${status_said:-}" || printf 'vilicus status said, when it was last waited for:\n%s\n' "$status_said"
  sudo journalctl --no-pager --since "-10min" -u 'vilicus-*' | tail -80
  exit 1
}
is() { test "$2" = "$3" || failed "$1: got '$2', wanted '$3'"; echo "ok: $1"; }
wait_for() {
  local what=$1
  shift
  for _ in $(seq 100); do "$@" && return 0; sleep 0.1; done
  failed "$what"
}
main_pid() { systemctl show --property=MainPID --value "$1"; }
# Whether `unit` wrote a line that matches, since the gate began.
said() { journal_of "$1" | grep -E -- "$2" >/dev/null; }

# Adds lines to the section of its kind to a unit until the gate ends. An executable of the gate takes the place of the
# shipped one so, and every line of the sandbox stays: `unit_holds` checks it.
override() {
  local unit=$1 section=Service
  shift
  case $unit in *.socket) section=Socket ;; esac
  sudo mkdir -p "$overrides/$unit.d"
  printf '%s\n' "[$section]" "$@" | sudo tee "$overrides/$unit.d/gate.conf" >/dev/null
  sudo systemctl daemon-reload
}
# Whether systemd loaded every declared line of `unit` but those of the keys that follow.
unit_holds() {
  local unit=$1
  shift
  local key except=
  for key in "$@"; do except="$except --except $key"; done
  python3 "$files/ci/check_units.py" --loaded "$unit" $except || failed "the profile of $unit"
}

reset_units() {
  sudo systemctl stop vilicus.target 'vilicus-*' $peers_mount 2>/dev/null || true
  sudo systemctl reset-failed 'vilicus-*' 2>/dev/null || true
  local file
  for file in "$overrides"/vilicus-*; do sudo rm -rf "$file"; done
  sudo rm -rf --one-file-system /run/vilicus
  # Made at the boot and by the package, while it is installed.
  test ! -e /usr/lib/tmpfiles.d/vilicus.conf || sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/vilicus.conf
  sudo systemctl daemon-reload
}

# apt, with nobody to answer it.
apt() { sudo env DEBIAN_FRONTEND=noninteractive apt-get -qq -y -o DPkg::Lock::Timeout=120 "$@"; }

# The package as an operator installs it, on a host that never had it: no data, no keys and no setting that the
# gate before left. Every gate begins with everything stopped.
install_shipped() {
  reset_units
  local said state
  said=$(sudo dpkg --purge vilicus 2>&1) || true
  # Were it still installed, apt would install nothing, and the data directory removed below would stay away.
  state=$(dpkg-query --show --showformat='${db:Status-Status}' vilicus 2>/dev/null || true)
  test "$state" != installed || failed "the purge of the package of the gate before: $said"
  sudo rm -rf --one-file-system /var/lib/vilicus /var/lib/vilicus-host \
    /etc/credstore.encrypted/vilicus.instance-key /etc/credstore.encrypted/vilicus.audit-key
  apt install "$package"/vilicus_*.deb || failed "the installation of the package"
  sudo install -d -m 0755 "$opt"
  sudo install -m 0644 -t "$opt" "$here/unit_probe.py"
  # Python itself, for a unit that may not execute /usr/bin.
  sudo install -m 0755 "$(readlink -f /usr/bin/python3)" "$opt/python3"
  reset_units
}

# What the units helper answers a user of the host who sends it one line.
helper_socket=/run/vilicus/units/units.sock
client='use Socket; alarm 20; socket(my $s, AF_UNIX, SOCK_STREAM, 0);
  connect($s, pack_sockaddr_un($ARGV[0])) or do { print "$!\n"; exit };
  $SIG{PIPE} = "IGNORE"; syswrite($s, $ARGV[1]); print while <$s>'
ask_as() { sudo -u "$1" perl -e "$client" $helper_socket "$2"; }
ask() { ask_as vilicus-core "$1
"; }

trap reset_units EXIT
# A gate that moves the clock by a day would start them, and the upgrade of the guest holds dpkg for minutes.
sudo systemctl mask --quiet --runtime --now apt-daily.timer apt-daily-upgrade.timer
# package.sh is about the installation, and makes its own.
test -n "${gate_installs:-}" || install_shipped
# The journal is read from a whole second on, in which the start that the installation made may have ended.
sleep 1
begun=$(date '+%Y-%m-%d %H:%M:%S')
