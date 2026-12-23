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

failed() {
  echo "FAILED: $1"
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

# Adds lines of [Service] to a unit until the gate ends. An executable of the gate takes the place of the
# shipped one so, and every line of the sandbox stays: `unit_holds` checks it.
override() {
  local unit=$1
  shift
  sudo mkdir -p "$overrides/$unit.d"
  printf '%s\n' '[Service]' "$@" | sudo tee "$overrides/$unit.d/gate.conf" >/dev/null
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
  sudo systemctl stop vilicus.target 'vilicus-*' 2>/dev/null || true
  sudo systemctl reset-failed 'vilicus-*' 2>/dev/null || true
  local file
  for file in "$overrides"/vilicus-*; do sudo rm -rf "$file"; done
  sudo rm -rf --one-file-system /run/vilicus
  sudo systemctl daemon-reload
}

# Until the package exists (Story 5.7), what it will do.
install_shipped() {
  sudo install -m 0755 "$package/vilicus" /usr/bin/vilicus
  sudo install -D -m 0755 "$package/vilicus-units" /usr/lib/vilicus/vilicus-units
  sudo install -D -m 0644 -t /usr/lib/sysusers.d "$files/packaging/sysusers.d/vilicus.conf"
  sudo install -D -m 0644 -t /etc/chrony/conf.d "$files/packaging/chrony/vilicus.conf"
  sudo install -m 0644 -t /usr/lib/systemd/system "$files"/packaging/systemd/*
  sudo install -m 0755 "$files/packaging/lib/clock-check" /usr/lib/vilicus/clock-check
  sudo systemd-sysusers /usr/lib/sysusers.d/vilicus.conf
  sudo rm -rf --one-file-system /var/lib/vilicus
  sudo install -d -o vilicus-core -g vilicus-core -m 0711 /var/lib/vilicus
  sudo install -d -o vilicus-audit -g vilicus-audit -m 0700 /var/lib/vilicus/audit
  sudo install -d -m 0755 "$opt"
  sudo install -m 0644 -t "$opt" "$here/unit_probe.py"
  # Python itself, for a unit that may not execute /usr/bin.
  sudo install -m 0755 "$(readlink -f /usr/bin/python3)" "$opt/python3"
  reset_units
  # Not vilicus-gateway.socket, which has no Gateway behind it yet.
  sudo systemctl enable --quiet vilicus.target vilicus-core vilicus-audit vilicus-gateway vilicus-egress \
    vilicus-units.socket vilicus-units-egress.socket
}

# What the units helper answers a user of the host who sends it one line.
helper_socket=/run/vilicus/units/units.sock
client='use Socket; alarm 20; socket(my $s, AF_UNIX, SOCK_STREAM, 0);
  connect($s, pack_sockaddr_un($ARGV[0])) or do { print "$!\n"; exit };
  $SIG{PIPE} = "IGNORE"; syswrite($s, $ARGV[1]); print while <$s>'
ask_as() { sudo -u "$1" perl -e "$client" $helper_socket "$2"; }
ask() { ask_as vilicus-core "$1
"; }

begun=$(date '+%Y-%m-%d %H:%M:%S')
trap reset_units EXIT
install_shipped
