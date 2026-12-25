# Story 5.7: the package as dpkg and apt handle it, and the instance made on the host, on a guest that never had
# either. The files of the household are compared before and after each step: what they hold, whose they are and
# their modes.
gate_installs=yes
. "$(dirname "$0")/common.sh"
. "$here/instance.sh"

deb=$(echo "$package"/vilicus_*.deb)
version=$(dpkg-deb --field "$deb" Version)
work=$(mktemp -d)
chmod 0755 "$work"
cleanup() {
  reset_units
  sudo userdel va-gate 2>/dev/null || true
  sudo find /etc/chrony/conf.d -name 'zz-gate.conf' -delete
  # What a gate that failed moved away: the next one would find it.
  sudo find /root -maxdepth 1 -name gate-kept -delete
}
trap cleanup EXIT

# The same package under another version, with what `change` does to its tree.
repacked() {
  local tree=$work/$1
  dpkg-deb --raw-extract "$deb" "$tree"
  sed -i "s/^Version: .*/Version: $1/" "$tree/DEBIAN/control"
  "$2" "$tree"
  dpkg-deb --root-owner-group --build "$tree" "$work/vilicus_$1.deb" >/dev/null
}
is_older() { sed -i 's/^Description=.*/Description=An older Core/' "$1/usr/lib/systemd/system/$core"; }
fails() { printf '#!/bin/sh\nexit 1\n' >"$1/DEBIAN/preinst"; chmod 0755 "$1/DEBIAN/preinst"; }
repacked 0.0.0~older is_older
repacked 99 fails

# Runs apt, and keeps what the operator sees in $shown.
operator() {
  local name=$1
  shift
  shown=$(apt "$@" 2>&1) || failed "$name: $shown"
  # apt runs dpkg at a terminal of its own.
  shown=$(echo "$shown" | tr -d '\r')
  echo "$shown"
  echo "ok: $name"
}
shows() { echo "$shown" | grep -qF -- "$1" || failed "not shown: $1"; echo "ok: shown: $1"; }
hides() { if echo "$shown" | grep -F -- "$1"; then failed "shown: $1"; fi; echo "ok: not shown: $1"; }

# --- AC1, AC6, AC8, AC9: a first installation, on a host with the time daemon of Debian and an administrator
# whose limits are looser
if dpkg-query --show vilicus 2>/dev/null; then failed "the guest had the package before"; fi
sudo test ! -e $data || failed "the guest had data before"
apt install systemd-timesyncd >/dev/null 2>&1
apt purge chrony >/dev/null 2>&1 || true
is "no chrony" "$(command -v chronyd || true)" ""
sudo install -d -m 0755 /etc/chrony/conf.d
echo 'maxslewrate 5000' | sudo tee /etc/chrony/conf.d/zz-gate.conf >/dev/null
sudo useradd --system va-gate
links() { sudo find /etc/systemd /var/lib/systemd/deb-systemd-helper-* -name 'vilicus*' | sort | xargs; }
links_before=$(links)

begun=$(date '+%Y-%m-%d %H:%M:%S')
operator "an installation nobody answers" install "$work/vilicus_0.0.0~older.deb"
shows "this host has a user va-gate"
shows "chrony takes maxslewrate '5000'"
shows "vilicus instance create"
hides "$zone"
is "chrony took the place of systemd-timesyncd" \
  "$(systemctl is-active chrony systemd-timesyncd | xargs) $(systemctl show --property=LoadState --value systemd-timesyncd)" \
  "active inactive not-found"
is "the settings of the operator" "$(stat -c '%U %a' /etc/vilicus /etc/vilicus/vilicus.toml | xargs)" "root 755 root 644"
is "the data directory" "$(sudo stat -c '%U %G %a' $data $data/audit | xargs)" \
  "vilicus-core vilicus-core 711 vilicus-audit vilicus-audit 700"
is "nothing else in it" "$(sudo ls -A $data)" audit
for name in core gateway audit egress; do
  wait_for "vilicus-$name runs" systemctl is-active --quiet vilicus-$name
  is "vilicus-$name runs under its user" "$(ps -o user:32= -p "$(main_pid vilicus-$name)")" vilicus-$name
done
for name in core gateway audit egress; do
  is "vilicus-$name has no shell and no home" "$(getent passwd vilicus-$name | cut -d: -f 6-)" "/:/usr/sbin/nologin"
done
is "what starts with the host" "$(systemctl list-unit-files --state=enabled --no-legend 'vilicus*' | awk '{ print $1 }' | sort | xargs)" \
  "vilicus-audit.service vilicus-core.service vilicus-egress.service vilicus-gateway-content.socket vilicus-gateway-setup.socket vilicus-gateway.service vilicus-gateway.socket vilicus-units-audit.socket vilicus-units-egress.socket vilicus-units.socket vilicus.target"
wait_for "the Core names the command" said $core 'run `vilicus instance create`'
is "only the Core runs under its user" "$(ps -o pid= -u vilicus-core | xargs)" "$(main_pid $core)"

# --- AC10: the instance
household_before=$(household)
# shellcheck disable=SC2086
at_a_terminal "not while the Core runs" 1 expect "systemctl stop vilicus.target" $create
sudo systemctl stop vilicus.target
if shown=$(sudo setsid /usr/bin/vilicus instance create </dev/null 2>&1); then failed "without a terminal: $shown"; fi
shows "there is no terminal to ask on"
if shown=$(sudo -u nobody /usr/bin/vilicus instance create 2>&1); then failed "as another user: $shown"; fi
echo "ok: root alone makes one: $shown"
# shellcheck disable=SC2086
at_a_terminal "a time zone that does not exist" 1 "${to_zone[@]}" send 'Europe/Nowhere\n' expect "no time zone of this host" \
  expect "$zone" send '../passwd\n' expect "$zone" send '\n' expect "Nothing was changed" $create
if test -z "$has_tpm"; then
  # shellcheck disable=SC2086
  at_a_terminal "nothing without a TPM but on a yes" 1 expect "sees no TPM" expect "switched off in its firmware" \
    expect "Go on without the TPM?" send 'no\n' $create
fi
unchanged "nothing was made by any of them" "$household_before"

# A command killed at any moment leaves what the next one ends or begins again.
for delay in 0 0.05 0.1 0.15 0.2 0.25 0.3 0.35 0.4 0.5 0.55 0.6 0.65 0.7 1; do
  # shellcheck disable=SC2086
  sudo python3 "$here/pty_driver.py" "${to_zone[@]}" send 'Europe/Paris\n' sleep $delay signal KILL $create >"$work/killed" 2>&1 || true
  echo "killed after $delay s: $(tail -1 "$work/killed"); left: $(sudo ls -A $data $store | xargs)"
  sudo test -e $sealed || continue
  opens "the instance of a command that was killed as it ended"
  sudo systemctl stop vilicus.target
  sudo find $data $store \( -name 'core.db*' -o -name 'vilicus.*' -o -name 'audit.db*' -o -name 'audit-spool*' -o -name new-log \) -delete
done
if sudo test -e $data/core.db; then
  # shellcheck disable=SC2086
  at_a_terminal "what was left is ended" 0 expect "An earlier run was interrupted" $create
else
  # shellcheck disable=SC2086
  at_a_terminal "an instance" 0 "${to_zone[@]}" send 'Europe/Paris\n' expect "The instance is made" $create
fi
is "it is whole" "$(sudo ls -A $data $store | xargs)" "$store: vilicus.audit-key vilicus.instance-key $data: audit core.db"
is "core.db is the Core's" "$(sudo stat -c '%U %G %a' $data/core.db)" "vilicus-core vilicus-core 600"
is "the keys are root's" "$(sudo sh -c "stat -c '%U %G %a' $store/vilicus.*" | sort -u)" "root root 600"
sudo test ! -e /run/vilicus-instance-create || failed "the scratch directory stays"
sudo python3 - "$store" <<'E'
import base64
import os
import subprocess
import sys

store = sys.argv[1]
keys = []
for name in ("vilicus.instance-key", "vilicus.audit-key"):
    command = ["systemd-creds", "decrypt", f"--name={name}", f"{store}/{name}", "-"]
    keys.append(subprocess.run(command, check=True, stdout=subprocess.PIPE).stdout)
assert [len(key) for key in keys] == [32, 32] and keys[0] != keys[1]
forms = [form for key in keys for form in (key, key.hex().encode(), key.hex().upper().encode(), base64.b64encode(key).rstrip(b"="))]
files = 0
for top in ("/etc", "/run", "/tmp", "/var/lib", "/var/log", "/var/tmp", "/dev/shm"):
    for directory, inner, names in os.walk(top):
        if directory == "/run/credentials":
            inner.clear()
            continue
        for name in names:
            path = os.path.join(directory, name)
            if os.path.isfile(path) and not os.path.islink(path):
                with open(path, "rb") as file:
                    content = file.read()
                files += 1
                assert not any(form in content for form in forms), path
print(f"ok: neither key is in clear in any of {files} files")
E
opens "the new instance"
is "each key is in its own unit" "$(sudo find /run/credentials -name 'vilicus.*' -printf '%P\n' | sort | xargs)" \
  "vilicus-audit.service/vilicus.audit-key vilicus-core.service/vilicus.instance-key"
reads() { sudo -u "$1" test -r "/run/credentials/$2" && echo "$1"; }
for key in core.service/vilicus.instance-key audit.service/vilicus.audit-key; do
  is "who reads ${key#*/}" "$(for name in core audit egress gateway; do reads vilicus-$name "vilicus-$key" || true; done)" \
    "vilicus-${key%%.*}"
done
sudo systemctl stop vilicus.target
whole=$(household)
# shellcheck disable=SC2086
at_a_terminal "it replaces nothing" 1 expect "$sealed" expect "$data/core.db" expect "has its instance" $create
unchanged "beside an instance" "$whole"

# A run that ended between two of its last steps, whatever the kills above hit: the names not given yet.
audit_key=$store/vilicus.audit-key
for names in "$audit_key $sealed" "$sealed"; do
  for file in $names; do sudo mv "$file" "$file.new"; done
  # shellcheck disable=SC2086
  at_a_terminal "an interrupted run is ended" 0 expect "An earlier run was interrupted" $create
  sudo test ! -e /run/vilicus-instance-create || failed "the scratch directory stays"
  unchanged "what it had made is in place: $names" "$whole"
done
opens "the instance of a run that was ended"
sudo systemctl stop vilicus.target
whole=$(household)

# An audit key that is missing is said, and one that does not open keeps a new instance from being made beside it.
sudo mv $audit_key "$work/audit-key"
# shellcheck disable=SC2086
at_a_terminal "a missing audit key" 1 expect "has its instance" expect "vilicus.audit-key, is missing" $create
head -c 32 /dev/urandom | sudo systemd-creds encrypt --with-key=host --name=another - $audit_key
sudo mv $sealed "$work/instance-key"
sudo mv $data/core.db "$work/core.db"
# Nor is a new audit key made beside a log it would not open.
sudo mv $audit_key "$work/other-key"
before=$(household)
# shellcheck disable=SC2086
at_a_terminal "an audit log without its key" 1 expect "$data/audit/audit.db" expect "move that log away" $create
unchanged "nothing is made beside the log" "$before"
sudo mv "$work/other-key" $audit_key
before=$(household)
# shellcheck disable=SC2086
at_a_terminal "an audit key of another host" 1 expect "systemd does not open $audit_key" expect "move that key away" $create
unchanged "nothing is made beside it" "$before"
begun=$(date '+%Y-%m-%d %H:%M:%S.%6N')
sudo systemctl start vilicus.target
wait_for "its unit says what to do" said vilicus-audit.service '^vilicus audit: not started: the audit key of this host does not open'
sudo systemctl stop vilicus.target
sudo mv "$work/audit-key" $audit_key
sudo mv "$work/instance-key" $sealed
sudo mv "$work/core.db" $data/core.db
unchanged "all is back" "$whole"

# --- AC4, AC7, AC10: an upgrade, with the settings of the operator and data of members
echo 'backup_schedule = 12' | sudo tee -a /etc/vilicus/vilicus.toml >/dev/null
settings=$(sha256sum /etc/vilicus/vilicus.toml)
echo "a member's" | sudo tee $data/tasks.member.db >/dev/null
sudo chown vilicus-core: $data/tasks.member.db
sudo test -s $data/audit/audit.db || failed "no audit log"
sudo ln -s /etc/hostname $data/a-link
whole=$(household)
# A Core that runs writes to core.db, whoever started it, and each command adds to the audit log. So each step is
# compared twice: here without these files, and once more below with them, while the Core cannot start.
written=("$data/core.db" "$data/audit/audit.db")
others=$(household "${written[@]}")
# The id of the audit log as its writer last opened it, and how many entries it had.
log_opened() {
  sudo journalctl --no-pager -o cat -u vilicus-audit \
    | sed -n 's/^vilicus audit: the log \(.*\) is open, entries=\([0-9]*\)$/\1 \2/p' | tail -n 1
}
read -r log entries <<<"$(log_opened)"
begun=$(date '+%Y-%m-%d %H:%M:%S.%6N')
opens "before the upgrade"
said $core 'An older Core' || failed "the Core is not the older one"
older=$(main_pid $core)
# In which order the units of the target stopped since the moment `begun`.
order() {
  sudo journalctl --no-pager -o cat --since "$begun" -u $core -u vilicus-audit \
    | sed -n 's/^Stopped \(vilicus-[a-z]*\).*/\1/p' | head -n 2 | xargs
}
begun=$(date '+%Y-%m-%d %H:%M:%S.%6N')
operator "an upgrade" install "$deb"
is "its version" "$(dpkg-query --show --showformat='${Version}' vilicus)" "$version"
hides "vilicus: this host has /"
hides "vilicus instance create"
shows "chrony takes maxslewrate '5000'"
is "the settings of the operator are kept" "$(sha256sum /etc/vilicus/vilicus.toml)" "$settings"
is "the Core ended before the audit writer" "$(order)" "vilicus-core vilicus-audit"
opens "after the upgrade"
is "the directories of the instances have a mount of their own" "$(findmnt --noheadings --output FSTYPE $peers)" tmpfs
test "$(main_pid $core)" != "$older" || failed "the older Core still runs"
unchanged "after the upgrade" "$others" "${written[@]}"
opens "before an upgrade that fails"

older=$(main_pid $core)
if shown=$(apt install "$work/vilicus_99.deb" 2>&1); then failed "an upgrade that fails: $shown"; fi
is "an upgrade that fails leaves the version" "$(dpkg-query --show --showformat='${Version} ${db:Status-Abbrev}' vilicus)" "$version ii "
is "and starts all again" "$(systemctl is-active vilicus.target)" active
opens "after an upgrade that fails"
test "$(main_pid $core)" != "$older" || failed "the Core was not stopped"
unchanged "after an upgrade that fails" "$others" "${written[@]}"
whole=$(household)

# --- AC10: one file alone, whichever, is said and left as it is
sudo systemctl stop vilicus.target
for alone in $sealed $data/core.db; do
  other=$data/core.db
  test $alone != $other || other=$sealed
  sudo mv $other /root/gate-kept
  before=$(household)
  operator "a reinstallation beside $alone alone" install --reinstall "$deb"
  shows "this host has $alone alone"
  unchanged "beside $alone alone" "$before"
  sudo systemctl stop vilicus.target
  # shellcheck disable=SC2086
  at_a_terminal "the command beside it" 1 expect "$alone" expect "Nothing was changed" $create
  unchanged "nor by the command" "$before"
  sudo mv /root/gate-kept $other
done
unchanged "all is back" "$whole"

# An audit log that is not the audit writer's is said, and left as it is.
sudo chown root: $data/audit
before=$(household $data/core.db)
operator "a reinstallation beside the audit log of another user" install --reinstall "$deb"
shows "$data/audit belongs to root: the audit writer cannot write there"
unchanged "whose it is" "$before" $data/core.db
sudo chown vilicus-audit: $data/audit
# The Core makes its spool anew for a core.db that does not know it, when no entry waits there.
alike=("$data/audit/audit.db" "$data/audit-spool")
whole=$(household "${alike[@]}")

# A household that lost its core.db.
sudo mv $data/core.db /root/gate-kept
echo "wrappers" | sudo tee $data/wrappers.db >/dev/null
before=$(household)
# shellcheck disable=SC2086
at_a_terminal "a lost core.db, declined" 1 expect "for a household that lost its own?" send 'no\n' $create
unchanged "declined" "$before"
# shellcheck disable=SC2086
at_a_terminal "a lost core.db" 0 expect "for a household that lost its own?" send 'yes\n' expect "$zone" \
  send 'Europe/Paris\n' expect "core.db is made" $create
unchanged "nothing but core.db is new" "$before" $data/core.db
sudo test -s $data/core.db || failed "no core.db"
sudo find $data -name wrappers.db -delete
opens "the new core.db under the key that was there"
sudo systemctl stop vilicus.target
# Its household has members, so nobody sets it up again (Story 8.2).
sudo test -f $data/bootstrap-ended || failed "the setup of a household that lost its core.db is open"
sudo test -f $data/setup-ended || failed "the setup page of a household that lost its core.db is open"
sudo find $data -name bootstrap-ended -delete
sudo find $data -name setup-ended -delete
sudo mv /root/gate-kept $data/core.db
unchanged "the first one is back" "$whole" "${alike[@]}"

# --- AC3: remove, reinstall, purge
opens "the first core.db again"
sudo systemctl stop vilicus.target
others=$(household "${written[@]}")
opens "before the removal"
begun=$(date '+%Y-%m-%d %H:%M:%S.%6N')
operator "a removal" remove vilicus
unchanged "after the removal" "$others" "${written[@]}"
is "the Core ended before the audit writer" "$(order)" "vilicus-core vilicus-audit"
is "nothing runs" "$(ps -o pid= -u vilicus-core -u vilicus-audit -u vilicus-egress -u vilicus-gateway | xargs)" ""
is "no executable stays" "$(command -v vilicus || true)$(ls /usr/lib/vilicus 2>/dev/null || true)" ""
operator "an installation over the data" install "$deb"
hides "vilicus instance create"
is "the settings of the operator are kept" "$(sha256sum /etc/vilicus/vilicus.toml)" "$settings"
is "and starts all again" "$(systemctl is-active vilicus.target)" active
opens "after the installation over the data"
unchanged "after the installation over the data" "$others" "${written[@]}"

# Nobody can confirm it here. purge.sh has the purge that erases.
operator "a purge" purge vilicus
unchanged "after the purge" "$others" "${written[@]}"
shows "there is nobody at a terminal to confirm it, so nothing of the household is erased"
is "the settings the operator changed stay as a copy alone" \
  "$(ls /etc/vilicus/* /etc/chrony/conf.d/vilicus.conf 2>/dev/null || true) $(sha256sum </etc/vilicus/vilicus.toml.kept)" \
  "/etc/vilicus/vilicus.toml.kept ${settings%% *}  -"
is "nor a link to a unit" "$(links)" "$links_before"
operator "an installation after the purge" install "$deb"
opens "after the installation after the purge"
unchanged "after the installation after the purge" "$others" "${written[@]}"
read -r log_now entries_now <<<"$(log_opened)"
is "the audit log is the one of before the upgrade" "$log_now" "$log"
test "$entries_now" -gt "$entries" || failed "the audit log went from $entries entries to $entries_now"
echo "ok: it went from $entries entries to $entries_now"

sudo systemctl mask --runtime --quiet $core
whole=$(household)
for step in "remove vilicus" "install $work/vilicus_0.0.0~older.deb" "install $deb" "install --reinstall $deb" \
  "purge vilicus" "install $deb"; do
  operator "$step" $step
  # A writer stopped while it opens its log leaves an empty write-ahead log beside it.
  case $step in
    install*) wait_for "$step: the log is open" systemctl is-active --quiet vilicus-audit.service ;;
  esac
  unchanged "not one file, core.db included" "$whole"
done
sudo systemctl unmask --runtime --quiet $core
operator "a second purge" purge vilicus
# For what follows, a host without an instance.
sudo find $data $store -mindepth 1 -delete

# --- AC10: the package asks at a terminal
# Without needrestart, which some images have, and which asks a question of its own.
printf '#!/bin/sh\nNEEDRESTART_SUSPEND=1 exec apt-get -y install "$@"\n' >"$work/apt"
chmod 0755 "$work/apt"
# apt keeps an interruption for itself until dpkg ends, so nothing but answers ends the prompt there.
at_a_terminal "a prompt nobody answers ends no installation" 0 "${to_zone[@]}" send '\n' expect "$zone" send '\n' \
  expect "$zone" send '\n' expect "the installation goes on" -- "$work/apt" "$deb"
# The script alone, as dpkg runs it: an interruption also reaches the programs a host gives dpkg to report to.
sudo systemctl stop vilicus.target
# As an installation leaves it that was stopped before the directory got its owner.
sudo chown root: $data/audit
at_a_terminal "nor does one that is interrupted" 0 "${to_zone[@]}" send '\x03' expect "the installation goes on" \
  -- /usr/bin/env DPKG_MAINTSCRIPT_PACKAGE=vilicus /var/lib/dpkg/info/vilicus.postinst configure
is "the audit directory has its owner" "$(sudo stat -c '%U %G %a' $data/audit)" "vilicus-audit vilicus-audit 700"
is "it is installed" "$(dpkg-query --show --showformat='${db:Status-Abbrev}' vilicus)" "ii "
is "and runs" "$(systemctl is-active vilicus.target)" active
sudo test ! -e $data/core.db || failed "an instance"
at_a_terminal "the package makes the instance" 0 "${to_zone[@]}" send 'Europe/Paris\n' expect "The instance is made" \
  -- "$work/apt" --reinstall "$deb"
opens "the instance the package made"

operator "a removal while it runs" remove vilicus
is "nothing stays mounted" "$(findmnt --noheadings $peers || true)" ""
is "nor in the memory of systemd" "$(systemctl list-units --all --no-legend --plain 'run-vilicus*')" ""

is "nothing upgrades the package by itself" "$(grep -rl vilicus /etc/apt /etc/cron* 2>/dev/null | xargs)" ""
