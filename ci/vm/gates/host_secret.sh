# Story 12.7, AC1 to AC7: the secret of a host without a TPM, its copy, a start under another machine id, and the way
# back. What a purge does with the copy is in purge.sh.
. "$(dirname "$0")/common.sh"
. "$here/instance.sh"

secret=/var/lib/systemd/credential.secret
copy=/var/lib/vilicus-host/credential.secret
check=vilicus-host-secret.service
restore="-- /usr/bin/vilicus host-secret restore"
status="-- /usr/bin/vilicus status"

# The guide's command for the key of a certificate, `$1` for what it is sealed with and `$2` for the id of that kind.
seals_as_the_guide_says() {
  local line trial
  trial=$(mktemp -d)
  echo "a key" >"$trial/privkey.pem"
  line=$(grep -F "systemd-creds encrypt --with-key=$1 " "$files/packaging/README.md") || failed "the guide has no command for $1"
  line=${line/ privkey.pem / $trial/privkey.pem }
  sudo sh -c "${line/ \/etc\/credstore.encrypted\// $trial/}" || failed "$line"
  is "the guide seals with $1" "$(base64 -d "$trial/vilicus.tls-key" 2>/dev/null | head -c 15 | od -An -tx1 | tr -d ' \n')" "$2"
  is "and that opens" "$(sudo systemd-creds decrypt --name=vilicus.tls-key "$trial/vilicus.tls-key" -)" "a key"
}

sudo systemctl stop vilicus.target 2>/dev/null || true
# shellcheck disable=SC2086
at_a_terminal "an instance" 0 "${to_zone[@]}" send 'Europe/Paris\n' expect "The instance is made" $create
if test "$has_tpm" = yes; then
  opens "keys sealed to the TPM"
  sudo test ! -e $copy || failed "a copy was made of a secret that opens no key"
  if sudo vilicus status | grep -F "secret of the host"; then failed "a host with a TPM hears of the secret"; fi
  if sudo journalctl --no-pager -o cat -u $check | grep -F "it is not known what"; then failed "a key of a TPM is not known"; fi
  # Whatever the machine id is.
  first=$(cat /etc/machine-id)
  back() { echo "$first" | sudo tee /etc/machine-id >/dev/null; reset_units; }
  trap back EXIT
  sudo systemctl stop vilicus.target
  echo 22222222222222222222222222222222 | sudo tee /etc/machine-id >/dev/null
  sudo systemctl start vilicus.target
  wait_for "the Core runs under another machine id" systemctl is-active --quiet $core
  echo "ok: keys sealed to the TPM do not depend on the machine id"
  seals_as_the_guide_says tpm2 0c7cc07b117645919c4b0bea08bc20
  exit 0
fi

aside=$(sudo mktemp -d /var/tmp/gate-host-secret-XXXXXX)
first=$(cat /etc/machine-id)
second=22222222222222222222222222222222
machine() { echo "$1" | sudo tee /etc/machine-id >/dev/null; }
sudo cp -p $secret "$aside/secret"
cleanup() {
  machine "$first"
  sudo umount /var/lib/vilicus-host 2>/dev/null || true
  sudo cp -p "$aside/secret" $secret
  sudo rm -rf --one-file-system "$aside"
  reset_units
}
trap cleanup EXIT
# journalctl reads the journal of the machine id of now by itself.
journals=$(sudo sh -c 'ls -d /var/log/journal/*/ /run/log/journal/*/ 2>/dev/null' | sed 's/^/--directory=/' | head -n 1)
begin() { sleep 1; begun=$(date '+%Y-%m-%d %H:%M:%S'); }
said() { sudo journalctl --no-pager -o cat "$journals" --since "$begun" -u "$1" | without_erase | grep -E -- "$2" >/dev/null; }
sum() { sudo sha256sum "$1" 2>/dev/null | cut -d ' ' -f 1; }
now=$(sum $secret)
is_there() { is "$1: the secret of the host is still there" "$(sum $secret)" "$now"; }
runs() {
  sudo systemctl start vilicus.target
  wait_for "$1: the Core runs" systemctl is-active --quiet $core
  wait_for "$1: the audit writer runs" systemctl is-active --quiet vilicus-audit
  echo "ok: $1: Vilicus runs"
}
says() {
  local name=$1 wanted=$2 shown ended=0
  shown=$(sudo vilicus status 2>&1) || ended=$?
  is "$name: vilicus status ends with something to see to" "$ended" 5
  echo "$shown" | grep -qF -- "$wanted" || failed "$name: vilicus status does not say '$wanted': $shown"
  echo "ok: $name: vilicus status says so"
}

# --- AC1: a new instance has its copy
is "the copy is the secret" "$(sum $copy)" "$now"
is "for root alone" "$(sudo stat -c '%U %G %a' $copy $(dirname $copy) | xargs)" "root root 400 root root 700"
opens "a new instance"
if sudo vilicus status | grep -F "secret of the host"; then failed "vilicus status speaks of a secret that is as it should be"; fi

seals_as_the_guide_says host 5a1c6a86df9d4096b1d5a65e0862f1

# --- AC2, AC7: an instance made before this version
sudo rm $copy
says "a copy that is missing" "The next start of Vilicus makes one"
sudo systemctl stop vilicus.target
begin
runs "without a copy"
is "the first start made it" "$(sum $copy)" "$now"
wait_for "the journal has it" said $check '^vilicus host-secret: a copy of the secret of the host was made'
made=$(sudo stat -c '%i %Y' $copy)
sudo systemctl stop vilicus.target
begin
runs "with its copy"
is "a later start does not write it" "$(sudo stat -c '%i %Y' $copy)" "$made"
if said $check '^vilicus host-secret:'; then failed "the check speaks at an ordinary start"; fi

# --- AC3: another machine id
sudo systemctl stop vilicus.target
machine $second
before=$(household)
begin
for attempt in 1 2 3; do
  if sudo systemctl start $core; then failed "the Core started"; fi
  # Each unit that has systemd open a credential, on its own.
  for unit in $(sudo grep -lE '^(Import|Load|Set)Credential' /usr/lib/systemd/system/vilicus-*.service | xargs -n 1 basename); do
    if sudo systemctl start "$unit" 2>/dev/null; then failed "$unit started"; fi
    is "attempt $attempt: $unit does not run" "$(systemctl is-active "$unit" || true)" inactive
  done
  is_there "attempt $attempt"
done
wait_for "the journal says why" said $check 'Vilicus is not started. The machine id of this host is not the one'
wait_for "and what helps" said $check 'sudo vilicus host-secret restore'
says "another machine id" "The machine id of this host is not the one"
is_there "after vilicus status"
# shellcheck disable=SC2086
at_a_terminal "nor does the command that makes an instance" 1 expect "The machine id of this host is not the one" $create
is_there "after vilicus instance create"
apt install --reinstall "$package"/vilicus_*.deb >/dev/null || failed "the installation under another machine id"
is_there "after an installation"
is "the copy is that secret already, and nothing is kept twice" "$(sudo ls /var/lib/vilicus-host)" credential.secret
unchanged "nothing changed" "$before"
# Without a copy the check keeps the secret all the same, once: another service may have it deleted.
sudo rm $copy
for attempt in 1 2; do
  if sudo systemctl start $core; then failed "the Core started"; fi
done
is "the secret is kept once" "$(sudo ls /var/lib/vilicus-host)" credential.secret.before-1
is "as it is" "$(sum $copy.before-1)" "$now"
is_there "without a copy"
machine "$first"
runs "with the first machine id again"
is_there "with the first machine id again"

# --- AC3: whatever else is wrong with the check holds no start back
sudo systemctl stop vilicus.target
sudo rm $copy
sudo mount -t tmpfs -o size=4k gate /var/lib/vilicus-host
sudo dd if=/dev/zero of=/var/lib/vilicus-host/full bs=4k count=1 status=none
begin
runs "with a full disk"
wait_for "the journal has the full disk" said $check 'no copy was made of the secret of the host: .*This holds no start back'
is "no half of a copy is left" "$(sudo ls /var/lib/vilicus-host)" full
sudo systemctl stop vilicus.target
sudo umount /var/lib/vilicus-host
sudo rm -rf /var/lib/vilicus-host
begin
runs "without the directory of the copy"
wait_for "the journal has the directory" said $check 'no copy was made of the secret of the host: .*This holds no start back'
sudo systemctl stop vilicus.target
sudo install -d -m 0700 /var/lib/vilicus-host
sudo sh -c "printf x >>$secret"
begin
sudo systemctl start $check || failed "a file of another size held a start back"
wait_for "the journal has the size" said $check 'has not the form .*This holds no start back'
sudo cp -p "$aside/secret" $secret
runs "after all of them"
is "and the copy is there" "$(sum $copy)" "$now"

# --- AC4: the way back
# No byte of a key or of a secret in clear anywhere but in the two files.
in_clear() {
  sudo python3 - "$1" $secret $copy <<'E'
import os
import sys

name, *allowed = sys.argv[1:]
parts = [open(path, "rb").read()[16:48] for path in allowed if os.path.exists(path)]
places = ["/etc", "/run", "/var/lib/vilicus", "/var/lib/vilicus-host", "/var/lib/systemd", "/var/log/journal", "/tmp"]
for top in places:
    for directory, _, files in os.walk(top):
        for file in files:
            path = os.path.join(directory, file)
            if path in allowed or path.startswith("/var/lib/vilicus-host/credential.secret.before-") or os.path.islink(path) or not os.path.isfile(path):
                continue
            with open(path, "rb") as opened:
                content = opened.read()
            if any(part in content for part in parts):
                sys.exit(f"{name}: {path} has the secret of the host")
print(f"ok: {name}: the secret is in its own files alone")
E
}
log_id() { sudo journalctl --no-pager -o cat "$journals" -u vilicus-audit | sed -n 's/^vilicus audit: the log \(.*\) is open, .*/\1/p' | tail -n 1; }
log=$(log_id)
test -n "$log" || failed "the audit writer did not name its log"
twice="THIS HOST HAS ANOTHER MACHINE ID"
again="Seal the keys again?"
# $1 names the case, $2 is the answer's text before the question, `gone` or `twice`.
restored() {
  local name=$1 question=(expect "$again")
  test "$2" = same || question=(expect "$twice" expect "remote audit sink" expect "passkeys" expect "$again")
  # The journal says it, and the status does without the Core.
  begin
  if sudo systemctl start $core; then failed "$name: the Core started"; fi
  sudo systemctl stop vilicus.target
  says "$name" "sudo vilicus host-secret restore"
  before=$(household)
  # shellcheck disable=SC2086
  at_a_terminal "$name: an answer that is not yes" 1 "${question[@]}" send 'y\n' expect "Nothing was changed" $restore
  unchanged "$name: it changed nothing" "$before"
  # shellcheck disable=SC2086
  at_a_terminal "$name: the keys are sealed again" 0 "${question[@]}" send 'yes\n' expect "The keys are sealed under the secret this host has now" $restore
  is "$name: the copy is of the secret of now" "$(sum $copy)" "$(sum $secret)"
  is "$name: nothing is left in memory" "$(sudo ls -d /run/vilicus-host-secret 2>/dev/null || true)" ""
  in_clear "$name"
  opens "$name"
  is "$name: the audit log goes on" "$(log_id)" "$log"
  sudo vilicus audit verify >/dev/null || failed "$name: the audit log is not whole"
  echo "ok: $name: the audit log is whole"
  sudo systemctl stop vilicus.target
  # shellcheck disable=SC2086
  at_a_terminal "$name: a second time" 0 expect "Nothing was changed" $restore
}
sudo systemctl stop vilicus.target

sudo rm $secret
restored "the secret is gone" same

sudo rm $secret
machine $second
restored "another machine id, and the secret is gone" twice

# Another service had systemd make a secret for the machine id of now.
sudo rm $secret
machine 33333333333333333333333333333333
printf 'of another service' | sudo systemd-creds encrypt --with-key=host --name=gate.other - "$aside/other" 2>/dev/null
others=$(sum $secret)
restored "another machine id, and a secret another service uses" twice
is "it is still that secret" "$(sum $secret)" "$others"
is "what the other service sealed opens" "$(sudo systemd-creds decrypt --name=gate.other "$aside/other" -)" "of another service"

# Held back in time: the operator keeps the new machine id.
machine "$first"
at_a_terminal "held back in time" 0 expect "$twice" expect "systemd deletes $secret as it seals" expect "$again" send 'yes\n' \
  expect "The keys are sealed under" -- /usr/bin/vilicus host-secret restore
opens "held back in time"
sudo systemctl stop vilicus.target

# What the other service sealed was under the secret that systemd deleted. The guide opens it with the one that is kept.
if sudo systemd-creds decrypt --name=gate.other "$aside/other" - 2>/dev/null; then failed "the secret of before is still there"; fi
of_before=$(sudo sh -c "sha256sum $copy.before-*" | sed -n "s/^$others  //p")
test -n "$of_before" || failed "the secret of before was not kept"
recipe=$(sed -n '/^umask 077$/,/^```$/p' "$files/packaging/README.md" | grep -v '^```$')
for part in /var/lib/vilicus-host/credential.secret.before-1 "<name>" "<sealed file>"; do
  echo "$recipe" | grep -qF -- "$part" || failed "the guide has no $part to put another in the place of"
done
opened=$(echo "$recipe" | sed "s|/var/lib/vilicus-host/credential.secret.before-1|$of_before|; s|<name>|gate.other|; s|<sealed file>|$aside/other|" | sudo bash -e)
is "it opens with the secret of before" "$opened" "of another service"

# An instance from before the copy, whose machine id changes before its first start with it.
sudo find "$(dirname $copy)" -type f -delete
machine 44444444444444444444444444444444
at_a_terminal "without a copy, the secret in its place" 0 expect "$twice" expect "systemd deletes $secret as it seals" expect "$again" send 'yes\n' \
  expect "The keys are sealed under" -- /usr/bin/vilicus host-secret restore
is "its copy is of the secret of now" "$(sum $copy)" "$(sum $secret)"
opens "without a copy, the secret in its place"
sudo systemctl stop vilicus.target
machine "$first"
at_a_terminal "back again" 0 expect "$again" send 'yes\n' expect "is kept as" -- /usr/bin/vilicus host-secret restore

# --- AC5, AC6: nothing to put back
sudo find "$(dirname $copy)" -name '*.before-*' -delete
sudo mv $copy "$aside/copy"
sudo mv $secret "$aside/secret-of-now"
before=$(household)
# shellcheck disable=SC2086
at_a_terminal "no copy" 1 expect "this host has no copy" expect "Keep every file" $restore
says "no copy" "There is no copy of the secret of the host that could help"
sudo cp -p "$aside/secret" $copy
# shellcheck disable=SC2086
at_a_terminal "a copy of another secret" 1 expect "does not open with any secret this host has" expect "Keep every file" $restore
says "a copy of another secret" "does not open all of them either"
sudo rm $copy
unchanged "neither changed anything" "$before"
sudo cp -p "$aside/secret" $secret
says "a key of another secret" "does not open: it is not of $secret"
begin
if sudo systemctl start $core; then failed "the Core started with a key that does not open"; fi
wait_for "the unit of the Core sends to vilicus status" said $core 'sudo vilicus status'
echo "ok: a key that does not open is told apart"
# For whatever comes after.
sudo cp -p "$aside/secret-of-now" "$aside/secret"
