# Story 11.4 on an installed instance: swap in a file, on a device that encrypts and in memory, each as the kernel has it.
# The guest has no swap of its own, and its kernel can hibernate.
. "$(dirname "$0")/common.sh"
. "$here/instance.sh"

check=vilicus-swap.service
look=vilicus-swap-look.service
kept=/var/lib/vilicus-host/swap-acknowledged
file="/var/gate swap.img"
acknowledge="-- /usr/bin/vilicus host acknowledge-swap"
crypt=vilicus-gate-swap
plain=vilicus-gate-plain
in_force=/run/vilicus/swap-accepted/now
states=$(mktemp)
# As the file of the kernel: the look at the swap is root without the right to pass over a mode.
chmod 644 "$states"
closed=/home/gate-swap
cleanup() {
  sudo swapoff -a
  if mountpoint --quiet /sys/power/state; then sudo umount /sys/power/state; fi
  for mapped in $crypt $plain $plain-other; do sudo dmsetup remove $mapped 2>/dev/null || true; done
  if test -n "${loop:-}"; then sudo losetup --detach "$loop"; fi
  sudo modprobe --remove zram 2>/dev/null || true
  sudo rm -rf "$file" "$states" "$closed" $kept
  reset_units
}
trap cleanup EXIT
is "the guest has no swap" "$(sudo swapon --show=NAME --noheadings)" ""

starts() {
  sudo systemctl start vilicus.target $core || failed "$1"
  echo "ok: $1"
}
is_refused() {
  sudo systemctl stop vilicus.target
  if sudo systemctl start $core; then failed "$1: the Core started"; fi
  is "$1: the Core does not run" "$(systemctl is-active $core || true)" inactive
  echo "ok: $1"
}

# --- AC2: without swap
# shellcheck disable=SC2086
at_a_terminal "an instance" 0 "${to_zone[@]}" send 'Europe/Paris\n' expect "The instance is made" $create
starts "a host without swap"
sudo test ! -e $kept || failed "an acknowledgement that nobody gave"
sudo test ! -e $in_force || failed "the Core is told of one"
# shellcheck disable=SC2086
at_a_terminal "there is nothing to acknowledge" 1 expect "nothing was changed" $acknowledge

# --- AC1 and AC5: a swap file that is not encrypted
sudo dd if=/dev/zero of="$file" bs=1M count=64 status=none
sudo chmod 600 "$file"
sudo mkswap "$file" >/dev/null
sudo swapon "$file"
status_at_a_terminal "vilicus status, with swap that came while the Core runs" 5
echo "$shown" | grep -qF "Vilicus does not start again while this host has swap that is not encrypted: $file" \
  || failed "it does not say what comes"
is_refused "a swap file"
wait_for "the journal says why" said $check "^vilicus swap: Vilicus does not start while this host has swap that is not encrypted: $file"
wait_for "and what root can do" said $check 'sudo vilicus host acknowledge-swap'
# This kernel holds the units back, by its own word and in the sandbox of the check.
if said $check 'does not hold the memory of Vilicus back'; then failed "the limit of the units is not seen"; fi
wait_for "and that this host can hibernate" said $check 'When this host hibernates'
status_at_a_terminal "vilicus status, without the Core" 5
echo "$shown" | grep -qF "Not encrypted: $file" || failed "it does not name the file"

# --- AC2: where the memory of Vilicus does not reach it. The kernel cannot hibernate, as with nohibernate.
grep -qw disk /sys/power/state || failed "this guest cannot hibernate, so the gate shows nothing"
echo "freeze mem" >"$states"
sudo mount --bind "$states" /sys/power/state
starts "a swap file on a host that cannot hibernate"
sudo test ! -e $kept || failed "an acknowledgement that nobody gave"
wait_for "the journal has it all the same" said $check 'The memory of Vilicus does not reach it'
wait_for "vilicus status, on a host that cannot hibernate: nothing to see to" is_pending "There is nothing to see to."
status_at_a_terminal "vilicus status, on a host that cannot hibernate" 0
if echo "$shown" | grep -qF "does not start again"; then failed "it speaks of a refusal"; fi
echo "$shown" | grep -qF "Not encrypted: $file" || failed "it does not name the file"
# The unit of the check without its limit is as a kernel that does not enforce it.
override $look MemorySwapMax=infinity
sudo systemctl daemon-reload
is_refused "a limit that is not in force"
wait_for "the journal says that" said $check 'does not hold the memory of Vilicus back'
# The command sees what the check does, though a shell of root would find nothing wrong.
status_at_a_terminal "vilicus status, with a limit that is not in force" 5
echo "$shown" | grep -qF "does not start again" || failed "it does not say that the start is held back"
# shellcheck disable=SC2086
at_a_terminal "that can be acknowledged" 0 expect "Have Vilicus start" send 'yes\n' expect "in the audit log" $acknowledge
is "the Core runs with it" "$(systemctl is-active $core)" active
sudo rm -r "$overrides/$look.d"
sudo systemctl daemon-reload
starts "with the limit in force again"
sudo umount /sys/power/state
# What was acknowledged was the other risk.
is_refused "a host that can hibernate again"
wait_for "the journal says that it is more than before" said $check 'What root acknowledged before was less than this'
sudo rm $kept

# --- AC3 and AC4: root acknowledges it
if sudo /usr/bin/vilicus host acknowledge-swap </dev/null; then failed "it was acknowledged by nobody"; fi
# shellcheck disable=SC2086
at_a_terminal "root says no" 1 expect "Have Vilicus start" send 'no\n' $acknowledge
sudo test ! -e $kept || failed "no was taken for yes"
# shellcheck disable=SC2086
at_a_terminal "root says yes" 0 expect "Have Vilicus start" send 'yes\n' expect "in the audit log" $acknowledge
is "the Core runs" "$(systemctl is-active $core)" active
is "it is for root alone" "$(sudo stat -c '%U %G %a' $kept)" "root root 400"
sudo systemctl stop vilicus.target
starts "the next start too"
# What the setup page tells of (AC4), as the user of the Core sees it.
sudo -u vilicus-core test -e $in_force || failed "the Core is not told"
is_pending "Root acknowledged that Vilicus starts with: $file (hibernation)" || failed "vilicus status does not show it"
running=$(main_pid $core)
sudo install -d -m 0700 -o nobody "$closed"
sudo dd if=/dev/zero of="$closed/swap.img" bs=1M count=16 status=none
sudo chmod 600 "$closed/swap.img"
sudo mkswap "$closed/swap.img" >/dev/null
sudo swapon "$closed/swap.img"
status_at_a_terminal "vilicus status, with one more area, in a directory closed to the check" 5
echo "$shown" | grep -qF "$closed/swap.img (it is not known" || failed "it does not name it as not known"
is "vilicus status has the check run, and the Core goes on" "$(main_pid $core)" "$running"
is "and no unit failed" "$(systemctl --failed --no-legend --plain 'vilicus-*')" ""
sleep 1
asked=$(date '+%Y-%m-%d %H:%M:%S')
for _ in 1 2 3; do sudo /usr/bin/vilicus status >/dev/null 2>&1 || true; done
is "nor has the journal anything of it" "$(sudo journalctl --quiet --no-pager -o cat --since "$asked" -u $check -u $look | without_erase)" ""
is_refused "one more area than was acknowledged"
# shellcheck disable=SC2086
at_a_terminal "what is not known can be acknowledged" 0 expect "it is not known" expect "Have Vilicus start" send 'yes\n' \
  expect "in the audit log" $acknowledge
is "the Core runs with both" "$(systemctl is-active $core)" active
sudo swapoff "$closed/swap.img"
sudo systemctl stop vilicus.target
starts "with less than was acknowledged"
sudo rm $kept
is_refused "without the acknowledgement"
sudo test ! -e $in_force || failed "the Core is told of what is over"

# --- AC2: what is encrypted, or stays in memory, needs none
sudo swapoff "$file"
loop=$(sudo losetup --find --show "$file")
key=$(od -An -N64 -tx1 /dev/urandom | tr -d ' \n')
echo "0 $(sudo blockdev --getsz "$loop") crypt aes-xts-plain64 $key 0 $loop 0" \
  | sudo dmsetup create $crypt --uuid "CRYPT-PLAIN-$crypt"
sudo mkswap /dev/mapper/$crypt >/dev/null
sudo swapon /dev/mapper/$crypt
starts "swap that is encrypted"
wait_for "vilicus status, with encrypted swap: nothing to see to" is_pending "There is nothing to see to."
status_at_a_terminal "vilicus status, with encrypted swap" 0
echo "$shown" | grep -qF "None that is not encrypted" || failed "it is taken for one that is not"
sudo swapoff /dev/mapper/$crypt
sudo dmsetup remove $crypt
sudo modprobe zram num_devices=1
echo 64M | sudo tee /sys/block/zram0/disksize >/dev/null
sudo mkswap /dev/zram0 >/dev/null
sudo swapon /dev/zram0
sudo systemctl stop vilicus.target
starts "swap in memory"
sudo mkswap "$loop" >/dev/null
sudo swapon "$loop"
is_refused "one area of two that is not encrypted, through the file behind it"
root_runs() { sudo /usr/bin/vilicus "${@:3}" || test "$?" = "$2" || failed "$1"; echo "ok: $1"; }
sudo swapoff "$loop"
starts "once it is off"

# --- A device has another number after a restart, and another device may have the one it had
maps() { echo "0 $(sudo blockdev --getsz "$loop") linear $loop 0" | sudo dmsetup create "$1" --uuid "GATE-$1"; }
number_of() { basename "$(readlink -f "/dev/mapper/$1")"; }
maps $plain
first=$(number_of $plain)
sudo mkswap /dev/mapper/$plain >/dev/null
sudo swapon /dev/mapper/$plain
# shellcheck disable=SC2086
at_a_terminal "a mapped device is acknowledged" 0 expect "Have Vilicus start" send 'yes\n' expect "in the audit log" $acknowledge
sudo swapoff /dev/mapper/$plain
sudo dmsetup remove $plain
maps $plain-other
is "another device has its number" "$(number_of $plain-other)" "$first"
maps $plain
sudo swapon /dev/mapper/$plain
sudo systemctl stop vilicus.target
starts "the same device under another number"
sudo swapoff /dev/mapper/$plain
sudo swapon /dev/mapper/$plain-other
is_refused "another device under the number it had"
sudo swapoff /dev/mapper/$plain-other
for mapped in $plain $plain-other; do sudo dmsetup remove $mapped; done
sudo rm $kept

# --- An installation says it, where nobody else would
sudo swapon "$loop"
said_by_apt=$(apt install --reinstall "$package"/vilicus_*.deb 2>&1) || failed "the installation: $said_by_apt"
echo "$said_by_apt" | grep -qF "Vilicus does not start on this host yet" || failed "it says nothing: $said_by_apt"
echo "$said_by_apt" | grep -qF "nohibernate" || failed "it names no way out: $said_by_apt"
sudo swapoff "$loop"
said_by_apt=$(apt install --reinstall "$package"/vilicus_*.deb 2>&1) || failed "the installation: $said_by_apt"
if echo "$said_by_apt" | grep -F "does not start on this host"; then failed "it warns of nothing"; fi
wait_for "the Core runs after it" systemctl is-active --quiet $core
root_runs "the audit log is whole" 0 audit verify
