# Story 11.4 on an installed instance: swap in a file, on a device that encrypts and in memory, each as the kernel has it.
# The guest has no swap of its own, and its kernel can hibernate.
. "$(dirname "$0")/common.sh"
. "$here/instance.sh"

check=vilicus-swap.service
kept=/var/lib/vilicus-host/swap-acknowledged
file="/var/gate swap.img"
acknowledge="-- /usr/bin/vilicus host acknowledge-swap"
crypt=vilicus-gate-swap
states=$(mktemp)
cleanup() {
  sudo swapoff -a
  if mountpoint --quiet /sys/power/state; then sudo umount /sys/power/state; fi
  sudo dmsetup remove $crypt 2>/dev/null || true
  if test -n "${loop:-}"; then sudo losetup --detach "$loop"; fi
  sudo modprobe --remove zram 2>/dev/null || true
  sudo rm -f "$file" "$states" $kept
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
wait_for "the journal says why" said $check "^vilicus swap: Vilicus is not started: this host has swap that is not encrypted: $file"
wait_for "and what root can do" said $check 'sudo vilicus host acknowledge-swap'
# This kernel holds the units back, by its own word and in the sandbox of the check.
if said $check 'memory controller is off'; then failed "the limit of the units is not seen"; fi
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
status_at_a_terminal "vilicus status, on a host that cannot hibernate" 5
if echo "$shown" | grep -qF "does not start again"; then failed "it speaks of a refusal"; fi
echo "$shown" | grep -qF "Not encrypted: $file" || failed "it does not name the file"
# The unit of the check without its limit is as a kernel that does not enforce it.
override $check MemorySwapMax=infinity
sudo systemctl daemon-reload
is_refused "a limit that is not in force"
wait_for "the journal says that" said $check 'its memory controller is off'
sudo rm -r "$overrides/$check.d"
sudo systemctl daemon-reload
starts "with the limit in force again"
sudo umount /sys/power/state
is_refused "a host that can hibernate again"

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
is_pending "Root acknowledged that Vilicus starts with it" || failed "vilicus status does not show it"
sudo rm $kept
is_refused "without the acknowledgement"

# --- AC2: what is encrypted, or stays in memory, needs none
sudo swapoff "$file"
loop=$(sudo losetup --find --show "$file")
key=$(od -An -N64 -tx1 /dev/urandom | tr -d ' \n')
echo "0 $(sudo blockdev --getsz "$loop") crypt aes-xts-plain64 $key 0 $loop 0" \
  | sudo dmsetup create $crypt --uuid "CRYPT-PLAIN-$crypt"
sudo mkswap /dev/mapper/$crypt >/dev/null
sudo swapon /dev/mapper/$crypt
starts "swap that is encrypted"
status_at_a_terminal "vilicus status, with encrypted swap" 5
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
root_runs "the audit log is whole" 0 audit verify
