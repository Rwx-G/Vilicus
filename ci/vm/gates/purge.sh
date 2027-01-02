# Story 5.7, AC11: a purge erases the household once that was confirmed twice at a terminal, and nothing else ever.
. "$(dirname "$0")/common.sh"
. "$here/instance.sh"

deb=$(echo "$package"/vilicus_*.deb)
users="vilicus-core vilicus-gateway vilicus-audit vilicus-egress"
aside=$(sudo mktemp -d /root/gate-purge-XXXXXX)
of_the_gateway="vilicus.tls-certificate vilicus.tls-key"
sockets_of_the_operator=/etc/systemd/system/vilicus-gateway.socket.d
generated=/run/systemd/system/vilicus-gateway.socket.d
cleanup() {
  sudo pkill -u vilicus-core sleep 2>/dev/null || true
  sudo chattr -i $data/fixed 2>/dev/null || true
  local path
  for path in $sealed $data/mounted "$data/l'album de l'été" $data; do sudo umount "$path" 2>/dev/null || true; done
  if sudo test -L $data; then sudo unlink $data; fi
  sudo find /etc/credstore $store -name '*vilicus*' -delete
  sudo rm -rf "$sockets_of_the_operator"
  sudo userdel gate-shares 2>/dev/null || true
  sudo usermod --shell /usr/sbin/nologin vilicus-egress 2>/dev/null || true
  reset_units
  sudo rm -rf --one-file-system "$aside"
}
trap cleanup EXIT

settings=/etc/vilicus/vilicus.toml
first='Erase it? Type yes to go on'
second='Type "erase everything" to erase it'
as_dpkg="-- /usr/bin/dpkg --purge vilicus"
as_apt="-- /usr/bin/env NEEDRESTART_SUSPEND=1 apt-get -y purge vilicus"
# The script alone, as dpkg runs it, on a package that is removed: a refusal can be repeated so.
script="/usr/bin/env DPKG_MAINTSCRIPT_PACKAGE=vilicus /var/lib/dpkg/info/vilicus.postrm purge"
erases=(expect "THIS PURGE ERASES THE HOUSEHOLD" expect "$first" send 'yes\n' expect "$second" send 'erase everything\n'
  expect "the household is erased")

state() { dpkg-query --show --showformat='${db:Status-Abbrev}' vilicus 2>/dev/null || true; }
purged() { case $(state) in "" | un*) echo "ok: $1: dpkg has nothing left to do" ;; *) failed "$1: dpkg has '$(state)'" ;; esac; }
# After a refusal: with the package again, the instance is the one of before.
comes_back() {
  purged "$1"
  unchanged "$1: the household is as it was" "$whole"
  apt install "$deb" >/dev/null || failed "$1: the installation"
  opens "$1, and installed again"
  sudo systemctl stop vilicus.target
  whole=$(household)
}
an_instance() {
  apt install "$deb" >/dev/null || failed "the installation"
  sudo systemctl stop vilicus.target
  at_a_terminal "an instance" 0 "${to_zone[@]}" send 'Europe/Paris\n' expect "The instance is made" \
    -- /usr/bin/vilicus instance create
  opens "the instance"
  sudo systemctl stop vilicus.target
}
# The host but for what is of Vilicus, and for what dpkg, apt and useradd keep for themselves.
rest_of_the_host() {
  sudo find /etc /usr /var/lib /srv /root /home -xdev \( -path /var/lib/dpkg -o -path /var/lib/apt -o -path $data \
    -o -path $data-host -o -path /etc/vilicus -o -path '/etc/credstore*/vilicus*' -o -path '/var/lib/systemd/deb-systemd-helper-*' \
    -o -path '/var/lib/systemd/timers' -o -path '/etc/passwd*' -o -path '/etc/group*' -o -path '/etc/shadow*' \
    -o -path '/etc/gshadow*' -o -path '/etc/subuid*' -o -path '/etc/subgid*' -o -path /etc/.pwd.lock \) -prune \
    -o -printf '%p %y %m %U %G %l\n' | sort
  sudo find "$aside" /etc -type f ! -path '/etc/vilicus/*' ! -path '/etc/credstore*/vilicus*' ! -name 'passwd*' ! -name 'group*' \
    ! -name 'shadow*' ! -name 'gshadow*' ! -name 'subuid*' ! -name 'subgid*' -exec sha256sum {} + | sort -k 2
  getent passwd | grep -v '^vilicus-' || true
  getent group | grep -v '^vilicus-' || true
}
files_of_nobody() { sudo find / -xdev \( -nouser -o -nogroup \) -print | sort | xargs; }
# The smoke unit of the harness is no file of the package: a guest that ran `smoke` before has it.
nothing_stays() {
  purged "$1"
  is "$1: no file" "$(sudo find /etc /run /usr /var/lib -xdev \( -path /usr/lib/vilicus-gate -o -path /run/sudo -o -path /var/lib/cloud \
    -o -path /etc/systemd/system/vilicus-ci-smoke.service \) -prune -o \( -name 'vilicus-*' -o -name 'vilicus.*' -o -name vilicus \) -print | xargs)" ""
  is "$1: no user and no group" "$(getent passwd $users | xargs)$(getent group $users | xargs)" ""
  is "$1: no unit" "$(systemctl list-units --all --plain --no-legend 'vilicus*' 'run-vilicus-*' | grep -vw vilicus-ci-smoke.service | xargs)" ""
}

# common.sh enabled it, not the package.
sudo systemctl disable --quiet vilicus-gateway
of_nobody=$(files_of_nobody)
an_instance
echo 'backup_schedule = 12' | sudo tee -a $settings >/dev/null
changed=$(cat $settings)
whole=$(household)
log_id() { sudo journalctl --no-pager -o cat -u vilicus-audit | sed -n 's/^vilicus audit: the log \(.*\) is open, .*/\1/p' | tail -n 1; }
log=$(log_id)

# --- A removal says and asks nothing
at_a_terminal "a removal" 0 -- /usr/bin/env NEEDRESTART_SUSPEND=1 apt-get -y remove vilicus
is "it is removed, not purged" "$(state)" "rc "
unchanged "a removal keeps all" "$whole"

# --- Nobody at a terminal: nothing is asked, and nothing erased, whatever the input holds
answers='yes\nerase everything\n'
nobody="there is nobody at a terminal to confirm it, so nothing of the household is erased"
at_a_terminal "DEBIAN_FRONTEND says so" 0 expect "$nobody" expect "$sealed" \
  -- /usr/bin/env DEBIAN_FRONTEND=noninteractive $script
at_a_terminal "the answers come from a pipe" 0 expect "$nobody" -- /bin/sh -c "printf '$answers' | $script"
at_a_terminal "nobody sees the questions" 0 expect "$nobody" -- /bin/sh -c "$script | cat"
unchanged "none of them erased anything" "$whole"
at_a_terminal "dpkg in a pipe" 0 expect "$nobody" expect "What you had changed is in $settings.kept" -- /bin/sh -c "printf '$answers' | dpkg --purge vilicus"
is "the changed settings are kept beside" "$(ls /etc/vilicus) $(cat $settings.kept)" "vilicus.toml.kept $changed"
comes_back "dpkg in a pipe"
is "the default ones are in place" "$(grep -c 'backup_schedule = 12' $settings) $(cat $settings.kept)" "0 $changed"
# apt makes a terminal for dpkg even here, on which nobody would ever answer.
at_a_terminal "apt without an input" 0 expect "$nobody" -- /bin/sh -c "NEEDRESTART_SUSPEND=1 apt-get -y purge vilicus </dev/null"
comes_back "apt without an input"
# apt makes that terminal here too, and what it shows goes to the file.
at_a_terminal "apt with its output in a file" 0 -- /bin/sh -c "NEEDRESTART_SUSPEND=1 apt-get -y purge vilicus >$aside/shown"
sudo grep -qF "$nobody" "$aside/shown" || failed "apt with its output in a file: $(sudo cat "$aside/shown")"
comes_back "apt with its output in a file"
if ! shown=$(sudo setsid dpkg --purge vilicus </dev/null 2>&1); then failed "without any terminal: $shown"; fi
echo "$shown" | grep -qF "$nobody" || failed "without any terminal: $shown"
comes_back "without any terminal"

# --- Any answer but the two
sudo dpkg --remove vilicus >/dev/null
kept="it was not confirmed, so nothing of the household is erased"
for answer in '\n' 'y\n' 'no\n' 'yes please\n' 'erase everything\n' '\x04' 'yes\x04\x04' '\x03'; do
  at_a_terminal "the first answer is $answer" 0 expect "$first" send "$answer" expect "$kept" expect "purge it at a" -- $script
done
for answer in '\n' 'yes\n' 'erase\n' 'erase everything!\n' '\x04' 'erase everything\x04\x04' '\x03' 'erase every\x03thing\n'; do
  at_a_terminal "the second answer is $answer" 0 expect "$first" send 'yes\n' expect "$second" send "$answer" expect "$kept" -- $script
done
at_a_terminal "the terminal is as it was" 0 expect "$first" send '\x03' expect "$kept" expect "the same settings" \
  -- /bin/sh -c "before=\$(stty -g); $script; test \$before = \$(stty -g) && echo the same settings"
for signal in TERM HUP; do
  at_a_terminal "SIG$signal, then the right answer" 0 expect "$first" send 'yes\n' expect "$second" signal $signal \
    send 'erase everything\n' expect "$kept" -- $script
done
at_a_terminal "typed before the first question" 0 send 'yes\nerase everything\n' expect "$first" sleep 1 send '\n' expect "$kept" \
  -- /bin/sh -c "sleep 2; exec $script"
at_a_terminal "typed before the second question" 0 expect "$first" send 'yes\nerase everything\n' expect "$second" sleep 1 \
  send '\n' expect "$kept" expect "An installation takes the household up again" -- $script
unchanged "none of them erased anything" "$whole"
# shellcheck disable=SC2086
at_a_terminal "an interrupt under dpkg" 0 expect "$first" send 'yes\n' expect "$second" send '\x03' expect "$kept" $as_dpkg
comes_back "an interrupt under dpkg"
# shellcheck disable=SC2086
at_a_terminal "Enter under apt" 0 expect "$first" send '\n' expect "$kept" $as_apt
comes_back "Enter under apt"
# shellcheck disable=SC2086
at_a_terminal "the end of the input under apt" 0 expect "$first" send 'yes\n' expect "$second" send '\x04' expect "$kept" $as_apt
comes_back "the end of the input under apt"
# apt keeps an interrupt for itself until dpkg ends, so the question stays there.
# shellcheck disable=SC2086
at_a_terminal "an interrupt, then Enter, under apt" 0 expect "$first" send 'yes\n' expect "$second" send '\x03' sleep 1 send '\n' \
  expect "$kept" $as_apt
comes_back "an interrupt, then Enter, under apt"

# --- What a purge does not touch: it asks nothing, and can be run again
the_host_has_its_file() { is "$1: the host has its file" "$(sudo cat "$aside/elsewhere/canary" || true)" canary; }
blocked() {
  # shellcheck disable=SC2086
  at_a_terminal "$1" 1 expect "nothing of the household is erased: $2" expect "Then run the purge again" ${3:-$as_dpkg}
  is "$1: dpkg can purge again" "$(state)" "pc "
  the_host_has_its_file "$1"
}
sudo mkdir "$aside/elsewhere" $data/mounted
echo canary | sudo tee "$aside/elsewhere/canary" >/dev/null
sudo mount --bind "$aside/elsewhere" $data/mounted
blocked "a directory of the host mounted in the data" "something is mounted in $data. Unmount $data/mounted"
# Where nobody can confirm it, whatever is told to type must not empty that directory either.
# shellcheck disable=SC2086
if ! shown=$(sudo $script </dev/null 2>&1); then failed "a mount and no terminal: $shown"; fi
sudo sh -c "$(echo "$shown" | sed -n 's/^  \(rm .*\)/\1/p')"
the_host_has_its_file "a mount and no terminal"
# Without /proc, as in a chroot of a rescue system.
sudo tee "$aside/no-proc" >/dev/null <<'SCRIPT'
umount --lazy /proc
exec dpkg --purge vilicus
SCRIPT
blocked "a system without /proc" "this host does not tell what is mounted" "-- /usr/bin/unshare --mount /bin/sh $aside/no-proc"
# The same host, on which /var is a link to a name with a space.
sudo tee "$aside/var-is-a-link" >/dev/null <<'SCRIPT'
set -e
root=$1/root
mkdir "$root"
mount -t tmpfs gate "$root"
for path in /*; do
  if [ -L "$path" ]; then
    ln -s "$(readlink "$path")" "$root$path"
  elif [ "$path" = /var ]; then
    mkdir "$root/real var"
    mount --rbind /var "$root/real var"
    ln -s "real var" "$root/var"
  elif [ -d "$path" ]; then
    mkdir "$root$path"
    mount --rbind "$path" "$root$path"
  fi
done
exec chroot "$root" /usr/bin/dpkg --purge vilicus
SCRIPT
blocked "a host whose /var is a link" "something is mounted in $data. Unmount /real var/lib/vilicus/mounted" \
  "-- /usr/bin/unshare --mount /bin/sh $aside/var-is-a-link $aside"
sudo umount $data/mounted
odd="$data/l'album de l'été"
sudo mkdir "$odd"
sudo mount --bind "$aside/elsewhere" "$odd"
blocked "a mount with an odd name" "something is mounted in $data. Unmount $odd"
sudo umount "$odd"
sudo rmdir "$odd"
{ sleep 3; sudo mount --bind "$aside/elsewhere" $data/mounted; } &
# shellcheck disable=SC2086
at_a_terminal "a mount made during the questions" 1 expect "$first" sleep 6 send 'yes\n' expect "$second" \
  send 'erase everything\n' expect "nothing of the household is erased: something is mounted in $data" $as_dpkg
the_host_has_its_file "a mount made during the questions"
sudo umount $data/mounted
sudo rmdir $data/mounted
sudo mount --bind "$aside/elsewhere/canary" $sealed
blocked "a file of the host mounted on a key" "something is mounted on $sealed that is not of Vilicus"
sudo umount $sealed
sudo mkdir $host/mounted
sudo mount --bind "$aside/elsewhere" $host/mounted
blocked "a directory of the host mounted beside the copy" "something is mounted in $host. Unmount $host/mounted"
sudo umount $host/mounted
sudo rmdir $host/mounted
# A chroot into a plain directory can give the script no view of its own. The way out it names keeps the household.
sudo tee "$aside/chroot" >/dev/null <<'SCRIPT'
set -e
root=$1/plain
mkdir "$root"
for path in /*; do
  if [ -L "$path" ]; then
    ln -s "$(readlink "$path")" "$root$path"
  elif [ -d "$path" ]; then
    mkdir "$root$path"
    mount --rbind "$path" "$root$path"
  fi
done
shift
exec chroot "$root" "$@"
SCRIPT
in_chroot="-- /usr/bin/unshare --mount /bin/sh $aside/chroot $aside"
blocked "a chroot" "this system gives a purge no view of the mounts of its own" "$in_chroot /usr/bin/dpkg --purge vilicus"
sudo rm -rf --one-file-system "$aside/plain"
# shellcheck disable=SC2086
at_a_terminal "a chroot, with the way out" 0 expect "$nobody" $in_chroot /usr/bin/env DEBIAN_FRONTEND=noninteractive $script
sudo rm -rf --one-file-system "$aside/plain"
sudo mount -t tmpfs gate $data
blocked "a disk of the host in place of the data" "something is mounted on $data that is not of Vilicus"
sudo umount $data
sudo mv $data "$aside/moved"
sudo ln -s "$aside/moved" $data
blocked "the data behind a link" "$data is a link"
sudo unlink $data
sudo mv "$aside/moved" $data
sudo flock $data sleep 1000 &
wait_for "the lock is held" sh -c "! sudo flock --nonblock $data true"
blocked "a command that has the data" "a process still uses $data"
sudo pkill -f '^sleep 1000$'
sudo -u vilicus-core sleep 1001 &
wait_for "a process of the Core's user" pgrep -u vilicus-core sleep
blocked "a process of the Core's user" "the user vilicus-core still runs processes"
sudo pkill -u vilicus-core sleep
wait_for "it is gone" sh -c '! pgrep -u vilicus-core'
unchanged "none of them erased anything" "$whole"

# --- Confirmed twice: all of it goes, and nothing a link of it leads to
sudo ln -s "$aside/elsewhere" $data/link
sudo ln -s "$aside/elsewhere/canary" $data/audit/link
sudo mkdir -p /etc/vilicus
sudo ln -s "$aside/elsewhere" /etc/vilicus/link
sudo mv $sealed "$aside/key"
sudo ln -s "$aside/key" $sealed
led="$sealed is a link: what it leads to stays, $aside/key"
echo "# mine" | sudo tee /etc/vilicus/vilicus.toml.mine >/dev/null
sudo touch $sealed.new $store/vilicus.audit-key.new
echo "a copy" | sudo install -D -m 0600 /dev/stdin /etc/credstore/vilicus.instance-key
sudo touch "$store/vilicus.instance-key (old)" $store/vilicus-ai.gate $store/vilicus-plugin.gate
echo "another's" | sudo tee $store/gate.other >/dev/null
# Story 7.1: what the Core makes as the setup ends, what the operator gives the Gateway, and what was made for its
# sockets as the target started.
sudo touch $data/setup-ended $data/bootstrap-ended
for name in $of_the_gateway; do echo "of the operator" | sudo install -m 0600 /dev/stdin "/etc/credstore/$name"; done
sudo mkdir -p "$sockets_of_the_operator"
echo '[Socket]' | sudo tee "$sockets_of_the_operator/interfaces.conf" >/dev/null
sudo test -s "$generated/addresses.conf" || failed "no drop-in was made for the sockets of the Gateway"
sudo touch $data/fixed
sudo chattr +i $data/fixed
before=$(rest_of_the_host)
if test -z "$has_tpm"; then sudo test -s $host/credential.secret || failed "there is no copy to erase"; fi
# shellcheck disable=SC2086
at_a_terminal "a file that cannot be removed" 1 expect "the copy of the" expect "($host)" expect "$led" expect "$first" send 'yes\n' expect "$second" \
  send 'erase everything\n' expect "NOT ALL WAS ERASED" expect "$data" expect "the user vilicus-core" expect "$led" $as_dpkg
is "the keys went first" "$(sudo sh -c "ls $store/vilicus.*" 2>/dev/null || true)" "$store/vilicus.instance-key (old)"
sudo test ! -e $host || failed "the copy of the secret of the host stayed"
is "dpkg can purge again" "$(state)" "pc "
is "what stays keeps its owner" "$(getent passwd $users | wc -l)" 4
sudo find /etc/credstore -name vilicus.instance-key -delete
if ! shown=$(sudo $script </dev/null 2>&1); then failed "what was not all erased: $shown"; fi
echo "$shown" | grep -qF "The instance key is gone: no installation" || failed "the lost key is not said: $shown"
if echo "$shown" | grep -F "takes the household up again"; then failed "said of a household without its key"; fi
echo "ok: a household without its key is not said to come back"
echo "a copy" | sudo install -m 0600 /dev/stdin /etc/credstore/vilicus.instance-key
sudo chattr -i $data/fixed
# shellcheck disable=SC2086
at_a_terminal "the purge that ends it" 0 "${erases[@]}" expect "/etc/credstore/vilicus.instance-key stays" \
  expect "/etc/credstore/vilicus.tls-certificate stays" expect "/etc/credstore/vilicus.tls-key stays" \
  expect "$store/vilicus.instance-key (old) stays" expect "$store/vilicus-ai.gate stays" expect "$store/vilicus-plugin.gate stays" $as_dpkg
sudo test -e "$aside/key" || failed "what a link led to went"
sudo find $store -name 'vilicus*' -delete
for name in vilicus.instance-key $of_the_gateway; do
  sudo test -s "/etc/credstore/$name" || failed "a file of the operator went: $name"
done
sudo test -s "$sockets_of_the_operator/interfaces.conf" || failed "a drop-in of the operator went"
sudo find /etc/credstore -name 'vilicus.*' -delete
now=$(rest_of_the_host)
test "$before" = "$now" || failed "the host changed: $(diff <(echo "$before") <(echo "$now") || true)"
echo "ok: the rest of the host is as it was"
sudo rm -r "$sockets_of_the_operator"
nothing_stays "after both"

# --- The host is as one that never had it, and the package on it too
an_instance
is "nothing but a new instance" "$(sudo ls -A $data $store | xargs)" \
  "$store: gate.other vilicus.audit-key vilicus.instance-key $data: audit audit-spool core.db"
# Story 11.2: what the command wrote for the sockets goes too, its directories included.
sudo systemctl start vilicus.target
wait_for "the Core runs" systemctl is-active --quiet $core
sudo /usr/bin/vilicus instance listen 127.0.0.1 || failed "root cannot say where it listens"
sudo test -s "$sockets_of_the_operator/addresses.conf" || failed "there is nothing of the command to erase"
sudo systemctl stop vilicus.target
is "with the settings of the package" "$(grep -c 'backup_schedule = 12' $settings) $(ls /etc/vilicus)" "0 vilicus.toml"
test "$(log_id)" != "$log" || failed "the audit log is the former one"
sudo find $store -name gate.other -delete
sudo mv $sealed "$aside/new-key"
sudo ln -s "$aside/new-key" $sealed
# systemd would show a unit that failed until the next boot, the mount too, whose name begins otherwise.
sudo mkdir -p "$overrides/$peers_mount.d"
printf '%s\n' '[Mount]' Options=gate-no-such-option | sudo tee "$overrides/$peers_mount.d/gate.conf" >/dev/null
sudo systemctl daemon-reload
sudo systemctl start $peers_mount 2>/dev/null || true
sudo rm -rf "${overrides:?}/$peers_mount.d"
sudo systemctl daemon-reload
is "the mount of the instances failed" "$(systemctl is-active $peers_mount || true)" failed
# shellcheck disable=SC2086
at_a_terminal "a purge by apt" 0 "${erases[@]}" expect "$sealed is a link: what it leads to stays, $aside/new-key" $as_apt
nothing_stays "after apt"
is "no file of a user that is gone" "$(files_of_nobody)" "$of_nobody"

# --- A half made instance, on a package that was removed before
apt install "$deb" >/dev/null
sudo systemctl stop vilicus.target
# shellcheck disable=SC2086
sudo python3 "$here/pty_driver.py" "${to_zone[@]}" send 'Europe/Paris\n' sleep 0.3 signal KILL $create >/dev/null 2>&1 || true
sudo mkdir -p /run/vilicus-instance-create
sudo touch $data/core.db.new $sealed.new $store/vilicus.audit-key.new /run/vilicus-instance-create/core.db
apt remove vilicus >/dev/null
# shellcheck disable=SC2086
at_a_terminal "a purge of a half made instance" 0 "${erases[@]}" $as_dpkg
nothing_stays "after a half made instance"

# --- No instance; the data on a file system of their own; a user the operator made his own
apt install "$deb" >/dev/null
sudo systemctl stop vilicus.target
sudo mount -t tmpfs -o "uid=$(id -u vilicus-core)" gate $data
sudo touch $data/a-file
sudo usermod --shell /bin/sh vilicus-egress
sudo usermod --append --groups vilicus-audit nobody
sudo useradd --no-create-home --gid vilicus-core gate-shares
# shellcheck disable=SC2086
at_a_terminal "a purge of a mounted directory" 0 "${erases[@]:0:10}" expect "$data is empty, and stays" \
  expect "the group vilicus-core stays: it is the primary group of gate-shares" expect "the user vilicus-egress stays" \
  expect "the household is erased" expect "what lies under it was not looked at" $as_dpkg
is "nothing is in it" "$(sudo ls -A $data)" ""
is "these alone stay" "$(getent passwd $users | cut -d : -f 1 | xargs) $(getent group $users | cut -d : -f 1 | xargs)" \
  "vilicus-egress vilicus-core vilicus-egress"
sudo umount $data
# What the package had made there, under the mount.
sudo rmdir $data/audit $data
sudo userdel vilicus-egress
sudo userdel gate-shares
sudo groupdel vilicus-core
nothing_stays "after no instance"

# --- Settings nobody changed leave no copy, and a group that is left is not passed over
apt install "$deb" >/dev/null
sudo dpkg --remove vilicus >/dev/null
is "no copy of the default settings" "$(ls /etc/vilicus)" vilicus.toml
apt install "$deb" >/dev/null
echo '# mine' | sudo tee -a $settings >/dev/null
sudo mkdir $settings.kept
shown=$(sudo dpkg --remove vilicus 2>&1) || failed "a removal beside a directory: $shown"
echo "$shown" | grep -qF "vilicus: $settings was not copied" || failed "settings that were not copied are not said: $shown"
is "nothing is copied into a directory" "$(ls -A $settings.kept)" ""
sudo find $data /run/vilicus /etc/vilicus -delete
for user in $users; do sudo userdel $user; done
sudo groupadd --system vilicus-core
at_a_terminal "a group alone" 0 expect "the group vilicus-core" "${erases[@]:2}" $as_dpkg
nothing_stays "after a group alone"

# --- What is mounted after the last look: `rm` waits for it here
apt install "$deb" >/dev/null
sudo dpkg --remove vilicus >/dev/null
sudo mkdir $data/mounted "$aside/bin"
sudo tee "$aside/bin/rm" >/dev/null <<SCRIPT
#!/bin/sh
test -e $aside/late || nsenter --mount=/proc/1/ns/mnt mount --bind $aside/elsewhere $data/mounted
touch $aside/late
exec /usr/bin/rm "\$@"
SCRIPT
sudo chmod 0755 "$aside/bin/rm"
at_a_terminal "a mount made after the last look" 0 "${erases[@]}" \
  -- /usr/bin/env "PATH=$aside/bin:/usr/sbin:/usr/bin:/sbin:/bin" $script
sudo test -e "$aside/late" || failed "nothing was mounted"
the_host_has_its_file "a mount made after the last look"
sudo dpkg --purge vilicus </dev/null
nothing_stays "after a late mount"
