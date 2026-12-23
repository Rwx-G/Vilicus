# Stories 5.3 and 5.4 (D166): the units helper as systemd runs it, from the shipped units. The instances played
# here only sleep.
. "$(dirname "$0")/common.sh"

socket=/run/vilicus/units/units.sock
unit=vilicus-plugin@told.service
inactive_now() { ! systemctl is-active --quiet "$1"; }
id vilicus-gate-user >/dev/null 2>&1 || sudo useradd --system vilicus-gate-user
sudo systemctl start $core
sudo mkdir -p "$run/peer/$unit" "$run/peer/vilicus-ai@absent.service"
override $unit ExecStart= 'ExecStart=/usr/bin/sleep 600'
unit_holds vilicus-units@check.service
unit_holds vilicus-units.socket
client='use Socket; alarm 20; socket(my $s, AF_UNIX, SOCK_STREAM, 0);
  connect($s, pack_sockaddr_un($ARGV[0])) or do { print "$!\n"; exit };
  $SIG{PIPE} = "IGNORE"; syswrite($s, $ARGV[1]); print while <$s>'
ask_as() { sudo -u "$1" perl -e "$client" $socket "$2"; }
ask() { ask_as vilicus-core "$1
"; }
is "a unit that does not run" "$(ask "cgroup $unit")" inactive
sudo systemctl start $unit
path=$(systemctl show --property=ControlGroup --value $unit)
test -e "/sys/fs/cgroup$path/cgroup.procs" || failed "no cgroup: $path"
is "a unit that runs" "$(ask "cgroup $unit")" "active $path"
sudo systemctl restart $unit
is "the same after a restart" "$(ask "cgroup $unit")" "active $path"
for line in "" cgroup "cgroup ssh.service" "cgroup vilicus-core.service" "cgroup vilicus-plugin@*.service" \
  "cgroup --all" "cgroup $unit ssh.service" "cgroup vilicus-plugin@SECRET.service" "restart $unit" "kill $unit" \
  "stop vilicus-plugin@.service" "stop vilicus-plugin@*.service" "stop vilicus-plugin@tol\x64.service" \
  "stop --all $unit" "start $unit ssh.service" "start vilicus-ai@$(printf '%029d' 0).service" "cgroup $unit
stop $unit" "stop $unit
stop $unit" "$(head -c 60000 /dev/zero | tr '\0' a)"; do
  answer=$(ask "$line")
  test "$answer" = refused || test -z "$answer" -a ${#line} -gt 1000 || failed "not refused: $answer"
done
systemctl is-active --quiet $unit || failed "a request stopped a unit"
# Every other unit of Vilicus, and one of the host: none is stopped, and none started.
stopped="vilicus-gateway.socket vilicus-clock-wait.service"
running="vilicus-core.service vilicus-gateway.service vilicus-audit.service vilicus-egress.service vilicus-units.socket ssh.service"
sudo systemctl start $running
sudo systemctl stop $stopped
for one in $running $stopped; do
  for verb in start stop; do is "$verb $one" "$(ask "$verb $one")" refused; done
done
for one in $running; do is "$one still runs" "$(systemctl is-active $one)" active; done
for one in $stopped; do is "$one was not started" "$(systemctl is-active $one || true)" inactive; done
is "stop of an instance" "$(ask "stop $unit")" queued
wait_for "the instance stopped" inactive_now $unit
is "its cgroup" "$(ask "cgroup $unit")" inactive
is "start of an instance" "$(ask "start $unit")" queued
wait_for "the instance runs" systemctl is-active --quiet $unit
is "its cgroup again" "$(ask "cgroup $unit")" "active $path"
is "start of an instance without an executable" "$(ask "start vilicus-ai@absent.service")" queued
is "it does not run" "$(ask "cgroup vilicus-ai@absent.service")" inactive
is "another user stops nothing" "$(ask_as vilicus-gate-user "stop $unit
")" "Permission denied"
is "a request without an end" "$(ask_as vilicus-core "cgroup $unit")" refused
is "another user" "$(ask_as vilicus-gate-user "cgroup $unit
")" "Permission denied"
sudo chmod 0666 $socket
is "another user on an open socket" "$(ask_as vilicus-gate-user "stop $unit
")" refused
sudo chmod 0600 $socket
sudo -u vilicus-core perl -e 'use Socket; for (1..200) { socket(my $s, AF_UNIX, SOCK_STREAM, 0);
  connect($s, pack_sockaddr_un($ARGV[0])); push @all, $s; shift @all if @all > 40 } sleep 1' $socket
answer=
for _ in $(seq 30); do
  answer=$(ask "cgroup $unit" || true); test "$answer" = "active $path" && break; sleep 1
done
is "it answers after a flood" "$answer" "active $path"
# Each connection holds the last copy of a TCP socket whose close waits 20 s. The number is that of
# sendmsg on x86-64.
sudo -u vilicus-core perl -e 'use Socket; use IO::Handle; socket(my $l, AF_INET, SOCK_STREAM, 0);
  bind($l, pack_sockaddr_in(0, INADDR_LOOPBACK)) && listen($l, 64) or die "listen: $!"; my (@kept, @sent);
  sub ask { socket(my $u, AF_UNIX, SOCK_STREAM, 0);
    connect($u, pack_sockaddr_un($ARGV[0])) or die "connect: $!"; $u }
  for (1..40) { socket(my $s, AF_INET, SOCK_STREAM, 0); connect($s, getsockname($l)) or die "tcp: $!";
    accept(my $o, $l); push @kept, $o; setsockopt($s, SOL_SOCKET, SO_LINGER, pack("ii", 1, 20));
    $s->blocking(0); 1 while syswrite($s, "a" x 65536); push @sent, $s }
  push @kept, ask() for 1..8;
  while (my $s = shift @sent) { my $u = ask(); my $byte = "a"; my $right = pack("Qiiix4", 20, 1, 1, fileno $s);
    my $data = pack("PQ", $byte, 1); my $message = pack("QQPQPQQ", 0, 0, $data, 1, $right, 24, 0);
    syscall(46, fileno $u, $message, 0) == 1 or die "sendmsg: $!" }
  $| = 1; print "passed\n"; sleep 20' $socket >/tmp/vilicus-passed & passing=$!
while kill -0 $passing 2>/dev/null; do
  timeout 5 systemctl show --property=Version >/dev/null || failed "systemd waits on a caller"
  sleep 0.2
done
wait $passing && grep -qx passed /tmp/vilicus-passed || failed "nothing was passed"
is "systemd closed no connection itself" "$(systemctl show --property=NRefused --value vilicus-units.socket)" 0
for _ in $(seq 100); do
  left=$(systemctl list-units --all --no-legend --plain 'vilicus-units@*'); test -z "$left" && break; sleep 0.1
done
is "no process and no failed unit is left" "$left" ""
systemctl is-active --quiet $unit || failed "another user stopped a unit"
log=$(sudo journalctl --no-pager -o cat --since "$begun" -t vilicus-units)
echo "$log" | sort | uniq -c
! echo "$log" | grep -qi secret || failed "the log repeats the caller"
for line in "cgroup vilicus-plugin@: active" "start vilicus-plugin@: queued" "stop vilicus-plugin@: queued"; do
  echo "$log" | grep -qx "vilicus-units: $line" || failed "no log line: $line"
done

# The socket after a package upgrade during which it failed: the Core, which the package restarts, brings it
# back.
sudo systemctl stop vilicus-units.socket
sudo rm -rf --one-file-system /run/vilicus/units
sudo touch /run/vilicus/units
sudo systemctl start vilicus-units.socket 2>/dev/null || true
is "the socket failed" "$(systemctl is-active vilicus-units.socket || true)" failed
sudo rm /run/vilicus/units
sudo systemctl restart $core
is "the socket is back with the Core" "$(systemctl is-active vilicus-units.socket)" active
is "and answers" "$(ask "cgroup $unit")" "active $path"
