# Story 5.5: the shipped egress proxy, on a network of this guest: a namespace that holds a DNS server and a host
# at each address the checks need. The public ones are ordinary addresses, since a release build takes the
# documentation ranges for what they are; none of them is routed out of the guest.
#
# The Core that gives the rules is a double, and so are the callers: neither the Gateway, nor a plugin, nor an AI
# process exists yet. The shipped Core meets the proxy in egress_core.sh.
. "$(dirname "$0")/common.sh"

probe=$opt/egress_probe.py
egress=vilicus-egress.service
plugin=vilicus-plugin@gate.service
net=vilicus-gate
cleanup() {
  reset_units
  sudo ip netns del $net 2>/dev/null || true
  sudo ip link del vgate0 2>/dev/null || true
}
trap cleanup EXIT
cleanup
sudo install -m 0644 -t "$opt" "$here/egress_probe.py"
id vilicus-gate-user >/dev/null 2>&1 || sudo useradd --system vilicus-gate-user

# The last line a unit printed for a probe.
came() {
  journal_of "$1" | awk -v probe="$2: " 'index($0, probe) == 1 { found = substr($0, length(probe) + 1) } END { print found }'
}
gets() { is "$1: $2" "$(came "$1" "$2")" "$3"; }
gets_like() {
  local answer
  answer=$(came "$1" "$2")
  case $answer in $3) echo "ok: $1: $2: $answer" ;; *) failed "$1: $2: '$answer', wanted '$3'" ;; esac
}
probed() {
  for _ in $(seq 90); do said "$1" '^probed$' && return 0; sleep 1; done
  failed "the probes of $1"
}

# --- The network
lan=10.213.0.2 lan6=fd00:213::2 public=11.0.0.10 public6=2a00:0:1::10 household=11.0.0.20 self=11.0.0.2
# Each has a host and is refused: private, shared, link-local, benchmarking and documentation space, and the
# forms of IPv6 that embed the first.
inside="$lan 172.16.213.2 192.168.213.2 100.64.213.2 169.254.213.2 198.18.213.2 192.0.2.10 $household"
inside6="$lan6 64:ff9b::ad5:2 2002:ad5:2::1 2001:db8::10"
sudo ip netns add $net
sudo ip link add vgate0 type veth peer name vgate1 netns $net
sudo ip addr add 10.213.0.1/24 dev vgate0
sudo ip addr add fd00:213::1/64 dev vgate0 nodad
sudo ip addr add $self/32 dev vgate0
sudo ip link set vgate0 up
inside_net() { sudo ip netns exec $net "$@"; }
inside_net ip link set lo up
inside_net ip link set vgate1 up
inside_net ip addr add $lan/24 dev vgate1
inside_net ip addr add $lan6/64 dev vgate1 nodad
inside_net ip route add default via 10.213.0.1
inside_net ip -6 route add default via fd00:213::1
for address in $inside $public; do
  test $address != $lan || continue
  inside_net ip addr add $address/32 dev vgate1
  sudo ip route add $address/32 via $lan src 10.213.0.1
done
for address in $inside6 $public6; do
  test $address != $lan6 || continue
  inside_net ip addr add $address/128 dev vgate1 nodad
  sudo ip -6 route add $address/128 via $lan6 src fd00:213::1
done

# Name, address, port, and the reason of the refusal as a pattern.
refused="private.test $lan 443 *is?private*
private172.test 172.16.213.2 443 *is?private*
private192.test 192.168.213.2 443 *is?private*
shared.test 100.64.213.2 443 *shared?address?space*
linklocal.test 169.254.213.2 443 *is?link-local*
benchmark.test 198.18.213.2 443 *benchmarking*
documentation.test 192.0.2.10 443 *is?documentation*
household.test $household 443 *blocked?by?deployment?policy*
self.test $self 8443 *blocked?by?deployment?policy*
loopback.test 127.0.0.1 8443 *is?loopback*
unspecified.test 0.0.0.0 8443 *is?unspecified*
unique.test $lan6 443 *is?unique?local*
nat64.test 64:ff9b::ad5:2 443 *embedding*
sixtofour.test 2002:ad5:2::1 443 *embedding*
documentation6.test 2001:db8::10 443 *is?documentation*
loopback6.test ::1 8443 *is?loopback*
mapped.test ::ffff:$lan 443 *is?private*
mappedloopback.test ::ffff:127.0.0.1 8443 *is?loopback*
multicast.test 224.0.0.1 443 *is?multicast*
multicast6.test ff02::1 443 *is?multicast*"
made=$(mktemp -d)
echo "$refused" | python3 -c '
import json, sys
public, public6, lan, household, out = sys.argv[1:]
zone = {"allowed.test": [public], "allowed6.test": [public6], "mixed.test": [public, lan], "push.test": [lan],
        "outside.test": ["10.213.0.1"], "home.test": [household],
        "rebound.test": [[public], [lan]], "rebinds.test": [[public], [lan]]}
allow = [(name, 443) for name in zone if name not in ("push.test", "outside.test", "home.test")]
for line in sys.stdin:
    name, address, port, _ = line.split()
    zone[name] = [address]
    allow.append((name, int(port)))
def caller(unit, group, allow, private=()):
    found = {"unit": unit, "allow": [{"host": host, "port": port} for host, port in allow],
             "private": [{"host": host, "port": 8443, "range": lan + "/32"} for host in private]}
    return {**found, **({"control_group": group} if group else {})}
group = "/vilicus.slice/vilicus-instances.slice/vilicus-plugin@%s.service"
rules = {"callers": [caller("vilicus-core.service", None, [("private.test", 443)], ["push.test", "outside.test"]),
                     caller("vilicus-plugin@gate.service", group % "gate", allow),
                     caller("vilicus-plugin@fork.service", group % "fork", [("allowed.test", 443)])],
         "blocked": [], "household_names": ["home.test"], "nat64_prefixes": [], "budgets": [],
         "documentation_ranges_public": False}
for name, value in (("zone", zone), ("rules", rules), ("test-rules", {**rules, "documentation_ranges_public": True})):
    with open(f"{out}/{name}.json", "w") as file:
        json.dump(value, file)
' $public $public6 $lan $household "$made"
echo "nameserver $lan" >"$made/resolv.conf"
sudo install -m 0644 -t "$opt" "$made"/*
sudo systemd-run --quiet --unit=vilicus-gate-network ip netns exec $net "$opt/python3" $probe network "$opt/zone.json"
sudo systemd-run --quiet --unit=vilicus-gate-host "$opt/python3" $probe host
for port in 53 443 8443; do wait_for "the network" said vilicus-gate-network "^listening $port\$"; done
wait_for "the host" said vilicus-gate-host '^listening 8443$'

# --- AC10: a release build refuses the switch of a test network. AC1: nobody goes out without rules
sockets=/run/vilicus/egress
override $egress "BindReadOnlyPaths=$opt/resolv.conf:/etc/resolv.conf"
core_double() {
  override $core Type=exec Restart=no WatchdogSec=0 ExecStart= "ExecStart=$opt/python3 $probe core $*"
}
sudo systemctl start $egress
unit_holds $egress BindReadOnlyPaths
is "no caller has a socket before the rules" "$(sudo ls $sockets/data)" ""
core_double "$opt/test-rules.json"
sudo systemctl start $core
wait_for "the rules of a test network" said $core '^refused$'
wait_for "the reason" said $egress 'control: rules refused: '
is "no caller has a socket after them" "$(sudo ls $sockets/data)" ""
sudo systemctl stop $core

# --- AC3: the rules, and the private destinations of the Core
core_double "$opt/rules.json" tunnel:vilicus-core:push.test:8443 tunnel:vilicus-core:push.test:443 \
  tunnel:vilicus-core:outside.test:8443 tunnel:vilicus-core:private.test:443
sudo systemctl start $core
unit_holds $core Type Restart WatchdogSec ExecStart
wait_for "the rules" said $core '^configured$'
own_target=tunnel:vilicus-core:private.test:443
wait_for "the probes of the Core" said $core "^$own_target: "
gets $core tunnel:vilicus-core:push.test:8443 "200 reached $lan"
gets $core tunnel:vilicus-core:push.test:443 "403 not on the caller's allowlist"
gets_like $core tunnel:vilicus-core:outside.test:8443 "403 *is outside the named private destination*"
gets_like $core $own_target "403 *is private*"
modes=$(cd / && sudo find $sockets -printf '%m %u %p\n' | sort -k3)
is "the directory and the sockets" "$modes" "755 vilicus-egress $sockets
660 vilicus-egress $sockets/control.sock
710 vilicus-egress $sockets/data
660 vilicus-egress $sockets/data/vilicus-core.sock
660 vilicus-egress $sockets/data/vilicus-plugin@fork.sock
660 vilicus-egress $sockets/data/vilicus-plugin@gate.sock"
# The units of the callers have the group of the proxy: it opens nothing else on the host.
opened=$(cd / && sudo find / \( -path /proc -o -path /sys \) -prune -o -group vilicus-egress -perm /070 -print)
is "what the group of the proxy opens" "$(echo "$opened" | grep -v "^$sockets" || true)" ""
is "no socket of the network waits for anybody" "$(sudo ss -Hltunp | grep -c "pid=$(main_pid $egress)," || true)" 0

# --- AC2 and AC6: the callers. This lookup comes first, so the proxy's is the second.
is "a lookup before the proxy's" "$(python3 $probe dns:$lan:rebinds.test | head -1)" "dns:$lan:rebinds.test: $public"
gate=tunnel:vilicus-plugin@gate
fronted=front:vilicus-plugin@gate:allowed.test:443:hidden.test
probes="$gate:allowed.test:443 $gate:allowed6.test:443 $gate:mixed.test:443 $gate:rebound.test:443"
probes="$probes $gate:rebinds.test:443 $gate:push.test:8443 $gate:unlisted.test:443"
probes="$probes tunnel:vilicus-plugin@fork:allowed.test:443 $fronted"
while read -r name _ port _; do probes="$probes $gate:$name:$port"; done <<<"$refused"
unreachable="tcp:443:$public tcp:443:$public6 tcp:443:$lan tcp:443:$lan6 tcp:8443:127.0.0.1 dns:$lan:allowed.test"
# No shipped instance sees the sockets of the proxy or has its group (D175): these two are given both here.
reach="BindReadOnlyPaths=$sockets/data SupplementaryGroups=vilicus-egress"
# shellcheck disable=SC2086
override $plugin ExecStart= "ExecStart=$opt/python3 $probe $probes $unreachable" RemainAfterExit=yes $reach
unit_holds $plugin ExecStart
sudo systemctl start $plugin
probed $plugin
gets $plugin $gate:allowed.test:443 "200 reached $public"
gets $plugin $gate:allowed6.test:443 "200 reached $public6"
gets_like $plugin $gate:mixed.test:443 "403 *is private*"
gets $plugin $gate:push.test:8443 "403 not on the caller's allowlist"
gets $plugin $gate:unlisted.test:443 "403 not on the caller's allowlist"
gets $plugin tunnel:vilicus-plugin@fork:allowed.test:443 "403 caller identity mismatch"
gets $plugin $fronted "200 closed"
while read -r name _ port reason; do gets_like $plugin "$gate:$name:$port" "403 $reason"; done <<<"$refused"

queries() { journal_of vilicus-gate-network | grep -cE "^query $1 type $2 from 10\\.213\\.0\\.1\$" || true; }
gets $plugin $gate:rebound.test:443 "200 reached $public"
is "the proxy asked for the name once" "$(queries rebound.test 1)" 1
is "and it has rebound since" "$(python3 $probe dns:$lan:rebound.test | head -1)" "dns:$lan:rebound.test: $lan"
gets_like $plugin $gate:rebinds.test:443 "403 *is private*"
is "a refused name reaches no DNS server" "$(queries unlisted.test '[0-9]+')" 0
is "the log names no refused target" "$(journal_of $egress | grep -c 'unlisted\.test' || true)" 0
line="^vilicus egress: $plugin: target="
said $egress "${line}redacted\\(len=17,hash=[0-9a-f]{16}\\) decision=refuse status=403" || failed "no line for the refused target"
said $egress "${line}rebound.test:443 decision=allow addr=$public:443" || failed "no line for the address"
# Those of allowed.test and rebound.test, and not the one that fronts.
is "nothing of a refused ClientHello reaches the host" \
  "$(journal_of vilicus-gate-network | grep -c "^host $public received [1-9]" || true)" 2

# Each refused address has a host that answers in the proxy's own network, so what refused it is the check.
while read -r name address port _; do
  case $name in multicast*) continue ;; esac
  answer=$(python3 $probe "tcp:$port:$address" | head -1)
  case $answer in "tcp:$port:$address: reached "*) echo "ok: control: $answer" ;; *) failed "control: $answer" ;; esac
done <<<"$refused"

# --- AC4: without the proxy, by the profile, and by each of its two lines alone
as_unit() {
  local name=$1
  shift
  sudo systemd-run --quiet --wait --unit="vilicus-gate-$name" --property=User=vilicus-gate-user "$@"
}
as_unit free "$opt/python3" $probe $unreachable
as_unit filtered --property=IPAddressDeny=any "$opt/python3" $probe $unreachable
as_unit families --property=RestrictAddressFamilies=AF_UNIX "$opt/python3" $probe $unreachable
ai=vilicus-ai@gate.service
override $ai ExecStart= "ExecStart=$opt/python3 $probe $unreachable $gate:allowed.test:443" RemainAfterExit=yes
sudo systemctl start $ai
probed $ai
gets $ai $gate:allowed.test:443 "no (ENOENT)"
for one in $unreachable; do
  case $one in
    dns:*) gets vilicus-gate-free "$one" $public ;;
    *) gets_like vilicus-gate-free "$one" "reached *" ;;
  esac
  for unit in vilicus-gate-filtered vilicus-gate-families $plugin $ai; do gets_like $unit "$one" "no (*"; done
done

# --- AC10: a process of no unit of the rules. Its user cannot connect, so it keeps no socket waiting
as_unit stranger "$opt/python3" $probe $gate:allowed.test:443
gets vilicus-gate-stranger $gate:allowed.test:443 "no (EACCES)"
knock() { sudo setpriv --reuid=vilicus-gate-user --regid="$1" --clear-groups perl -e "$client" $sockets/control.sock x; }
is "a user of the host on the control socket" "$(knock nogroup)" "Permission denied"
# With the group, it is the unit that counts.
as_unit intruder --property=SupplementaryGroups=vilicus-egress "$opt/python3" $probe $gate:allowed.test:443
gets vilicus-gate-intruder $gate:allowed.test:443 "403 caller identity mismatch"
is "the same on the control socket" "$(knock vilicus-egress)" ""
wait_for "no refusal on the control socket" said $egress '^vilicus egress: control: refused, not the Core: '

# --- A tunnel ends with the process that opened it, and the sockets of the callers with the Core
fork=vilicus-plugin@fork.service
left=leave:vilicus-plugin@fork:allowed.test:443
# shellcheck disable=SC2086
override $fork KillMode=process ExecStart= "ExecStart=$opt/python3 $probe $left" $reach
sudo systemctl start $fork
wait_for "the child sees the end" said $fork "^$left: the child saw the end\$"
echo "ok: a tunnel ends with the process that opened it"
sudo systemctl stop $core
no_socket() { test -z "$(sudo ls $sockets/data)"; }
wait_for "nobody goes out without the Core" no_socket
echo "ok: the rules end with the Core's connection"

# --- What the unit of the proxy itself reaches, whatever the proxy would do
closed="tcp:8443:127.0.0.1 tcp:8443:::1 tcp:443:169.254.213.2"
override $egress Type=exec Restart=no ExecStart= "ExecStart=$opt/python3 $probe tcp:443:$public tcp:443:$lan $closed"
unit_holds $egress Type Restart ExecStart
sudo systemctl restart $egress
probed $egress
gets $egress tcp:443:$public "reached $public"
gets $egress tcp:443:$lan "reached $lan"
for one in $closed; do gets_like $egress $one "no (*"; done
