# Stories 7.1 and 7.5 on the shipped units: where the Gateway listens, whom it takes, and with which certificate. The
# hosts it is reached from are network namespaces, each at the end of a cable of its own.
. "$(dirname "$0")/common.sh"

work=$(mktemp -d)
sockets="vilicus-gateway.socket vilicus-gateway-content.socket vilicus-gateway-setup.socket"
operator=/etc/systemd/system
# What Story 8.3 has the Core make once the setup ended.
setup_ended=/var/lib/vilicus/setup-ended
cleanup() {
  local name
  reset_units
  for name in home public overlay; do sudo ip netns delete "gate-$name" 2>/dev/null || true; done
  for name in gate-home gate-public tailscale0 gate-lone; do sudo ip link delete "$name" 2>/dev/null || true; done
  sudo systemctl unmask --quiet vilicus-gateway-setup.socket vilicus-gateway-directory.service
  sudo rm -rf "$work" "$setup_ended" "$operator"/vilicus-gateway*.d "$operator/vilicus-gateway-overlay.socket" \
    "$operator/vilicus-gateway-overlay-content.socket" "$operator"/vilicus.target.wants/vilicus-gateway-overlay*.socket \
    /etc/credstore/vilicus.tls-certificate /etc/credstore/vilicus.tls-key
  sudo systemctl daemon-reload
}
trap cleanup EXIT

# A host `name` with `theirs`, on a cable whose end here is the interface `link` with `ours`.
neighbour() {
  local name=gate-$1 link=$2 ours=$3 theirs=$4
  sudo ip netns add "$name"
  cable "$@"
}
cable() {
  local name=gate-$1 link=$2 ours=$3 theirs=$4
  sudo ip link add "$link" type veth peer name far netns "$name"
  sudo ip address add "$ours" dev "$link"
  sudo ip link set "$link" up
  sudo ip -n "$name" address add "$theirs" dev far
  sudo ip -n "$name" link set far up
  sudo ip -n "$name" route add default dev far
}
neighbour home gate-home 10.77.0.1/24 10.77.0.2/24
neighbour public gate-public 192.0.2.1/24 192.0.2.77/24
neighbour overlay tailscale0 100.64.0.7/24 100.64.0.8/24
# A unique local address, and one of the shared space that no overlay unit names.
sudo ip link add gate-lone type dummy
sudo ip address add fd00:77::1/64 dev gate-lone nodad
sudo ip address add 100.64.9.1/32 dev gate-lone
sudo ip link set gate-lone up

# The status of a request for the state of the instance, from the host `1` to `2`, with more options of curl.
ask_from() {
  local from=$1 url=$2/api/v1/instance
  shift 2
  sudo ip netns exec "gate-$from" curl -s --max-time 4 -o "$work/body" -w '%{http_code}' "$@" "$url" || true
}
here() { curl -s --max-time 4 -o "$work/body" -w '%{http_code}' "${@:2}" "$1/api/v1/instance" || true; }
listens() { sudo ss -Hltn "sport = :$1" | awk '{ print $4 }' | sort | xargs; }
# The private addresses of the host as iproute2 has them, link-local IPv6 and the temporary ones left out.
private() {
  ip -j address show | python3 -c '
import ipaddress, json, sys
kept = [ipaddress.ip_network(n) for n in "127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 ::1/128 fc00::/7".split()]
for link in json.load(sys.stdin):
    for info in link["addr_info"]:
        address = ipaddress.ip_address(info["local"])
        if not info.get("temporary") and any(address in n for n in kept if n.version == address.version):
            print(f"[{address}]:'"$1"'" if address.version == 6 else f"{address}:'"$1"'")' | sort | xargs
}

# --- AC3 and AC8: the addresses
sudo systemctl start vilicus.target
wait_for "the Gateway is ready" said vilicus-gateway "ready, with no instance certificate"
for port in 443 8443 8444; do is "port $port is on every private address and no other" "$(listens $port)" "$(private $port)"; done
private 443 | grep -q "10.77.0.1:443" || failed "the gate has no private address"
private 443 | grep -qF "[fd00:77::1]:443" || failed "the gate has no unique local address"
is "systemd found no cycle" "$(sudo journalctl --no-pager -o cat --since "$begun" -t systemd | grep -c 'ordering cycle' || true)" 0
# shellcheck disable=SC2086
python3 "$files/ci/check_units.py" --loaded $sockets vilicus-gateway.service vilicus-gateway-addresses.service \
  vilicus-gateway-directory.service || failed "the profile"
# Root's, as that of an instance (D175): the Core puts its socket there, and nothing in the place of the directory.
own=$peers/vilicus-gateway.service
is "the directory of the Core's socket" "$(cd / && sudo stat -c '%a %U %G' $peers $own $own/core.sock | xargs)" \
  "710 root vilicus-core 775 root vilicus-core 666 vilicus-core vilicus-core"

# --- AC4 and AC6: an instance that is not set up
fingerprint_of() { openssl x509 -noout -fingerprint -sha256 | cut -d= -f2; }
served() { openssl s_client -connect "$1" -showcerts </dev/null 2>/dev/null | openssl x509; }
# The Gateway is ready before the Core gave it the temporary certificate.
serves() { served "$1" >/dev/null 2>&1; }
wait_for "the setup has its certificate" serves 10.77.0.1:8444
served 10.77.0.1:8444 >"$work/temporary.pem"
fingerprint=$(fingerprint_of <"$work/temporary.pem")
test -n "$fingerprint" || failed "no temporary certificate"
said $core "$fingerprint" || failed "the Core did not print $fingerprint"
echo "ok: the Core printed the fingerprint of the temporary certificate"
# Each of the two alone, started again: the directory stays, and the Core has its socket there.
directory=$(sudo stat -c %i $own)
sudo systemctl restart $core
answers() { test "$(here https://127.0.0.1:8444 -k)" = 200; }
wait_for "the Gateway finds the Core that was started again" answers
sudo systemctl restart vilicus-gateway
wait_for "and is itself started again" answers
is "in the same directory" "$(sudo stat -c %i $own)" "$directory"
wait_for "the setup has its certificate" serves 10.77.0.1:8444
served 10.77.0.1:8444 >"$work/temporary.pem"
names=$(openssl x509 -noout -ext subjectAltName <"$work/temporary.pem" | tail -n +2 | tr -d ' ' | tr ',' '\n')
is "its names are addresses" "$(echo "$names" | grep -vc '^IPAddress:' || true)" 0
is "one for each" "$(echo "$names" | wc -l)" "$(private 8444 | wc -w)"
for address in 127.0.0.1 10.77.0.1 '[::1]' '[fd00:77::1]'; do
  is "curl trusts it for $address" "$(here "https://$address:8444" --cacert "$work/temporary.pem")" 200
done
is "and gets the state of the instance" "$(cat "$work/body")" '{"bootstrap_complete":false}'
is "a private peer reaches the setup" "$(ask_from home https://10.77.0.1:8444 --cacert "$work/temporary.pem")" 200
is "443 has no certificate to serve" "$(here https://10.77.0.1 -k)" 000
is "nor has 8443" "$(here https://10.77.0.1:8443 -k)" 000
is "a public peer does not reach the setup" "$(ask_from public https://10.77.0.1:8444 -k)" 000
# The page of the client at `1`, asked as a browser does; its policy and the files it names are left in $work.
page_at() {
  curl -s --max-time 4 -H 'Accept: text/html' -D "$work/head" -o "$work/page" -w '%{http_code}' "${@:2}" "$1/" || true
}
policy_has() { grep -i '^content-security-policy:' "$work/head" | grep -qF "$1"; }
is "the setup serves the client" "$(page_at https://10.77.0.1:8444 --cacert "$work/temporary.pem")" 200
policy_has "trusted-types lit-html" || failed "the client has no policy"
policy_has "frame-src 'none'" || failed "the setup lets the client show a frame"
policy_has "script-src 'self';" || failed "scripts come from more than the origin of the client"
for file in $(grep -o '"/assets/[^"]*"' "$work/page" | tr -d '"'); do
  is "it has $file" "$(curl -s -o "$work/file" -w '%{http_code}' --cacert "$work/temporary.pem" "https://10.77.0.1:8444$file")" 200
done
# How often the last answer to page_at holds a browser to HTTPS, and for how long.
https_alone() { grep -i '^strict-transport-security:' "$work/head" | tr -d '\r' | cut -d' ' -f2- | xargs; }
is "the setup holds no browser to HTTPS" "$(https_alone)" ""
is "a request that names no host is refused" "$(here https://127.0.0.1:8444 --cacert "$work/temporary.pem" -H Host:)" 400
# Story 7.6, AC10: as a page of another site asks, whose name was made to lead here. The instance is not made in this
# gate, so the Core has no name to read, and the Gateway says that it cannot tell.
is "a request for a name is refused" "$(here https://127.0.0.1:8444 --cacert "$work/temporary.pem" -H 'Host: rebound.example')" 503
is "and one for another address" "$(here https://127.0.0.1:8444 --cacert "$work/temporary.pem" -H 'Host: 10.77.0.1:8444')" 503
is "nobody is logged in" "$(curl -s --max-time 4 -o "$work/body" -w '%{http_code}' --cacert "$work/temporary.pem" https://127.0.0.1:8444/api/v1/session)" 403
hidden_key() { sudo journalctl --no-pager -o cat --since "$begun" -u 'vilicus-*' | grep -c 'PRIVATE KEY' || true; }
is "no key in the journal" "$(hidden_key)" 0

# --- A neighbour on the network of another interface that took a private address, and what keeps it out
take_private_address() {
  sudo ip -n gate-public address add 10.9.9.9/32 dev far
  sudo ip route add 10.9.9.9/32 dev gate-public
}
take_private_address
from_there() { ask_from public https://10.77.0.1:8444 --cacert "$work/temporary.pem" --interface 10.9.9.9; }
is "the source address alone says who is private" "$(from_there)" 200
for socket in $sockets; do
  sudo mkdir -p "$operator/$socket.d"
  printf '%s\n' '[Socket]' 'RestrictNetworkInterfaces=lo gate-home' | sudo tee "$operator/$socket.d/interfaces.conf" >/dev/null
done
sudo systemctl daemon-reload
sudo systemctl restart vilicus.target
wait_for "the Gateway is ready" systemctl is-active --quiet vilicus-gateway
wait_for "the setup has its certificate" serves 10.77.0.1:8444
served 10.77.0.1:8444 >"$work/temporary.pem"
is "an interface the operator did not name reaches nothing" "$(from_there)" 000
is "and one they named does" "$(ask_from home https://10.77.0.1:8444 --cacert "$work/temporary.pem")" 200
is "nor does the loopback fail" "$(here https://127.0.0.1:8444 -k)" 200
# As the link of a provider that dials again: the rule holds the interfaces by their numbers, and this one is new.
sudo ip link delete gate-public
cable public gate-public 192.0.2.1/24 192.0.2.77/24
take_private_address
is "nor does it once it was made anew" "$(from_there)" 000
for socket in $sockets; do sudo rm -r "$operator/$socket.d"; done
sudo systemctl daemon-reload
sudo systemctl restart vilicus.target
wait_for "the setup has its certificate" serves 10.77.0.1:8444
served 10.77.0.1:8444 >"$work/temporary.pem"
is "and it was the rule that kept it out" "$(from_there)" 200
sudo ip route delete 10.9.9.9/32 dev gate-public

# --- AC6: once the Core said for good that the setup ended, the port stays closed at each start
sudo touch "$setup_ended"
sudo systemctl daemon-reload
sudo systemctl restart vilicus.target
wait_for "the Gateway is ready" systemctl is-active --quiet vilicus-gateway
is "no port for a setup that ended" "$(listens 8444) $(systemctl is-active vilicus-gateway-setup.socket || true)" " inactive"
sudo systemctl restart vilicus-gateway
is "nor once the Gateway is started again" "$(listens 8444)" ""
sudo rm "$setup_ended"
sudo systemctl restart vilicus.target
wait_for "the Gateway is ready" systemctl is-active --quiet vilicus-gateway

# --- AC1 and AC2: the certificate of the operator
certificate() {
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=$1" \
    -addext "subjectAltName=IP:10.77.0.1,IP:127.0.0.1,IP:100.64.0.7,IP:192.0.2.1" -keyout "$work/$1.key" -out "$work/$1.pem" 2>/dev/null
}
install_certificate() {
  sudo install -d -m 0700 /etc/credstore
  sudo install -m 0600 "$work/$1.pem" /etc/credstore/vilicus.tls-certificate
  sudo install -m 0600 "$work/$2.key" /etc/credstore/vilicus.tls-key
}
certificate first
certificate second
install_certificate first first
sudo systemctl reload-or-restart vilicus-gateway
is "the certificate of the instance is served" "$(ask_from home https://10.77.0.1 --cacert "$work/first.pem")" 200
page_at https://10.77.0.1 --cacert "$work/first.pem" >/dev/null
is "and holds a browser to HTTPS" "$(https_alone)" "max-age=31536000"
is "and not on the port of the setup" "$(here https://10.77.0.1:8444 --cacert "$work/first.pem")" 000
install_certificate second second
is "not before the hook of the renewal" "$(here https://10.77.0.1 --cacert "$work/first.pem")" 200
sudo systemctl reload-or-restart vilicus-gateway
is "the renewed one is served after it" "$(here https://10.77.0.1 --cacert "$work/second.pem")" 200
is "and the former is not" "$(here https://10.77.0.1 --cacert "$work/first.pem")" 000
install_certificate first second
if sudo systemctl reload-or-restart vilicus-gateway 2>/dev/null; then failed "a key of another certificate is taken"; fi
wait_for "the reason is told" said vilicus-gateway "not started: the credentials .* are refused"
echo "ok: the hook of a renewal that went wrong fails"
install_certificate second second
sudo systemctl restart vilicus-gateway
is "and the next one is served" "$(here https://10.77.0.1 --cacert "$work/second.pem")" 200

# --- Story 7.5: external content on an origin of its own, of which this version has none to give
instance_name=vilicus.example.org
record=/external-content/017f22e2-79b0-7cc3-98c4-dc0c0c07398f
# The status of what a browser that knows the instance by its name gets at the port `1` for the path `2`.
named() {
  curl -s --max-time 4 -k -D "$work/head" -o "$work/body" -w '%{http_code}' \
    --resolve "$instance_name:$1:10.77.0.1" "https://$instance_name:$1$2" || true
}
is "the content origin has none before the instance has its name" "$(named 8443 $record)" 503
policy_has "frame-ancestors 'none'" || failed "content has no policy, or one for others"
policy_has "sandbox" || failed "content is in no sandbox"
if grep -qi '^set-cookie' "$work/head"; then failed "the content origin sets a cookie"; fi
is "the API is not there" "$(named 8443 /api/v1/instance)" 503
is "nor is the client" "$(named 8443 /)" 503
is "nor is there content by an address" "$(here https://10.77.0.1:8443 -k)" 400
is "and none of it where the client is" "$(named 443 $record)" 503
grep -q gateway.core_unavailable "$work/body" || failed "it is not the API that answered"
is "nor at the setup" "$(named 8444 $record)" 503
grep -q gateway.core_unavailable "$work/body" || failed "it is not the API that answered"
is "a private peer reaches it" "$(ask_from home https://10.77.0.1:8443 -k)" 400
is "the kernel refuses a public one" "$(ask_from public https://10.77.0.1:8443 -k)" 000
# Another program may have the port: the client is there all the same.
sudo systemctl stop vilicus-gateway-content.socket vilicus-gateway.service
override vilicus-gateway-content.socket ListenStream= ListenStream=127.0.0.1:22 FreeBind=no
sudo systemctl restart vilicus-gateway.service || failed "the Gateway does not run without the port of external content"
is "its port is taken" "$(systemctl is-active vilicus-gateway-content.socket || true)" failed
is "and the client is served" "$(here https://10.77.0.1 --cacert "$work/second.pem")" 200
sudo rm -r "$overrides/vilicus-gateway-content.socket.d"
sudo systemctl daemon-reload
sudo systemctl reset-failed vilicus-gateway-content.socket
sudo systemctl restart vilicus.target
wait_for "the Gateway is ready" systemctl is-active --quiet vilicus-gateway

# --- Without the directory of the Core's socket: nobody is served, and everybody is told
state_of() { ask_from home https://10.77.0.1 --cacert "$work/second.pem"; }
unavailable() { test "$(state_of)" = 503; }
served_again() { test "$(state_of)" = 200; }
no_socket() { journal_of $core | grep -c "the Gateway has no socket, and nobody is served over the network: .*restart vilicus.target" || true; }
without_directory() {
  local what=$1 before
  before=$(no_socket)
  sudo systemctl restart vilicus.target
  wait_for "$what: the Gateway answers" unavailable
  is "$what: the Core is said to be unavailable" "$(grep -o 'gateway\.core_unavailable' "$work/body" | sort -u)" gateway.core_unavailable
  is "$what: the Core and the Gateway run" "$(systemctl is-active $core vilicus-gateway.service | xargs)" "active active"
  is "$what: the Core says why, once" "$(no_socket)" $((before + 1))
  is "$what: there is no directory" "$(sudo test -e $own && echo there || true)" ""
}
recovers() {
  sudo systemctl daemon-reload
  sudo systemctl restart vilicus.target
  wait_for "$1: the Gateway has the Core again" served_again
  echo "ok: $1: both recover with the target"
}
sudo systemctl mask --quiet --now vilicus-gateway-directory.service
without_directory "a directory unit that is masked"
sudo systemctl unmask --quiet vilicus-gateway-directory.service
recovers "a directory unit that is masked"
override vilicus-gateway-directory.service ExecStart= ExecStart=/usr/bin/false
without_directory "a directory unit that fails"
is "it failed" "$(systemctl is-failed vilicus-gateway-directory.service || true)" failed
sudo rm -r "$overrides/vilicus-gateway-directory.service.d"
recovers "a directory unit that fails"

# OpenSSL names a hybrid group, and tells a classical one by the key of the peer, a NIST curve by its X9.62 name.
group() {
  openssl s_client -connect 10.77.0.1:443 "$@" </dev/null 2>/dev/null \
    | sed -nE 's/^Negotiated TLS1.3 group: //p; s/^Peer Temp Key: (ECDH, )?([^,]+),.*/\2/p' | sed 's/prime256v1/secp256r1/'
}
is "a client of OpenSSL gets the hybrid group" "$(group)" X25519MLKEM768
for one in X25519 secp256r1; do is "one that has $one alone connects" "$(group -groups $one)" $one; done
is "one that has it beside others gets the group of its share" "$(group -groups X25519:secp256r1:secp384r1)" X25519
# What a client with these options of OpenSSL is refused with: an alert of the Gateway, not a connection that broke.
is_refused() {
  local what=$1 alert=$2
  shift 2
  if openssl s_client -connect 10.77.0.1:443 "$@" </dev/null >"$work/refused" 2>&1; then failed "$what is accepted"; fi
  grep -q "alert $alert" "$work/refused" || failed "$what is refused otherwise: $(cat "$work/refused")"
  echo "ok: $what is refused"
}
is_refused "a client that has secp384r1 alone" "handshake failure" -groups secp384r1
is_refused "TLS 1.2" "protocol version" -tls1_2

# --- AC4: a public peer, refused by the kernel, and by the Gateway where the kernel would let it in
is "the kernel refuses a public peer" "$(ask_from public https://10.77.0.1 -k)" 000
if said vilicus-gateway "refused a connection from 192.0.2.77"; then failed "the Gateway saw a peer the kernel should refuse"; fi
sudo mkdir -p "$operator/vilicus-gateway.socket.d"
printf '%s\n' '[Socket]' ListenStream= ListenStream=0.0.0.0:443 IPAddressDeny= IPAddressAllow= \
  | sudo tee "$operator/vilicus-gateway.socket.d/addresses.conf" >/dev/null
sudo systemctl daemon-reload
sudo systemctl restart vilicus.target
wait_for "the Gateway is ready" systemctl is-active --quiet vilicus-gateway
is "the file of the operator takes the place of the generated one" "$(listens 443)" "0.0.0.0:443"
is "a private peer is served there" "$(ask_from home https://10.77.0.1 --cacert "$work/second.pem")" 200
is "the Gateway refuses a public peer before the bootstrap" "$(ask_from public https://192.0.2.1 -k)" 000
said vilicus-gateway "https: refused a connection from 192.0.2.77" || failed "it was not the Gateway"
# It tells one of them every ten seconds.
sleep 10
is "and one of the shared address space" "$(ask_from overlay https://100.64.0.7 -k)" 000
said vilicus-gateway "https: refused a connection from 100.64.0.8" || failed "it was not the Gateway"
sudo rm -r "$operator/vilicus-gateway.socket.d"

# --- AC7: the interface of an overlay network, named by the operator
sudo systemctl daemon-reload
sudo systemctl restart vilicus.target
wait_for "the Gateway is ready" systemctl is-active --quiet vilicus-gateway
is "an overlay is not served by default" "$(listens 443 | grep -c '100\.64\.' || true) $(ask_from overlay https://100.64.0.7 -k)" "0 000"
sudo install -m 0644 "$here/vilicus-gateway-overlay.socket" "$here/vilicus-gateway-overlay-content.socket" "$operator/"
sudo systemctl daemon-reload
sudo systemctl enable --quiet vilicus-gateway-overlay.socket vilicus-gateway-overlay-content.socket
sudo systemctl restart vilicus.target
wait_for "the Gateway is ready" systemctl is-active --quiet vilicus-gateway
is "its socket is bound to the interface" "$(sudo ss -Hltn 'sport = :443' | awk '{ print $4 }' | grep -F 100.64.)" "100.64.0.7%tailscale0:443"
is "a peer of the overlay is served" "$(ask_from overlay https://100.64.0.7 --cacert "$work/second.pem")" 200
is "and reaches the content origin" "$(ask_from overlay https://100.64.0.7:8443 -k)" 400
is "nobody else has that address, through another interface" "$(ask_from home https://100.64.0.7 -k)" 000
is "and that peer is served nowhere else" "$(ask_from overlay https://10.77.0.1 -k)" 000
sudo systemctl disable --quiet --now vilicus-gateway-overlay.socket vilicus-gateway-overlay-content.socket

# --- AC2: behind a reverse proxy, as packaging/README.md says it
sudo mkdir -p "$operator/vilicus-gateway.socket.d"
printf '%s\n' '[Socket]' ListenStream= ListenStream=127.0.0.1:8080 FileDescriptorName=proxy IPAddressAllow= IPAddressAllow=localhost \
  | sudo tee "$operator/vilicus-gateway.socket.d/addresses.conf" >/dev/null
sudo mkdir -p "$operator/vilicus-gateway-content.socket.d"
printf '%s\n' '[Socket]' ListenStream= ListenStream=127.0.0.1:8081 FileDescriptorName=proxy-content IPAddressAllow= IPAddressAllow=localhost \
  | sudo tee "$operator/vilicus-gateway-content.socket.d/addresses.conf" >/dev/null
sudo systemctl daemon-reload
sudo systemctl restart vilicus.target
wait_for "the Gateway is ready" systemctl is-active --quiet vilicus-gateway
is "the proxy is served in plain HTTP" "$(here http://127.0.0.1:8080)" 200
page_at http://127.0.0.1:8080 >/dev/null
is "whose answers hold a browser to HTTPS" "$(https_alone)" "max-age=31536000"
is "with no certificate" "$(here https://127.0.0.1:8080 -k) $(listens 443) $(listens 8443)" "000  "
is "but not for a name the instance has not" "$(here http://127.0.0.1:8080 -H 'Host: rebound.example')" 503
through() { curl -s --max-time 4 -o "$work/body" -w '%{http_code}' -H "Host: $1" "http://127.0.0.1:$2$record" || true; }
is "content is asked for with the port of its origin" "$(through $instance_name:8443 8081)" 503
is "a proxy that drops the port is told" "$(through $instance_name 8081)" 400
is "and one that mixes the two origins" "$(through $instance_name:8443 8080)" 400
is "and nobody else is" "$(ask_from home http://10.77.0.1:8080)" 000
no_setup() {
  is "$1" "$(listens 8444) $(here https://127.0.0.1:8444 -k) $(ask_from home https://10.77.0.1:8444 -k)" " 000 000"
}
wait_for "the setup listener is closed" said vilicus-gateway "the setup listener on 10.77.0.1:8444 is closed"
no_setup "nor is a certificate of the setup"
sudo systemctl mask --quiet --now vilicus-gateway-setup.socket
sudo systemctl restart vilicus.target
wait_for "the Gateway is ready" systemctl is-active --quiet vilicus-gateway
no_setup "nor with its socket masked, as the README has it"
is "and the proxy is still served" "$(here http://127.0.0.1:8080)" 200
printf '%s\n' '[Socket]' ListenStream= ListenStream=10.77.0.1:8080 FileDescriptorName=proxy \
  | sudo tee "$operator/vilicus-gateway.socket.d/addresses.conf" >/dev/null
sudo systemctl daemon-reload
sudo systemctl restart vilicus.target
wait_for "a proxy socket off the loopback is refused" said vilicus-gateway "not started: the proxy socket listens on 10.77.0.1:8080"
echo "ok: a proxy socket off the loopback is refused"
