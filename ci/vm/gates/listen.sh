# Story 11.2 on an installed instance: root says where Vilicus listens. The hosts it is reached from are network
# namespaces, each at the end of a cable of its own; `tailscale0` is the interface of an overlay network.
. "$(dirname "$0")/common.sh"
. "$here/instance.sh"

work=$(mktemp -d)
gateway=vilicus-gateway.service
operator=/etc/systemd/system
port_taker=vilicus-gate-port
cleanup() {
  local name
  sudo systemctl stop $port_taker 2>/dev/null || true
  reset_units
  for name in home public overlay; do sudo ip netns delete "gate-$name" 2>/dev/null || true; done
  for name in gate-home gate-public tailscale0; do sudo ip link delete "$name" 2>/dev/null || true; done
  sudo rm -rf "$work" "$operator"/vilicus-gateway* /etc/credstore/vilicus.tls-certificate /etc/credstore/vilicus.tls-key
  sudo systemctl daemon-reload
}
trap cleanup EXIT

# The host `name` with `theirs`, on a cable whose end here is the interface `link` with `ours`.
cable() {
  local name=gate-$1 link=$2 ours=$3 theirs=$4
  sudo ip link add "$link" type veth peer name far netns "$name"
  sudo ip address add "$ours" dev "$link"
  sudo ip link set "$link" up
  sudo ip -n "$name" address add "$theirs" dev far
  sudo ip -n "$name" link set far up
  sudo ip -n "$name" route add default dev far
}
for name in home public overlay; do sudo ip netns add "gate-$name"; done
cable home gate-home 10.77.0.1/24 10.77.0.2/24
cable public gate-public 192.0.2.1/24 192.0.2.77/24
overlay_is_up() { cable overlay tailscale0 100.64.0.7/24 100.64.0.8/24; }
overlay_is_up

listens() { sudo ss -Hltn "sport = :$1" | awk '{ print $4 }' | sort | xargs; }
# Whether the host `1` has an answer from `2`: TLS and HTTP, whatever they say.
reaches() {
  local status
  status=$(sudo ip netns exec "gate-$1" curl -sk --max-time 4 -o /dev/null -w '%{http_code}' "https://$2/api/v1/instance" || true)
  test "$status" = 000 && echo no || echo yes
}
# Root's command, without a terminal: `root_runs NAME STATUS ARGUMENT...` leaves what it showed in `shown`.
root_runs() {
  local what=$1 wanted=$2 status=0
  shift 2
  shown=$(sudo /usr/bin/vilicus "$@" </dev/null 2>&1) || status=$?
  echo "$shown"
  is "$what" "$status" "$wanted"
}
shows() { echo "$shown" | grep -qF -- "$1" || failed "it does not show '$1'"; echo "ok: it shows '$1'"; }
# What root wrote, by its paths and what it holds.
written() { sudo find $operator -name 'vilicus-gateway*' -type f -exec sha256sum {} + | sort -k 2; }

at_a_terminal "an instance" 0 "${to_zone[@]}" send 'Europe/Paris\n' expect "The instance is made" $create
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 60 -subj "/CN=home.example.org" \
  -addext "subjectAltName=DNS:home.example.org" -keyout "$work/key" -out "$work/chain" 2>/dev/null
sudo install -D -m u=rw,go= "$work/chain" /etc/credstore/vilicus.tls-certificate
sudo install -D -m u=rw,go= "$work/key" /etc/credstore/vilicus.tls-key
sudo systemctl start vilicus.target
wait_for "the Gateway is ready" systemctl is-active --quiet $gateway
by_default=$(listens 443)
case " $by_default " in *" 10.77.0.1:443 "*) ;; *) failed "by default it listens on $by_default" ;; esac
running=$(main_pid $core)

# --- Who may, and what is not understood
status=0
said=$(sudo -u nobody /usr/bin/vilicus instance listen 127.0.0.1 2>&1) || status=$?
is "a user of the host may not" "$status" 4
echo "$said" | grep -q "only root" || failed "they are not told why: $said"
root_runs "without an address it does nothing" 2 instance listen
is "nothing was written" "$(written)" ""

# --- AC1: private addresses
root_runs "root names private addresses" 0 instance listen 127.0.0.1 10.77.0.1
is "the client is there" "$(listens 443)" "10.77.0.1:443 127.0.0.1:443"
is "and external content" "$(listens 8443)" "10.77.0.1:8443 127.0.0.1:8443"
is "and the setup" "$(listens 8444)" "10.77.0.1:8444 127.0.0.1:8444"
is "a neighbour is served" "$(reaches home 10.77.0.1)" yes
is "the Core ran on" "$(main_pid $core)" "$running"
unit_holds $gateway
sudo systemctl restart vilicus.target
wait_for "the Gateway is ready" systemctl is-active --quiet $gateway
is "a restart leaves it so" "$(listens 443)" "10.77.0.1:443 127.0.0.1:443"
running=$(main_pid $core)

# --- AC2: a public address
before=$(written)
root_runs "a public address is refused" 1 instance listen 127.0.0.1 192.0.2.1
shows "--acknowledge-public-exposure"
is "nothing was written" "$(written)" "$before"
is "nor is it listened on" "$(listens 443)" "10.77.0.1:443 127.0.0.1:443"
root_runs "it is taken once it is acknowledged" 0 instance listen 127.0.0.1 192.0.2.1 --acknowledge-public-exposure
shows "THE INTERNET MAY REACH VILICUS NOW"
is "it is listened on" "$(listens 443)" "127.0.0.1:443 192.0.2.1:443"
is "but not for the setup" "$(listens 8444)" "127.0.0.1:8444"
is "without an administrator a public client is refused" "$(reaches public 192.0.2.1)" no
said vilicus-gateway "https: refused a connection from 192.0.2.77" || failed "it was not the Gateway"
status_at_a_terminal "vilicus status" 0
echo "$shown" | grep -q "192.0.2.1:443" || failed "it does not say where Vilicus listens"
echo "$shown" | grep -q "the internet may reach Vilicus there" || failed "it does not say that it is public"

# --- What was written is not what is open
drop_in=$operator/vilicus-gateway.socket.d/addresses.conf
by_the_command=$(sudo cat $drop_in)
sudo sed -i 's/192\.0\.2\.1:/10.77.0.1:/' $drop_in
sudo systemctl daemon-reload
is "systemd says what is written" "$(systemctl show --property=Listen --value vilicus-gateway.socket | xargs)" \
  "127.0.0.1:443 (Stream) 10.77.0.1:443 (Stream)"
is "and the public address is open" "$(listens 443)" "127.0.0.1:443 192.0.2.1:443"
status_at_a_terminal "vilicus status, after a file was changed by hand" 5
echo "$shown" | grep -q "is not what it does" || failed "it does not say that they differ"
echo "$shown" | grep -q "192.0.2.1:443" || failed "it does not say what is open"
echo "$shown" | grep -q "the internet may reach Vilicus there" || failed "it says nothing of the internet"
echo "$by_the_command" | sudo tee $drop_in >/dev/null
sudo systemctl daemon-reload
status_at_a_terminal "vilicus status, once it is as it was" 0
# As a command leaves it that was killed on its way.
echo begun | sudo tee /run/vilicus-listen.lock >/dev/null
status_at_a_terminal "vilicus status, after a change was cut short" 5
echo "$shown" | grep -q "cut short" || failed "it does not say so"
printf '[Socket]\nListenStream=192.0.2.1:443\n' | sudo tee $operator/vilicus-gateway.socket.d/override.conf >/dev/null
# systemd was not told of it, and the command does not put it in force.
is "systemd did not read it" "$(systemctl show --property=NeedDaemonReload --value vilicus-gateway.socket)" yes
before=$(listens 443)
root_runs "a file of the operator that opens something is not passed over" 1 instance listen 10.77.0.1
shows "$operator/vilicus-gateway.socket.d/override.conf"
is "it opened nothing" "$(listens 443)" "$before"
sudo rm $operator/vilicus-gateway.socket.d/override.conf
# A socket of the operator that nothing of the sockets of Vilicus tells of.
printf '[Socket]\nService=%s\nFileDescriptorName=https\nListenStream=192.0.2.1:9443\n' $gateway \
  | sudo tee $overrides/vilicus-gate-extra.socket >/dev/null
sudo systemctl daemon-reload
sudo systemctl stop $gateway
sudo systemctl start vilicus-gateway.socket vilicus-gate-extra.socket
sudo systemctl start $gateway
root_runs "what is open beside it is told" 1 instance listen 10.77.0.1 127.0.0.1
shows "VILICUS DOES NOT LISTEN AS YOU SAID"
shows "192.0.2.1:9443"
shows "THE INTERNET MAY REACH VILICUS NOW"
said $core "It is not as they asked. Since .* it listens on a public address" || failed "the adults were told otherwise"
sudo systemctl stop vilicus-gate-extra.socket
sudo rm $overrides/vilicus-gate-extra.socket
root_runs "private addresses again" 0 instance listen 10.77.0.1 127.0.0.1
said $core "Since .* it listens on private addresses alone" || failed "the adults were not told"
status_at_a_terminal "vilicus status, after the next change" 0

# --- AC5: the interface of an overlay network
before=$(written)
root_runs "its address alone is not private" 1 instance listen 10.77.0.1 100.64.0.7
root_runs "an interface alone says nothing of the rest" 1 instance listen tailscale0
shows "--private-addresses <interface>"
root_runs "two interfaces are too many" 1 instance listen 10.77.0.1 tailscale0 gate-home
root_runs "one that is not there is refused" 1 instance listen 10.77.0.1 tailscale1
is "nothing was written" "$(written)" "$before"
root_runs "root names the interface" 0 instance listen 10.77.0.1 tailscale0
bound() { sudo ss -Hltn "sport = :$1" | awk '{ print $4 }' | grep -F 100.64. | xargs; }
is "its socket is bound to the interface" "$(bound 443) $(bound 8443)" "100.64.0.7%tailscale0:443 100.64.0.7%tailscale0:8443"
is "a peer of the overlay is served" "$(reaches overlay 100.64.0.7)" yes
is "and reaches the port of external content" "$(reaches overlay 100.64.0.7:8443)" yes
is "nobody else has that address, through another interface" "$(reaches home 100.64.0.7)" no
is "and that peer is served nowhere else" "$(reaches overlay 10.77.0.1)" no
sudo systemctl restart vilicus.target
wait_for "the Gateway is ready" systemctl is-active --quiet $gateway
is "a restart leaves it so" "$(bound 443)" "100.64.0.7%tailscale0:443"
running=$(main_pid $core)
# As an overlay network that is started again makes its interface anew.
sudo ip link delete tailscale0
# The Gateway still has the one it was handed, bound to an interface that is no more.
gone() { ! systemctl is-active --quiet vilicus-gateway-overlay.socket; }
wait_for "the socket goes with the interface" gone
is "the rest is served on" "$(reaches home 10.77.0.1)" yes
status_at_a_terminal "vilicus status, without the interface" 5
echo "$shown" | grep -q "sudo systemctl restart vilicus-gateway" || failed "it does not say what to do"
overlay_is_up
is "an interface that was made again is not served by itself" "$(reaches overlay 100.64.0.7)" no
sudo systemctl restart $gateway
is "a restart of the Gateway brings it back" "$(bound 443) $(reaches overlay 100.64.0.7)" "100.64.0.7%tailscale0:443 yes"

# --- What does not serve is put back, and what somebody else wrote stays
before=$(written)
sudo systemd-run --quiet --unit=$port_taker "$opt/python3" -c 'import socket
s = socket.socket(); s.bind(("127.0.0.9", 443)); s.listen(); print("listening", flush=True); s.accept()'
wait_for "another program has the port" said $port_taker '^listening$'
root_runs "a port that another program has" 1 instance listen 127.0.0.9
shows "The setting from before is in its place again."
is "what was written is there again" "$(written)" "$before"
is "and serves" "$(listens 443) $(reaches overlay 100.64.0.7)" "10.77.0.1:443 100.64.0.7%tailscale0:443 127.0.0.9:443 yes"
sudo systemctl stop $port_taker
root_runs "every private address again" 0 instance listen --private-addresses
is "nothing is left of what was written" "$(sudo find $operator -maxdepth 1 -name 'vilicus-gateway*' | xargs)" ""
is "it listens as at first" "$(listens 443)" "$by_default"
is "the overlay is not served" "$(reaches overlay 100.64.0.7)" no
is "the Core ran on" "$(main_pid $core)" "$running"
# After the host got another address.
sudo ip address add 10.88.0.1/24 dev gate-home
root_runs "the private addresses of now" 0 instance listen --private-addresses
case " $(listens 443) " in *" 10.88.0.1:443 "*) echo "ok: the new address too" ;; *) failed "it listens on $(listens 443)" ;; esac
is "the Core ran on" "$(main_pid $core)" "$running"
sudo mkdir -p $operator/vilicus-gateway.socket.d
printf '%s\n' '[Socket]' ListenStream= ListenStream=127.0.0.1:8080 FileDescriptorName=proxy \
  | sudo tee $operator/vilicus-gateway.socket.d/addresses.conf >/dev/null
before=$(written)
root_runs "what the operator wrote is not written over" 1 instance listen 10.77.0.1
shows "$operator/vilicus-gateway.socket.d/addresses.conf"
is "it is as it was" "$(written)" "$before"

# --- AC4: each of them is in the log, which is whole
root_runs "the audit log is whole" 0 audit verify
