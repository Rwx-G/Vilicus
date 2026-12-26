# Stories 8.2 and 8.3: how the setup of a new instance is opened, on the shipped units, and how the instance gets its name:
# the setup code that the journal of the Core and `vilicus status` have, the session of the browser that brought it,
# another code of root, the certificate of the name, the end of the page at the address, the way back, the end for good, and
# the alert of a certificate that ends soon.
. "$(dirname "$0")/common.sh"
. "$here/instance.sh"

work=$(mktemp -d)
user=vilicus-gate-user
id $user >/dev/null 2>&1 || sudo useradd --system $user
at_address=https://127.0.0.1:8444
setup=$at_address
authority=$work/temporary.pem
operator=/etc/systemd/system
cleanup() {
  reset_units
  sudo rm -rf "$work" "$operator/vilicus-gateway.socket.d" "$operator/vilicus-gateway-content.socket.d" \
    /etc/credstore/vilicus.tls-certificate /etc/credstore/vilicus.tls-key
  sudo systemctl daemon-reload
}
trap cleanup EXIT

# Root's command, without a terminal: `root_runs NAME STATUS ARGUMENT...` leaves what it showed in `shown`.
root_runs() {
  local name=$1 wanted=$2 status=0
  shift 2
  shown=$(sudo /usr/bin/vilicus "$@" </dev/null 2>&1) || status=$?
  echo "$shown"
  is "$name" "$status" "$wanted"
}
shows() { echo "$shown" | grep -qF -- "$1" || failed "it does not show '$1'"; echo "ok: it shows '$1'"; }
# The setup code in what is read: groups of four digits.
codes() { grep -oE '\b([0-9A-Z]{4}-){6}[0-9A-Z]{4}\b' || true; }
code() { echo "$shown" | codes; }
codes_of_journal() { sudo journalctl --no-pager -o cat --since "$begun" -u 'vilicus-*' | codes | sort -u; }

# How a browser finds the names of this gate.
reach=(--resolve "home.example.org:443:127.0.0.1" --resolve "other.example.org:443:127.0.0.1")
# Asks `2` of the API of the setup as the browser whose cookies are the file `1`: the status, and the answer in $work/body.
asks() {
  local browser=$1 path=$2
  shift 2
  curl -s --max-time 5 --cacert "$authority" "${reach[@]}" -b "$work/$browser" -c "$work/$browser" -o "$work/body" -w '%{http_code}' \
    "$@" "$setup/api/v1/$path" || true
}
# Does the step `2` of the setup as the browser `1`, with the body `3`.
does() {
  local call=0190b5c8-7e1a-7c3d-8f00-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')
  asks "$1" "$2" -H 'Content-Type: application/json' -H "Origin: $setup" -H 'Sec-Fetch-Site: same-origin' \
    --data "{\"call_id\":\"$call\",\"body\":$3}"
}
# Gives the code `2` as the browser `1`.
gives() { does "$1" setup/open "{\"code\":\"$2\"}"; }
state_of() { asks "$1" setup >/dev/null; sed -n 's/^{"kind":"\([a-z_]*\)".*/\1/p' "$work/body"; }
refused_with() { is "$1" "$(sed -n 's/.*"code":"\([a-z_.]*\)".*/\1/p' "$work/body")" "$2"; }
serves() { openssl s_client -connect 127.0.0.1:8444 </dev/null 2>/dev/null | openssl x509 >"$work/temporary.pem" 2>/dev/null; }
starts() {
  sudo systemctl start vilicus.target
  wait_for "the setup has its certificate" serves
}

# --- AC1: the first start
sudo systemctl stop vilicus.target
at_a_terminal "an instance" 0 "${to_zone[@]}" send 'Europe/Paris\n' expect "The instance is made" $create
begun=$(date '+%Y-%m-%d %H:%M:%S')
starts
wait_for "the code is there" is_pending "A setup code waits"
wait_for "the Core hears the Gateway" is_heard
root_runs "vilicus status, for a script" 0 status
is "a script gets no code" "$(code)" ""
status_at_a_terminal "vilicus status, at a terminal" 0
shows "There is nothing to see to."
first=$(code)
is "the one code" "$(echo "$first" | wc -w)" 1
is "it is the one of the journal" "$(codes_of_journal)" "$first"
shows "$(openssl x509 -noout -fingerprint -sha256 <"$work/temporary.pem" | cut -d= -f2)"
shows "https://127.0.0.1:8444/"
is "no file of the instance has it" "$(sudo grep -rlaF -- "$first" $data | wc -l)" 0
status=0
said=$(sudo -u $user /usr/bin/vilicus status 2>&1) || status=$?
is "a user of the host is refused" "$status $(echo "$said" | codes)" "4 "

# --- AC3 and AC5: what a browser gets with a code
is "the setup asks for its code" "$(state_of one)" code_needed
is "a code that is none" "$(gives one 1234)" 400
refused_with "it is mistyped" setup.code_mistyped
is "the right one, in small letters and without hyphens" "$(gives one "$(echo "$first" | tr 'A-Z' 'a-z' | tr -d '-')")" 200
is "the setup is open" "$(state_of one)" name_needed
is "and not for another browser" "$(state_of two)" code_needed
gives two "$first" >/dev/null
refused_with "the code was used" setup.code_used
root_runs "vilicus status" 0 status
shows "A browser has the setup open, since "

# --- AC2: another code
root_runs "root has another code" 0 bootstrap token
second=$(code)
test -n "$second" && test "$second" != "$first" || failed "the same code: $second"
is "the setup that was open is over" "$(state_of one)" code_needed
root_runs "and another" 0 bootstrap token
gives two "$second" >/dev/null
refused_with "the one before is over" setup.code_expired
is "the last one opens the setup" "$(gives two "$(code)")" 200
is "the journal has the first code alone" "$(codes_of_journal)" "$first"
root_runs "the audit log is whole" 0 audit verify

# --- Story 11.1: what does not run, or hangs, is told, and in time
status_within() {
  local name=$1 begun
  begun=$(date +%s)
  root_runs "$name" 5 status
  test $(($(date +%s) - begun)) -le 20 || failed "$name: it took too long"
  shows "TO SEE TO"
}
is_well() {
  sudo systemctl restart vilicus.target
  wait_for "the setup has its certificate" serves
  wait_for "there is nothing to see to" is_pending "There is nothing to see to."
}
sudo systemctl stop vilicus-core
status_within "without the Core"
shows "The Core does not run."
shows "Not known, since the Core gave no answer"
status=0
sudo -u $user /usr/bin/vilicus status >/dev/null 2>&1 || status=$?
is "a user of the host is refused then as well" "$status" 4
is_well
sudo systemctl kill --kill-whom=main --signal=STOP vilicus-core
status_within "a Core that hangs"
shows "The Core does not answer as it should"
sudo systemctl kill --kill-whom=main --signal=CONT vilicus-core || true
is_well
sudo systemctl kill --kill-whom=main --signal=STOP vilicus-audit
status_within "an audit writer that hangs"
shows "The audit log takes no entries now."
sudo systemctl kill --kill-whom=main --signal=CONT vilicus-audit || true
is_well
# systemd has it as active until its watchdog ends it, some seconds after the Core heard nothing for too long.
hung=$(main_pid vilicus-gateway)
sudo systemctl kill --kill-whom=main --signal=STOP vilicus-gateway
sleep 15
wait_for "a Gateway that hangs is told" is_pending "THE GATEWAY DOES NOT SAY THAT IT SERVES"
is "systemd did not end it yet" "$(main_pid vilicus-gateway)" "$hung"
is_another() { now=$(main_pid vilicus-gateway) && test "$now" != 0 && test "$now" != "$hung"; }
sleep 5
wait_for "systemd starts it again" is_another
wait_for "there is nothing to see to" is_pending "There is nothing to see to."

# --- A setup that was left: the Core starts again
sudo systemctl restart vilicus.target
wait_for "the setup has its certificate" serves
wait_for "there is a code again" is_pending "A setup code waits"
is "nobody has the setup" "$(state_of two)" code_needed
wait_for "the Core hears the Gateway" is_heard
status_at_a_terminal "vilicus status" 0
third=$(code)
test "$third" != "$first" || failed "the code of the start before"

# --- Story 8.3, AC1 and AC7: the name, and what the server has for it
name=home.example.org
# An authority as a household makes one, and a certificate `1` of it for the name `2`, of `3` days.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 90 -subj "/CN=gate authority" \
  -addext "keyUsage=critical,keyCertSign" -keyout "$work/authority.key" -out "$work/authority.pem" 2>/dev/null
certificate() {
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=$1" -keyout "$work/$1.key" -out "$work/$1.csr" 2>/dev/null
  printf 'subjectAltName=DNS:%s\nbasicConstraints=CA:false\n' "$2" >"$work/$1.ext"
  openssl x509 -req -days "${3:-2}" -in "$work/$1.csr" -CA "$work/authority.pem" -CAkey "$work/authority.key" -extfile "$work/$1.ext" \
    -out "$work/$1.leaf" 2>/dev/null
  cat "$work/$1.leaf" "$work/authority.pem" >"$work/$1.chain"
}
certificate good $name
certificate other other.example.org
# As the page and packaging/README.md have it, with the file `1` and the key of `2`.
installs() {
  sudo install -D -m u=rw,go= "$work/$1" /etc/credstore/vilicus.tls-certificate
  sudo install -D -m u=rw,go= "$work/$2.key" /etc/credstore/vilicus.tls-key
  sudo systemctl reload-or-restart vilicus-gateway
}
# What the operator is told of the certificate.
finding() { asks "$1" setup >/dev/null; sed -n 's/.*"certificate":{"kind":"\([a-z_]*\)".*/\1/p' "$work/body"; }
finds() { test "$(finding three)" = "$1"; }
found() { wait_for "the operator is told: $1" finds "$1"; echo "ok: the operator is told: $1"; }
opens() {
  root_runs "root has a code" 0 bootstrap token
  is "it opens the setup" "$(gives "$1" "$(code)")" 200
}
chooses() { does three setup/name "{\"name\":\"$1\",\"certificate_source\":\"$2\"}"; }
opens three
is "an address is no name" "$(chooses 10.0.0.10 files)" 400
refused_with "it is said to be one" setup.name_is_address
is "a name is chosen" "$(chooses $name files)" 200
is "and is to be checked" "$(state_of three)" name_chosen
found missing
page_may_ask() { curl -s --max-time 5 -k -H 'Accept: text/html' -D - -o /dev/null $at_address/ | grep -qF "connect-src 'self' https://$name;"; }
wait_for "the page may ask the name" page_may_ask
installs good.leaf good
found chain_incomplete
installs good.chain other || failed "a wrong pair keeps the Gateway from starting while the setup is pending"
found other_key
installs other.chain other
found other_name
installs good.chain good
found ready

# --- AC2: the mark, which only the chosen name has, for a browser that takes the certificate
# The status of a request to the name for `1`, from a page of the origin `2`; the headers are left in $work/head.
at_name() {
  curl -s --max-time 5 "${reach[@]}" -D "$work/head" -o "$work/body" -w '%{http_code}' -H "Origin: $2" "${@:3}" "https://$name$1" || true
}
trusted=(--cacert "$work/authority.pem")
mark=/api/v1/setup/mark
is "a browser that does not know the authority gets nothing" "$(at_name $mark $at_address)" 000
is "nor does the page of another site" "$(at_name $mark https://attacker.example "${trusted[@]}")" 403
if grep -qi '^access-control' "$work/head"; then failed "another site may read it"; fi
is "there is nothing else at the name" "$(at_name /api/v1/setup $at_address "${trusted[@]}")" 421
is "one that knows it gets the mark" "$(at_name $mark $at_address "${trusted[@]}")" 200
grep -qi "^access-control-allow-origin: $at_address" "$work/head" || failed "the page of the setup may not read it"
if grep -qi '^strict-transport-security' "$work/head"; then failed "a name that is not confirmed is held to HTTPS"; fi
mark_in_body() { sed -n 's/.*"mark":"\([^"]*\)".*/\1/p' "$work/body"; }
confirms() { does three setup/name/confirm "{\"name\":\"$name\",\"mark\":\"$1\"}"; }
told=$(mark_in_body)
is "another mark names nothing" "$(confirms AAAA)" 409
is "and the one before it is spent" "$(confirms "$told")" 409
is "the name is still to be checked" "$(state_of three)" name_chosen
at_name $mark $at_address "${trusted[@]}" >/dev/null
is "the mark of the name gives the instance its name" "$(confirms "$(mark_in_body)")" 200

# --- AC3, AC6, AC9 and AC11: the setup goes on at the name, and the port of the address is closed
port_is_closed() { test -z "$(sudo ss -Hltn 'sport = :8444')" && ! openssl s_client -connect 127.0.0.1:8444 </dev/null >/dev/null 2>&1; }
stays_closed() {
  for _ in $(seq 20); do port_is_closed || failed "$1: the port of the setup is open"; sleep 0.2; done
  echo "ok: $1: the port of the setup is closed"
}
at_the_name() { setup=https://$name authority=$work/authority.pem; }
name_answers() { test "$(at_name /api/v1/setup https://$name "${trusted[@]}")" = 200; }
wait_for "the port of the setup closes" port_is_closed
sudo test -e $data/setup-ended || failed "nothing says that the page at the address is over"
at_the_name
is "the setup is at the name, and asks for a code" "$(state_of four)" code_needed
at_name / https://$name "${trusted[@]}" >/dev/null
if grep -qi '^strict-transport-security' "$work/head"; then failed "a name that can still be taken back is held to HTTPS"; fi
wait_for "the Core hears the Gateway" is_heard
root_runs "vilicus status" 0 status
shows "https://$name/"
opens four
is "it goes on where it was" "$(state_of four)" named
sudo systemctl restart vilicus.target
wait_for "the name answers" name_answers
stays_closed "after a restart of the target"
wait_for "the Core hears the Gateway" is_heard
root_runs "vilicus status" 0 status
shows "No setup code works now. For a new one:"
is "the instance made no code by itself" "$(code)" ""
sudo systemctl kill --signal=KILL vilicus-gateway
wait_for "the name answers again" name_answers
stays_closed "after the Gateway was killed"
sudo systemctl stop vilicus.target
sudo find $data -name setup-ended -delete
sudo systemctl start vilicus.target
wait_for "the file is made again" sudo test -e $data/setup-ended
wait_for "the port of the setup closes" port_is_closed
if installs good.chain other 2>/dev/null; then failed "a wrong pair is taken once the instance has its name"; fi
installs good.chain good

# --- The way back, before the first administrator; and D51, a reverse proxy
root_runs "the setup begins again" 0 bootstrap restart
shows "systemctl restart vilicus.target"
for part in "gateway proxy 8080" "gateway-content proxy-content 8081"; do
  read -r unit kind port <<<"$part"
  sudo mkdir -p "$operator/vilicus-$unit.socket.d"
  printf '%s\n' '[Socket]' ListenStream= "ListenStream=127.0.0.1:$port" "FileDescriptorName=$kind" IPAddressAllow= IPAddressAllow=localhost \
    | sudo tee "$operator/vilicus-$unit.socket.d/addresses.conf" >/dev/null
done
sudo systemctl daemon-reload
sudo systemctl restart vilicus.target
wait_for "the setup has its certificate" serves
setup=$at_address authority=$work/temporary.pem
is "the setup is at the address again" "$(state_of three)" code_needed
opens three
is "and has no name" "$(state_of three)" name_needed
name=other.example.org
is "another name, behind a proxy" "$(chooses $name proxy)" 200
found behind_proxy
through() { curl -s --max-time 5 -D "$work/head" -o "$work/body" -w '%{http_code}' -H "Host: $name" -H "Origin: $at_address" "http://127.0.0.1:8080$1" || true; }
is "the mark comes through the proxy" "$(through $mark)" 200
is "and names the instance" "$(confirms "$(mark_in_body)")" 200
wait_for "the port of the setup closes" port_is_closed
root_runs "the audit log is whole" 0 audit verify

# --- The end, by the file that says so: nothing brings the setup back
sudo systemctl stop vilicus.target
sudo install -m 0600 -o vilicus-core -g vilicus-core /dev/null $data/bootstrap-ended
sudo systemctl start vilicus.target
wait_for "the setup ended, and nobody is its administrator" is_pending "THIS INSTANCE HAS NO ADMINISTRATOR"
is_held() { through / >/dev/null; grep -qi '^strict-transport-security: max-age=31536000' "$work/head"; }
wait_for "the name is held to HTTPS from now on" is_held
sudo systemctl stop vilicus.target
sudo find $data -name bootstrap-ended -delete
sudo systemctl start vilicus.target
wait_for "core.db kept it" is_pending "THIS INSTANCE HAS NO ADMINISTRATOR"
sudo test -e $data/bootstrap-ended || failed "the file was not made again"
root_runs "there is no other code" 1 bootstrap token
is "nor in what it shows" "$(code)" ""

# --- Story 8.3, AC4: a certificate that ends soon. The queue in core.db is not read here: each alert is a line of the log.
alerts_of_end() { journal_of vilicus-core | grep -c "the certificate of the instance ends at" || true; }
are_told() { test "$(alerts_of_end)" = "$1"; }
stays_told() {
  sleep 3
  is "$1" "$(alerts_of_end)" "$2"
}
is "none during the setup, nor behind a proxy" "$(alerts_of_end)" 0
certificate soon $name 5
certificate sooner $name 3
certificate later $name 60
sudo rm -rf "$operator/vilicus-gateway.socket.d" "$operator/vilicus-gateway-content.socket.d"
sudo install -D -m u=rw,go= "$work/later.chain" /etc/credstore/vilicus.tls-certificate
sudo install -D -m u=rw,go= "$work/later.key" /etc/credstore/vilicus.tls-key
sudo systemctl daemon-reload
sudo systemctl restart vilicus.target
at_the_name
is_served() { test "$(at_name /api/v1/instance https://$name "${trusted[@]}")" = 200; }
wait_for "the name answers with files" is_served
stays_told "a certificate of 60 days is none to tell of" 0
installs sooner.chain sooner
wait_for "the instance admin and the adults are told" are_told 2
sudo systemctl restart vilicus-gateway
wait_for "the name answers" is_served
stays_told "a start of the Gateway tells it no second time" 2
sudo systemctl restart vilicus.target
wait_for "the name answers" is_served
stays_told "nor does one of the Core" 2
installs soon.chain soon
wait_for "another certificate that ends soon is told" are_told 4
installs later.chain later
wait_for "the name answers" is_served
stays_told "a renewed one is not" 4
