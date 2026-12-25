# Story 8.2: how the setup of a new instance is opened, on the shipped units: the setup code that the journal of the Core
# and `vilicus status` have, the session of the browser that brought it, another code of root, and the end for good.
. "$(dirname "$0")/common.sh"
. "$here/instance.sh"

work=$(mktemp -d)
user=vilicus-gate-user
id $user >/dev/null 2>&1 || sudo useradd --system $user
setup=https://127.0.0.1:8444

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

# Asks `2` of the API of the setup as the browser whose cookies are the file `1`: the status, and the answer in $work/body.
asks() {
  local browser=$1 path=$2
  shift 2
  curl -s --max-time 5 --cacert "$work/temporary.pem" -b "$work/$browser" -c "$work/$browser" -o "$work/body" -w '%{http_code}' \
    "$@" "$setup/api/v1/$path" || true
}
# Gives the code `2` as the browser `1`.
gives() {
  local call=0190b5c8-7e1a-7c3d-8f00-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')
  asks "$1" setup/open -H 'Content-Type: application/json' -H "Origin: $setup" -H 'Sec-Fetch-Site: same-origin' \
    --data "{\"call_id\":\"$call\",\"body\":{\"code\":\"$2\"}}"
}
state_of() { asks "$1" setup >/dev/null; sed -n 's/.*"kind":"\([a-z_]*\)".*/\1/p' "$work/body"; }
refused_with() { is "$1" "$(sed -n 's/.*"code":"\([a-z_.]*\)".*/\1/p' "$work/body")" "$2"; }
serves() { openssl s_client -connect 127.0.0.1:8444 </dev/null 2>/dev/null | openssl x509 >"$work/temporary.pem" 2>/dev/null; }
starts() {
  sudo systemctl start vilicus.target
  wait_for "the setup has its certificate" serves
}
is_pending() { sudo /usr/bin/vilicus status 2>/dev/null | grep -q "$1"; }

# --- AC1: the first start
sudo systemctl stop vilicus.target
at_a_terminal "an instance" 0 "${to_zone[@]}" send 'Europe/Paris\n' expect "The instance is made" $create
begun=$(date '+%Y-%m-%d %H:%M:%S')
starts
wait_for "the code is there" is_pending "asks for this setup code"
root_runs "vilicus status" 0 status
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
is "the setup is open" "$(state_of one)" open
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

# --- A setup that was left: the Core starts again
sudo systemctl restart vilicus.target
wait_for "the setup has its certificate" serves
wait_for "there is a code again" is_pending "asks for this setup code"
is "nobody has the setup" "$(state_of two)" code_needed
root_runs "vilicus status" 0 status
third=$(code)
test "$third" != "$first" || failed "the code of the start before"

# --- The end, by the file that says so: nothing brings the setup back
sudo systemctl stop vilicus.target
sudo install -m 0600 -o vilicus-core -g vilicus-core /dev/null $data/bootstrap-ended
sudo systemctl start vilicus.target
wait_for "the instance is set up" is_pending "This instance is set up"
sudo systemctl stop vilicus.target
sudo find $data -name bootstrap-ended -delete
sudo systemctl start vilicus.target
wait_for "core.db kept it" is_pending "This instance is set up"
sudo test -e $data/bootstrap-ended || failed "the file was not made again"
root_runs "there is no other code" 1 bootstrap token
is "nor in what it shows" "$(code)" ""
