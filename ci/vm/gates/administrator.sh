# Stories 8.4, 9.1, 9.3, 9.4 and 9.5: the whole setup of an installed instance, from its code to its first member, who
# unlocks and locks, in the browser and at the host, and adds another adult, and Story 8.5: another
# admin recovery code, and the way back with it. On the shipped units: a browser
# and a passkey in software (administrator_browser.py), root at a terminal, and a push server on a network of its own.
. "$(dirname "$0")/common.sh"
. "$here/instance.sh"

egress=vilicus-egress.service
gateway=vilicus-gateway.service
net=vilicus-gate
name=home.example.org
push=push.example.org
sink=sink.example.org
work=$(mktemp -d)
cleanup() {
  reset_units
  sudo ip netns del $net 2>/dev/null || true
  sudo ip link del vgate0 2>/dev/null || true
  sudo rm -rf "$work" /etc/credstore/vilicus.tls-certificate /etc/credstore/vilicus.tls-key \
    /usr/local/share/ca-certificates/vilicus-gate.crt
  sudo update-ca-certificates --fresh >/dev/null
}
trap cleanup EXIT
sudo install -m 0644 -t "$opt" "$here/egress_probe.py" "$here/administrator_browser.py"

# --- An authority of the household, with a certificate for the instance and one for the push server. They
# last longer than the time from which the Core tells that a certificate ends
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 60 -subj "/CN=gate authority" \
  -addext "keyUsage=critical,keyCertSign" -keyout "$work/authority.key" -out "$work/authority.crt" 2>/dev/null
certificate() {
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=$1" -keyout "$work/$1.key" -out "$work/$1.csr" 2>/dev/null
  printf 'subjectAltName=DNS:%s\nbasicConstraints=CA:false\n' "$1" >"$work/$1.ext"
  openssl x509 -req -days 60 -in "$work/$1.csr" -CA "$work/authority.crt" -CAkey "$work/authority.key" -extfile "$work/$1.ext" \
    -out "$work/$1.leaf" 2>/dev/null
  cat "$work/$1.leaf" "$work/authority.crt" >"$work/$1.chain"
}
certificate $name
certificate $push
certificate $sink
sudo install -m 0644 "$work/authority.crt" /usr/local/share/ca-certificates/vilicus-gate.crt
sudo update-ca-certificates >/dev/null

# --- The network of the household, with its DNS and its push server
server=10.213.0.2
sudo ip netns add $net
sudo ip link add vgate0 type veth peer name vgate1 netns $net
sudo ip addr add 10.213.0.1/24 dev vgate0
sudo ip link set vgate0 up
sudo ip netns exec $net ip link set lo up
sudo ip netns exec $net ip addr add $server/24 dev vgate1
sudo ip netns exec $net ip link set vgate1 up
echo "{\"$push\": [\"$server\"], \"$sink\": [\"$server\"]}" >"$work/zone.json"
echo "nameserver $server" >"$work/resolv.conf"
sudo install -m 0644 "$work/resolv.conf" "$opt/resolv.conf"
sudo systemd-run --quiet --unit=vilicus-gate-network ip netns exec $net "$opt/python3" "$opt/administrator_browser.py" \
  network "$work/zone.json" "$work/$push.chain" "$work/$push.key"
for port in 53 443; do wait_for "the network" said vilicus-gate-network "^listening $port\$"; done
override $egress "BindReadOnlyPaths=$opt/resolv.conf:/etc/resolv.conf"

# --- What the browser and root do
browser=(python3 "$here/administrator_browser.py" "$work/browser")
# A step of the browser, whose answer is left in `came`.
does() { came=$("${browser[@]}" "$setup" "$authority" "$@") || failed "the browser: $*"; }
# The step gets the status `2`, and `3` is in what it says.
gets() {
  local what=$1 status=$2 text=$3
  shift 3
  does "$@"
  case $came in "$status "*"$text"*) echo "ok: $what" ;; *) failed "$what: got '$came', wanted '$status' with '$text'" ;; esac
}
value() { echo "$came" | sed -n "s/.*\"$1\":\"\\([^\"]*\\)\".*/\\1/p"; }
# Root's command, without a terminal: `root_runs NAME STATUS ARGUMENT...` leaves what it showed in `shown`.
root_runs() {
  local what=$1 wanted=$2 status=0
  shift 2
  shown=$(sudo /usr/bin/vilicus "$@" </dev/null 2>&1) || status=$?
  echo "$shown"
  is "$what" "$status" "$wanted"
}
shows() { echo "$shown" | grep -qF -- "$1" || failed "it does not show '$1'"; echo "ok: it shows '$1'"; }
code() { echo "$shown" | grep -oE '\b([0-9A-Z]{4}-){6}[0-9A-Z]{4}\b'; }

# --- Stories 8.2 and 8.3, whose own gate is bootstrap.sh: the code and the name
at_a_terminal "an instance" 0 "${to_zone[@]}" send 'Europe/Paris\n' expect "The instance is made" $create
sudo systemctl start vilicus.target
wait_for "the code is there" is_pending "A setup code waits"
setup=https://127.0.0.1:8444 authority=$work/temporary.crt
serves() { openssl s_client -connect 127.0.0.1:8444 </dev/null 2>/dev/null | openssl x509 >"$authority" 2>/dev/null; }
wait_for "the setup has its certificate" serves
status_at_a_terminal "vilicus status" 0
gets "the code opens the setup" 200 name_needed ask /api/v1/setup/open "{\"code\":\"$(code)\"}"
gets "a name is chosen" 200 name_chosen ask /api/v1/setup/name "{\"name\":\"$name\",\"certificate_source\":\"files\"}"
sudo install -D -m u=rw,go= "$work/$name.chain" /etc/credstore/vilicus.tls-certificate
sudo install -D -m u=rw,go= "$work/$name.key" /etc/credstore/vilicus.tls-key
sudo systemctl reload-or-restart $gateway
finds() { does ask /api/v1/setup && echo "$came" | grep -q '"kind":"ready"'; }
wait_for "the certificate is ready" finds
mark=$(curl -s --max-time 5 --resolve "$name:443:127.0.0.1" --cacert "$work/authority.crt" -H "Origin: $setup" \
  "https://$name/api/v1/setup/mark" | sed -n 's/.*"mark":"\([^"]*\)".*/\1/p')
gets "the instance has its name" 200 named ask /api/v1/setup/name/confirm "{\"name\":\"$name\",\"mark\":\"$mark\"}"
setup=https://$name authority=$work/authority.crt
answers() { curl -s --max-time 5 --resolve "$name:443:127.0.0.1" --cacert "$authority" -o /dev/null -f "$setup/api/v1/instance"; }
wait_for "the name answers" answers
root_runs "root has a code" 0 bootstrap token
gets "it opens the setup at the name" 200 named ask /api/v1/setup/open "{\"code\":\"$(code)\"}"

# --- AC1, AC9 and AC12: the passkey and the key of the browser, and the setup is over
root_runs "there is nothing to finish yet" 1 bootstrap finish
shows "no administrator yet"
gets "the passkey is made" 200 ended passkey
gets "there is no setup any more" 404 gateway.not_found ask /api/v1/setup
gets "the instance says so" 200 '"bootstrap_complete":true' ask /api/v1/instance
sudo test -e $data/bootstrap-ended || failed "nothing beside core.db says that the bootstrap ended"
root_runs "there is no other code" 1 bootstrap token
root_runs "vilicus status" 5 status
shows "The administrator has no recovery code yet"
shows "THE SETUP OF THIS INSTANCE IS NOT FINISHED"
shows "never used to sign in"
shows "sudo vilicus bootstrap finish"
# systemd has the socket of the setup until the next start, and nobody answers there.
case $shown in *"is not what it does"*) failed "the setup that is over is taken for a change that was cut short" ;; esac

# --- AC10: whatever happens now, the administrator is there and the setup goes on
sudo systemctl kill --signal=KILL $core
wait_for "the Core is back" is_pending "never used to sign in"
gets "the administrator signs in" 200 '"kind":"server"' sign-in
is "without a number, since the server did not ask" "$(value number)" ""
root_runs "without a terminal" 1 bootstrap finish
shows "no terminal"

# --- AC5 and AC11: at a terminal of root, with a Gateway that was started again
browser_of="python3 $here/administrator_browser.py $work/browser $setup $authority"
group="python3 $here/administrator_browser.py group"
finish="-- /usr/bin/vilicus bootstrap finish"
before=$(main_pid $gateway)
since=$(date '+%Y-%m-%d %H:%M:%S')
sleep 1
shown=$(sudo python3 "$here/pty_driver.py" expect "signed out" expect ": " send 'yes\n' expect "The number, or Enter" \
  answer "/usr/bin/vilicus bootstrap finish </dev/null >$work/second 2>&1; true" answer "$browser_of check" \
  expect "admin recovery code" expect "Press Enter" send '\x03' $finish) || failed "finish, cut short: $shown"
echo "$shown" | grep -vE '([0-9A-Z]{5}-)+[0-9A-Z]{5}'
left=$(echo "$shown" | grep -oE '\b([0-9A-Z]{5}-)+[0-9A-Z]{5}\b' | tail -1)
test -n "$left" || failed "no admin recovery code"
test "$(main_pid $gateway)" != "$before" || failed "the Gateway was not started again"
echo "ok: the Gateway was started again"
shown=$(cat "$work/second")
shows "the setup is being finished, the administrator brought back, a member enrolled, or a browser paired, at another terminal"
root_runs "vilicus status, after the command was cut short" 5 status
shows "sudo vilicus bootstrap finish"
# Root finishes at the terminal: the code that is good from then on is in `kept`. The passkey is checked, and the operator
# signs in at the end; or, with `unchecked`, root has the check passed over and types the number of a session; or, with
# `cut`, the command ends before that sign-in.
finishes() {
  local check=(answer "$browser_of check") ends='exited 0'
  local last=(expect "One thing is left" expect "Press Enter once" answer "$browser_of enter" expect "good from now on")
  if [ "${1:-}" = unchecked ]; then
    check=(send '\n' expect "in whatever words? Type yes or no: " send 'no\n' expect "IS ALSO WHAT YOU SEE" expect "NO PAGE OF VILICUS" \
      expect "type: nobody checked" expect ": " send 'nobody checked that this passkey is mine\n' \
      expect "The number, or Enter" answer "$browser_of number")
    last=(expect "good from now on")
  elif [ "${1:-}" = cut ]; then
    last=(expect "One thing is left" expect "Press Enter once" send '\x03') ends='(killed|exited [1-9])'
  fi
  shown=$(sudo python3 "$here/pty_driver.py" expect "signed out" expect ": " send 'yes\n' expect "The number, or Enter" "${check[@]}" \
    expect "Press Enter" send '\n' expect "Read group" answer "$group" expect "Read group" answer "$group" \
    expect "Read group" answer "$group" "${last[@]}" $finish) || failed "finish: $shown"
  echo "$shown" | grep -qE "^-- $ends.*, echo on$" || failed "finish: it did not end as it should"
  kept=$(echo "$shown" | grep -oE '\b([0-9A-Z]{5}-)+[0-9A-Z]{5}\b' | tail -1)
}
finishes cut
test "$kept" != "$left" || failed "the code of the command that was cut short came again"
echo "ok: the admin recovery code was made, and it is another one"
for one in "$left" "$kept"; do
  is "the code is not in the journal" "$(sudo journalctl --no-pager --since "$since" | grep -cF -- "$one" || true)" 0
  is "nor in a file of the instance" "$(sudo grep -rlaF -- "$one" $data | wc -l)" 0
done

# --- D196: the sign-in at the end is awaited, whatever happens meanwhile, and the command run again asks for it alone
sudo systemctl kill --signal=KILL $core
wait_for "the Core is back" is_pending "DID NOT SIGN IN YET"
root_runs "vilicus status" 5 status
shows "sudo vilicus bootstrap finish"
gets "the administrator signs in" 200 '"kind":"signed_in"' sign-in
gets "and can do nothing before the server saw it" 404 not_found signed GET /api/v1/private-destinations
shown=$(sudo python3 "$here/pty_driver.py" expect "Press Enter once" send 'no\n' \
  expect "SOMEBODY IS SIGNED IN AS THE ADMINISTRATOR" $finish) || failed "a sign-in that is not the operator's: $shown"
echo "ok: a sign-in that is not the operator's leads to the recovery alone"
shown=$(sudo python3 "$here/pty_driver.py" expect "One thing is left" expect "Press Enter once" send '\n' \
  expect "can go on, in the browser" $finish) || failed "the last step: $shown"
echo "$shown" | grep -q '^-- exited 0, echo on$' || failed "the last step: it did not end well"
echo "ok: the command run again asked for the sign-in alone"
root_runs "it is made once" 1 bootstrap finish

# --- AC3 and AC7: the notifications, by the shipped Core and the shipped egress proxy
gets "the setup goes on" 200 '"kind":"destination"' signed GET /api/v1/session
destination="{\"host\":\"$push\",\"port\":443,\"topic\":\"vilicus-gate-7f3k9q2m5x8c1v4b6n0z\",\"language\":\"fr\"}"
gets "a server at home that nobody named is not reached" 503 push.not_sent signed POST /api/v1/destination "$destination"
is "and hears nothing" "$(journal_of vilicus-gate-network | grep -c '^pushed ' || true)" 0
gets "it is to be named" 200 request_id signed POST /api/v1/private-destinations/name \
  "{\"host\":\"$push\",\"port\":443,\"range\":\"10.213.0.0/24\"}"
gets "it is named" 200 done confirm "${came#* }"
gets "a test goes there" 200 typed signed POST /api/v1/destination "$destination"
wait_for "the notification" said vilicus-gate-network '^pushed /vilicus-gate-7f3k9q2m5x8c1v4b6n0z '
# Of a test. An alert about security has a reference too, and says that it is one.
references() { journal_of vilicus-gate-network | sed -n 's/^pushed .* demande ton attention\. (\([0-9A-Z]*\))$/\1/p'; }
last_reference() { references | tail -1; }
has_tests() { test "$(references | wc -l)" = "$1"; }
reference=$(last_reference)
gets "another reference confirms nothing" 400 push.reference signed POST /api/v1/destination/confirm '{"reference":"22222222"}'
gets "the one that arrived does" 200 '"kind":"backup_secret"' signed POST /api/v1/destination/confirm "{\"reference\":\"$reference\"}"

# --- AC4: the backup secret, and the end
gets "a backup secret" 200 '"secret"' signed POST /api/v1/admin/setup/backup-secret
secret=$(value secret)
# The groups that `came` asks for of its secret, as JSON.
groups_of_it() {
  local typed= one
  for one in $(echo "$came" | sed 's/.*"groups":\[\([0-9,]*\)\].*/\1/' | tr ',' ' '); do
    typed="$typed${typed:+,}\"$(value secret | cut -d- -f"$one")\""
  done
  echo "$typed"
}
typed=$(groups_of_it)
gets "it was written down" 200 '"kind":"first_member"' signed POST /api/v1/admin/setup/backup-secret/confirm "{\"groups\":[$typed]}"
root_runs "vilicus status" 5 status
shows "There is no member yet"
shows "This instance is set up"
shows "last used to sign in"
is "the secret is not in the journal" "$(sudo journalctl --no-pager --since "$since" | grep -cF -- "$secret" || true)" 0
is "nor in a file of the instance" "$(sudo grep -rlaF -- "$secret" $data | wc -l)" 0
root_runs "the audit log is whole" 0 audit verify

# --- Story 8.5, AC6: the administrator and root replace the code together
former=$kept
gets "the administrator asks for another code" 200 request_id signed POST /api/v1/admin/recovery-code/replace
root_runs "root alone makes none" 1 bootstrap finish
gets "they confirm it" 200 done confirm "${came#* }"
root_runs "vilicus status" 5 status
shows "THE ADMIN RECOVERY CODE IS TO BE REPLACED"
gets "a passkey that is checked while nothing asks for it gives no number" 409 check.not_awaited check
finishes unchecked
root_runs "vilicus status, after the check was passed over" 5 status
shows "NOBODY CHECKED THAT THE PASSKEY OF THE ADMINISTRATOR IS THEIRS"
test "$kept" != "$former" || failed "the same code came again"
echo "ok: another admin recovery code was made"

# --- Story 8.5: the passkey is lost, and the administrator comes back at a terminal of root
recover="-- /usr/bin/vilicus admin recover"
root_runs "without a terminal" 1 admin recover
shows "no terminal"
echo "$former" >"$work/typed"
shown=$(sudo python3 "$here/pty_driver.py" expect "not shown as you type it: " echo off answer "cat $work/typed" \
  expect "is not the admin recovery code" $recover) || failed "a wrong code: $shown"
echo "$shown" | grep -q '^-- exited 1, echo on$' || failed "a wrong code: it did not end as it should"
echo "ok: the code before is over"
sleep 2
echo "$kept" >"$work/typed"
others="$work/browser-again $setup $authority"
shown=$(sudo python3 "$here/pty_driver.py" expect "not shown as you type it: " echo off answer "cat $work/typed" \
  expect "Press Enter once" answer "python3 $here/administrator_browser.py $others recover" \
  expect "A new passkey is stored" $recover) || failed "recover: $shown"
echo "$shown" | grep -q '^-- exited 0, echo on$' || failed "recover: it did not end well"
echo "ok: a new passkey is stored"
# Root made it, as the one who types at the terminal.
sudo chown -R "$(id -u)" "$work/browser-again"
is "the code is not on the terminal" "$(echo "$shown" | grep -cF -- "$kept" || true)" 0
token=$(echo "$shown" | grep -oE '\b([0-9A-Z]{4}-){6}[0-9A-Z]{4}\b' | tail -1)
does sign-in
case $came in "200 "*) failed "the passkey before still signs in" ;; *) echo "ok: the passkey before is over" ;; esac
browser=(python3 "$here/administrator_browser.py" "$work/browser-again")
gets "the new one signs in" 200 '"kind":"server"' sign-in
gets "and can do nothing before root checked it" 404 not_found signed GET /api/v1/private-destinations
root_runs "vilicus status" 5 status
shows "sudo vilicus bootstrap finish"
browser_of="python3 $here/administrator_browser.py $others"
spent=$kept
finishes
gets "the administrator is back" 200 '"kind":"destination_again"' signed GET /api/v1/session
gets "with what is theirs" 200 "$push" signed GET /api/v1/private-destinations
gets "and the first member waits" 404 not_found signed POST /api/v1/enrollment '{"name":"Ella","language":"fr"}'
root_runs "vilicus status" 5 status
shows "DID NOT CONFIRM YET WHERE THEY ARE ALERTED"
is "their passkey was checked this time" "$(echo "$shown" | grep -c "NOBODY CHECKED" || true)" 0
gets "a test goes where they are alerted" 200 typed signed POST /api/v1/admin/destination/again
wait_for "the second test" has_tests 2
reference=$(last_reference)
gets "it still reaches them" 200 '"kind":"first_member"' signed POST /api/v1/destination/confirm "{\"reference\":\"$reference\"}"
root_runs "vilicus status" 5 status
shows "There is no member yet"
shows "This instance is set up."
printf '%s\n' "$former" "$spent" "$kept" "$token" >"$work/secrets"
# Which programs wrote one of them. sudo writes the arguments it is given, and the search above gave it a code.
who=$(sudo journalctl --no-pager -o short --since "$since" | grep -F -f "$work/secrets" | awk '{ sub(/\[.*/, "", $5); print $5 }' | sort -u | grep -vx sudo || true)
is "no code or token is in the journal" "$who" ""
is "nor in a file of the instance" "$(sudo grep -rlaF -f "$work/secrets" $data | wc -l)" 0
root_runs "the audit log is whole" 0 audit verify

# --- It stays so
sudo systemctl restart vilicus.target
wait_for "the name answers" answers
gets "the administrator signs in after a restart" 200 '"kind":"first_member"' sign-in

# --- Story 9.1: the first member, in the same browser, whom the administrator confirms, with a passkey and a key of
# their own
administration=$work/browser-again
of_administration=("${browser[@]}")
of_member=(python3 "$here/administrator_browser.py" "$work/member")
files_of_partitions() { sudo find $data -name '*.*.db' | wc -l; }
none=$(files_of_partitions)
since=$(date '+%Y-%m-%d %H:%M:%S')
sleep 1
passphrase=$(od -An -N 16 -tx4 /dev/urandom | tr -s ' ' ' ' | sed 's/^ //')
topic=vilicus-gate-member-4b6n0z7f3k9q2m5x
# How the enrollment begins: the administrator confirms it, or root does with the admin recovery code (Story 9.2), whose
# token is left in `token`.
confirms() {
  gets "the administrator confirms the enrollment, and it begins" 200 '"kind":"passphrase"' enroll "$administration" '{"name":"Ella","language":"fr"}'
}
root_enrolls() {
  echo "$kept" >"$work/typed"
  mkfifo "$work/go"
  # The command stays open until the member signed in at the end. What is written to `go` is what the operator types.
  sudo python3 "$here/pty_driver.py" expect "The name of the first member" expect ": " send 'Ella\n' \
    expect "The language" expect ": " send 'fr\n' expect "not shown as you type it: " echo off answer "cat $work/typed" \
    expect "to end this command before: " \
    answer "tee $work/screen | python3 $here/administrator_browser.py $work/member $setup $authority enroll-from-host && touch $work/begun" \
    expect "Nobody is a member yet" expect ": " answer "cat $work/go" \
    expect "restarted and signed them out" expect "yes or no: " send '\n' expect "yes or no: " answer "cat $work/go" \
    expect "nobody signed in as the first member since" expect "yes or no: " answer "touch $work/asked && cat $work/go" \
    expect "The first member of this instance is Ella" -- /usr/bin/vilicus member enroll-first >"$work/shown" 2>&1 &
  command_of_root=$!
  wait_for "root has the token brought" test -e "$work/begun"
  token=$(sudo grep -aoE '\b([0-9A-Z]{4}-){6}[0-9A-Z]{4}\b' "$work/screen" | tail -1)
  # Root made it, as the one who types at the terminal.
  sudo chown -R "$(id -u)" "$work/member"
  gets "root has the enrollment begun" 200 '"kind":"passphrase"' signed GET /api/v1/session
  root_runs "vilicus status, while the page goes on" 5 status
  shows "a passkey was made with the enrollment token"
  gets "the token is good once" 409 setup.code_used ask /api/v1/enrollment/host/open "{\"code\":\"$token\"}"
}
types() { timeout 60 bash -c 'echo "$2" >"$1"' _ "$work/go" "$1" || failed "the command does not wait: $(cat "$work/shown")"; }
is_signed_out() { does signed GET /api/v1/session; echo "$came" | grep -q session.ended; }
# The end of the command: the member signs in once more, through another Gateway.
root_checks() {
  root_runs "vilicus status, before the check" 5 status
  shows "NOBODY CHECKED WHO THE FIRST MEMBER IS"
  gets "nobody signs in as them before it" 403 login.unchecked sign-in
  types ""
  wait_for "the member is signed out" is_signed_out
  types yes
  wait_for "a yes before they signed in is not enough" test -e "$work/asked"
  gets "they sign in with the passkey that is stored" 200 '"name":"Ella"' sign-in
  types yes
  wait "$command_of_root" || failed "enroll-first: $(cat "$work/shown")"
  grep -aq '^-- exited 0, echo on$' "$work/shown" || failed "enroll-first: it did not end well: $(cat "$work/shown")"
  is "the code is not on the terminal" "$(grep -caF -- "$kept" "$work/shown" || true)" 0
}
# From the beginning to the notification, whose reference is left in `reference`.
enrolls() {
  browser=("${of_member[@]}")
  "$2"
  gets "a passphrase that is guessed is refused" 400 passphrase.too_guessable signed POST /api/v1/enrollment/passphrase \
    '{"passphrase":"password password password"}'
  gets "a good one is taken" 200 '"kind":"recovery_secret"' signed POST /api/v1/enrollment/passphrase "{\"passphrase\":\"$passphrase\"}"
  gets "a recovery secret" 200 '"secret":"R' signed POST /api/v1/enrollment/recovery-secret
  recovery=$(value secret)
  gets "it was written down" 200 '"kind":"destination"' signed POST /api/v1/enrollment/recovery-secret/confirm "{\"groups\":[$(groups_of_it)]}"
  gets "a test goes to the server of the household" 200 typed signed POST /api/v1/enrollment/destination \
    "{\"host\":\"$push\",\"port\":443,\"topic\":\"$topic\",\"language\":\"fr\"}"
  arrived() { test "$(journal_of vilicus-gate-network | grep -c "^pushed /$topic ")" = "$1"; }
  wait_for "the notification" arrived "$1"
  reference=$(journal_of vilicus-gate-network | sed -n "s/^pushed .$topic .*(\([0-9A-Z]*\))\$/\1/p" | tail -1)
}
enrolls 1 confirms
sudo systemctl kill --signal=KILL $core
wait_for "the Core is back" is_pending "last used to sign in"
gets "an enrollment that was cut short is over" 403 session.ended signed POST /api/v1/enrollment/finish "{\"reference\":\"$reference\"}"
gets "and nobody can sign in with its passkey and key" 403 device.not_paired sign-in
is "nothing of it is left" "$(files_of_partitions)" "$none"
browser=("${of_administration[@]}")
gets "the administrator signs in" 200 '"kind":"first_member"' sign-in
sudo find "$work/member" -type f -delete
# Story 9.2: root begins it, and what comes after is the same.
root_runs "without a terminal" 1 member enroll-first
shows "no terminal"
enrolls 2 root_enrolls
gets "the member is enrolled, signed in and unlocked" 200 unlocked_minutes signed POST /api/v1/enrollment/finish "{\"reference\":\"$reference\"}"

# --- Story 11.2, AC4: every adult is told when root changes where Vilicus listens
pushes() { journal_of vilicus-gate-network | grep -c "^pushed /$topic " || true; }
before=$(pushes)
root_runs "root says where Vilicus listens" 0 instance listen 127.0.0.1 10.213.0.1
is_told() { test "$(pushes)" -gt "$before"; }
wait_for "the member is told" is_told
wait_for "the name answers" answers

root_checks
root_runs "vilicus status, for a script" 0 status
shows "There is nothing to see to."
shows "1 in all: 1 unlocked, 0 locked"
is "it has no name" "$(echo "$shown" | grep -c Ella || true)" 0
status_at_a_terminal "vilicus status, at a terminal" 0
shows "  Ella: unlocked"
sudo systemctl kill --signal=KILL $core
wait_for "the Core is back" is_pending "last used to sign in"
wait_for "the member is locked" is_pending "1 in all: 0 unlocked, 1 locked"
gets "the member signs in after a crash" 200 '"name":"Ella"' sign-in
case $came in *unlocked_minutes*) failed "a restart left the member unlocked" ;; esac

# --- Story 9.3: they unlock with their passphrase, for as long as they say, and lock. A restart locks them
unlocks="{\"passphrase\":\"$passphrase\",\"minutes\":60}"
gets "another passphrase opens nothing" 403 unlock.passphrase signed POST /api/v1/unlock '{"passphrase":"quartz umbrella ninety candle","minutes":60}'
sleep 1
gets "theirs unlocks" 200 '"unlocked_minutes":60' signed POST /api/v1/unlock "$unlocks"
gets "they lock" 200 own_data signed POST /api/v1/lock '{"kind":"own_data"}'
does signed GET /api/v1/session
case $came in "200 "*unlocked_minutes*) failed "locked, and the page is told otherwise" ;; "200 "*) echo "ok: the page is told so" ;; *) failed "the session: $came" ;; esac
took=$("${browser[@]}" "$setup" "$authority" time-of-unlocks "$unlocks") || failed "the unlocks were not timed"
echo "$took"
gets "unlocked, as the Core is killed" 200 '"unlocked_minutes":60' signed POST /api/v1/unlock "$unlocks"
sudo systemctl kill --signal=KILL $core
wait_for "the Core is back" is_pending "last used to sign in"
gets "the member signs in" 200 '"name":"Ella"' sign-in
case $came in *unlocked_minutes*) failed "a restart left the member unlocked" ;; esac

# --- Story 9.4: root runs it and the member types, at a terminal and nowhere else. The browser is told
at_host="-- /usr/bin/vilicus unlock Ella"
hidden="expect browser. expect stop:"
root_runs "without a terminal nobody unlocks" 1 unlock Ella
shows "no terminal"
root_runs "a name that nobody has" 1 unlock "quartz umbrella ninety candle"
shows "no member has that name"
is "it is not repeated" "$(echo "$shown" | grep -c quartz || true)" 0
root_runs "more than a name" 2 unlock Ella "$name"
at_a_terminal "a wrong passphrase at the host" 1 expect "Enter alone" send '2\n' $hidden echo off \
  send 'quartz umbrella ninety candle\n' expect "does not unlock the member" $at_host
does signed GET /api/v1/session
case $came in "200 "*unlocked_minutes*) failed "a wrong passphrase unlocked" ;; "200 "*) echo "ok: still locked" ;; *) failed "the session: $came" ;; esac
sleep 1
(umask 077 && printf '%s\n' "$passphrase" >"$work/typed")
at_a_terminal "theirs at the host" 0 expect "Enter alone" send '2\n' $hidden echo off \
  answer "cat $work/typed" expect "Unlocked until" $at_host
gets "the browser has the time that is left" 200 '"unlocked_minutes":120' signed GET /api/v1/session
gets "and locks it" 200 own_data signed POST /api/v1/lock '{"kind":"own_data"}'
gets "and unlocks" 200 '"unlocked_minutes":60' signed POST /api/v1/unlock "$unlocks"

# --- Story 9.7: root and the member pair a further browser, which has the passkey of the member, as with a security key,
# and a key of its own
further=$work/further
mkdir "$further"
cp "$work/member/passkey" "$further/passkey"
root_runs "without a terminal no browser is paired" 1 device pair
shows "no terminal"
(umask 077 && printf '%s\n' "$passphrase" >"$work/typed")
to_the_passphrase=(expect "The name of the member" expect ": " send 'Ella\n' expect "asks for a code. " send '\n' expect "to stop: " echo off)
at_a_terminal "a wrong passphrase gives no code" 1 "${to_the_passphrase[@]}" send 'quartz umbrella ninety candle\n' \
  expect "That is not the passphrase of Ella" expect "again: " send '\n' expect "No browser was paired" -- /usr/bin/vilicus device pair
sleep 1
at_a_terminal "a name on the command line is taken" 1 expect "Press Enter to go on" send '\n' expect "asks for a code. " send '\n' \
  expect "to stop: " send '\n' expect "nothing was typed" -- /usr/bin/vilicus device pair Ella
at_a_terminal "the number of another key pairs nothing" 1 "${to_the_passphrase[@]}" answer "cat $work/typed" expect "or stop: " \
  answer "python3 $here/administrator_browser.py $further $setup $authority pair >/dev/null && echo 0000 0000 0000" \
  expect "Another number belongs" expect "or stop: " send 'stop\n' expect "it was stopped" -- /usr/bin/vilicus device pair
# One that its member cannot sign in with is taken back, as after a false page
at_a_terminal "a browser nobody can sign in with is taken back" 1 "${to_the_passphrase[@]}" answer "cat $work/typed" expect "or stop: " \
  answer "python3 $here/administrator_browser.py $further $setup $authority pair" expect "the page went on: " send '\n' \
  expect "yes or no: " send 'no\n' expect "yes or no: " send 'no\n' expect "is taken away again" -- /usr/bin/vilicus device pair
sudo chown -R "$(id -u)" "$further"
browser=(python3 "$here/administrator_browser.py" "$further")
gets "the Core knows nothing of it any more" 200 '"over"' paired
# The command is cut off before its check, and the next one begins with it
at_a_terminal "a further browser is paired, and the command is stopped" 1 "${to_the_passphrase[@]}" answer "cat $work/typed" \
  expect "or stop: " answer "tee $work/screen | python3 $here/administrator_browser.py $further $setup $authority pair" \
  expect "1 passkey(s) and 2 paired device(s)" expect "the page went on: " send '\x04' \
  expect "nobody checked that it is theirs" -- /usr/bin/vilicus device pair
code=$(sudo grep -aoE '\b[0-9]{3}-[0-9]{4}-[0-9]{4}\b' "$work/screen" | tail -1)
sudo chown -R "$(id -u)" "$further"
gets "the browser is told that it is paired" 200 '"kind":"paired"' paired
gets "nobody signs in there before the check" 403 login.unchecked sign-in
root_runs "vilicus status, before the check of a browser" 5 status
shows "NOBODY CHECKED THE BROWSER THAT WAS PAIRED LAST, for a member"
at_a_terminal "the next command checks it" 0 expect "Type yes to go on: " send 'yes\n' expect "yes or no: " \
  answer "python3 $here/administrator_browser.py $further $setup $authority enter-paired >/dev/null && echo yes" \
  expect "The browser of Ella is paired" -- /usr/bin/vilicus device pair
sudo chown -R "$(id -u)" "$further"
sudo systemctl kill --signal=KILL $core
wait_for "the Core is back" is_pending "last used to sign in"
gets "the browser learns of it after a crash too" 200 '"kind":"paired"' paired
gets "the member signs in there" 200 '"name":"Ella"' sign-in
again=$(echo "$code" | "${browser[@]}" $setup $authority pair 2>&1) && failed "the code is good twice"
echo "$again" | grep -q '^403 .*pairing.code_refused' || failed "the code is good once: $again"
browser=("${of_administration[@]}")
gets "and the administrator, with a passkey of their own" 200 '"kind":"administrator"' sign-in
root_runs "root enrolls no first member beside one" 1 member enroll-first
shows "has a member"

# --- Story 9.5: they add another adult with their passphrase, in a browser that has nothing of the instance
secrets=("$passphrase" "$recovery" "$token" "$code")
root_runs "without a terminal" 1 member add
shows "no terminal"
adds() {
  sudo python3 "$here/pty_driver.py" expect "The name of the new adult" expect ": " send 'Noe\n' \
    expect "The language" expect ": " send 'fr\n' expect "It is not shown: " echo off answer "cat $work/typed" "$@" \
    -- /usr/bin/vilicus member add
}
echo "quartz umbrella ninety candle" >"$work/typed"
shown=$(adds 2>&1) || failed "member add, with another passphrase: $shown"
echo "$shown" | grep -aq '^-- exited 1, echo on$' || failed "another passphrase does not end it: $shown"
is "another passphrase gives no token" "$(echo "$shown" | grep -acE '\b([0-9A-Z]{4}-){6}[0-9A-Z]{4}\b' || true)" 0
sleep 1
by=$passphrase
of_ella=("${of_member[@]}")
of_member=(python3 "$here/administrator_browser.py" "$work/added")
passphrase=$(od -An -N 16 -tx4 /dev/urandom | tr -s ' ' ' ' | sed 's/^ //')
topic=vilicus-gate-added-7c1m9x4d2p8s5w3j
household_adds() {
  echo "$by" >"$work/typed"
  sudo find "$work" -maxdepth 1 \( -name begun -o -name asked -o -name screen \) -delete
  adds expect "to end this command before: " \
    answer "tee $work/screen | python3 $here/administrator_browser.py $work/added $setup $authority enroll-from-host && touch $work/begun" \
    expect "They are not enrolled yet" expect ": " answer "cat $work/go" \
    expect "restarted and signed them out" expect "yes or no: " answer "cat $work/go" \
    expect "nobody signed in as the member who was added since" expect "yes or no: " answer "touch $work/asked && cat $work/go" \
    expect "Noe is a member: they signed in" >"$work/shown" 2>&1 &
  command_of_root=$!
  wait_for "the token is brought" test -e "$work/begun"
  token=$(sudo grep -aoE '\b([0-9A-Z]{4}-){6}[0-9A-Z]{4}\b' "$work/screen" | tail -1)
  sudo chown -R "$(id -u)" "$work/added"
  gets "the page is told how long it has" 200 '"enrollment_seconds_left":' signed GET /api/v1/session
  gets "the token is good once" 409 setup.code_used ask /api/v1/enrollment/host/open "{\"code\":\"$token\"}"
}
enrolls 1 household_adds
gets "the adult is added, without the household" 200 '"has_household":false' signed POST /api/v1/enrollment/finish "{\"reference\":\"$reference\"}"
gets "nobody signs in as them before the check" 403 login.unchecked sign-in
types ""
wait_for "they are signed out" is_signed_out
types yes
wait_for "a yes before they signed in is not enough" test -e "$work/asked"
gets "they sign in with the passkey that is stored" 200 '"name":"Noe"' sign-in
types yes
wait "$command_of_root" || failed "member add: $(cat "$work/shown")"
grep -aq '^-- exited 0, echo on$' "$work/shown" || failed "member add: it did not end well: $(cat "$work/shown")"
is "the passphrase is not on the terminal" "$(grep -caF -- "$by" "$work/shown" || true)" 0
sudo systemctl kill --signal=KILL $core
wait_for "the Core is back" is_pending "last used to sign in"
gets "they sign in after a crash" 200 '"name":"Noe"' sign-in
gets "and unlock what is theirs alone" 200 '"has_household":false' signed POST /api/v1/unlock "{\"passphrase\":\"$passphrase\",\"minutes\":60}"
at_a_terminal "nobody is refused without a yes" 1 expect "Noe was added" send 'no\n' -- /usr/bin/vilicus member veto
gets "who waits is still there" 200 '"name":"Noe"' signed GET /api/v1/session
for one in "${secrets[@]}" "$passphrase" "$recovery" "$token"; do
  is "a secret of the member is not in the journal" "$(sudo journalctl --no-pager --since "$since" | grep -cF -- "$one" || true)" 0
  is "nor in a file of the instance" "$(sudo grep -rlaF -- "$one" $data | wc -l)" 0
done
root_runs "the audit log is whole" 0 audit verify
unit_holds $gateway

# --- Story 11.6: a sink at home, with the receiver of the package behind a web server. The administrator names and sets it
records=$work/records.txt
secret_path=/gate-4k8s1w6t0r9z3h5d
echo "$secret_path" >"$work/path.txt"
sudo systemd-run --quiet --unit=vilicus-gate-sink ip netns exec $net python3 /usr/share/doc/vilicus/examples/audit-sink.py \
  "$records" 8080 "$work/path.txt"
sudo systemd-run --quiet --unit=vilicus-gate-front ip netns exec $net python3 "$here/administrator_browser.py" \
  front "$work/$sink.chain" "$work/$sink.key" 8443 8080
wait_for "the sink" said vilicus-gate-front '^listening 8443$'
browser=("${of_administration[@]}")
gets "the administrator signs in again" 200 '"kind":"administrator"' sign-in
since=$(date '+%Y-%m-%d %H:%M:%S')
kept() { sudo cat "$records" 2>/dev/null | wc -l; }
has_more_than() { test "$(kept)" -gt "$1"; }
gets "there is no sink yet" 200 '{}' signed GET /api/v1/audit-sink
gets "the server of the sink is to be named" 200 request_id signed POST /api/v1/private-destinations/name \
  "{\"host\":\"$sink\",\"port\":8443,\"range\":\"10.213.0.0/24\"}"
gets "it is named" 200 done confirm "${came#* }"
gets "the sink is to be set" 200 request_id signed POST /api/v1/audit-sink/set "{\"url\":\"https://$sink:8443$secret_path\"}"
gets "it is set" 200 done confirm "${came#* }"
wait_for "a record arrives" has_more_than 0
took() { does signed GET /api/v1/audit-sink && echo "$came" | grep -q '"taken_at"'; }
wait_for "the page says so" took

# The stop of the whole of Vilicus sends the last record, and the next start another one.
before=$(kept)
sudo systemctl stop vilicus.target
is "the stop left one more record" "$(kept)" $((before + 1))
sudo systemctl start vilicus.target
wait_for "the start sends one" has_more_than $((before + 1))
wait_for "the name answers" answers

# Root compares a copy of the file.
compares() {
  sudo cp "$records" "$work/copy.txt"
  "$@"
  at_a_terminal "vilicus audit compare-sink, $what" "$status" expect "on this host" send "$work/copy.txt\n" expect "$text" \
    -- /usr/bin/vilicus audit compare-sink
}
what="over the whole file" status=0 text="every place that the sink was sent" compares true
# The first: that of the stop is named by none after it.
what="over one that lost a record" status=5 text="NEEDS AN EXPLANATION" compares sudo sed -i 1d "$work/copy.txt"
is "the path of the sink is not in the journal" "$(sudo journalctl --no-pager --since "$since" | grep -cF -- "$secret_path" || true)" 0

# --- Story 9.12: a token to come back with, for their own passphrase alone. What the browser does with it is a test in
# real browsers: it takes a push server
browser=("${of_ella[@]}")
reenroll="-- /usr/bin/vilicus member reenroll"
root_runs "without a terminal nobody comes back" 1 member reenroll
shows "no terminal"
named=(expect "The name of the member" expect ": " send 'Ella\n' expect "to stop: " echo off)
at_a_terminal "a wrong passphrase gives no token" 1 "${named[@]}" send 'quartz umbrella ninety candle\n' \
  expect "That is not the passphrase of Ella" expect "again: " send '\n' expect "Nothing of the member was changed" $reenroll
sleep 1
before=$(main_pid $gateway)
at_a_terminal "theirs gives one, and the command ends it" 1 "${named[@]}" answer "cat $work/typed" \
  expect "https://$name/reenroll" expect "or type stop to end it: " send '\n' expect "no browser brought it" send 'stop\n' \
  expect "it was stopped. Nothing of the member was changed" $reenroll
test "$(main_pid $gateway)" != "$before" || failed "the Gateway was not started again"
gets "the member has what they had" 200 '"name":"Ella"' sign-in

# --- Story 9.10: the only adult suspends themselves at the terminal, and comes in nowhere
browser=("${of_ella[@]}")
gets "the member signs in" 200 '"name":"Ella"' sign-in
gets "and unlocks" 200 '"unlocked_minutes":60' signed POST /api/v1/unlock "$unlocks"

# --- Story 10.9, AC1, AC4 and AC5: root stops everything, which holds over a restart, and the adult resumes with their passkey
root_runs "everything is stopped" 0 killswitch
shows "Root cannot"
root_runs "vilicus status says so" 5 status
shows "The kill switch holds since"
shows "Root cannot"
does signed GET /api/v1/session
case $came in "200 "*unlocked_minutes*) failed "what they unlocked is open" ;; "200 "*) echo "ok: signed in, and locked" ;; *) failed "got '$came'" ;; esac
sudo systemctl restart vilicus.target
wait_for "the name answers" answers
gets "the member signs in again" 200 '"name":"Ella"' sign-in
gets "the switch holds over a restart" 200 '"is_kept":true' signed GET /api/v1/kill-switch
switch=$(value switch)
root_runs "and so does vilicus status" 5 status
shows "The kill switch holds since"
gets "and they unlock as before" 200 '"unlocked_minutes":60' signed POST /api/v1/unlock "$unlocks"
gets "they ask to resume" 200 request_id signed POST /api/v1/kill-switch/resume "{\"switch\":\"$switch\"}"
gets "it holds until they confirm" 200 "$switch" signed GET /api/v1/kill-switch
gets "they ask again" 200 request_id signed POST /api/v1/kill-switch/resume "{\"switch\":\"$switch\"}"
gets "and confirm with their passkey" 200 done confirm "${came#* }"
does signed GET /api/v1/kill-switch
is "nothing is stopped any more" "$came" '200 {}'
shown=$(sudo /usr/bin/vilicus status </dev/null 2>&1) || true
is "vilicus status answers, and says nothing of it" "$(echo "$shown" | grep -ciE '^Processes|kill switch')" 1
suspend="-- /usr/bin/vilicus member suspend"
root_runs "without a terminal nobody is suspended" 1 member suspend
at_a_terminal "nobody is without a yes" 1 expect "1. Ella" send '1\n' expect "NOBODY COULD LIFT IT" send 'no\n' $suspend
gets "the member is still there" 200 '"unlocked_minutes":60' signed GET /api/v1/session
at_a_terminal "the member suspends themselves" 0 expect "1. Ella" send '1\n' expect "NOBODY COULD LIFT IT" send 'yes\n' \
  expect "as it is typed: " echo off answer "cat $work/typed" expect "Ella is suspended" $suspend
does signed GET /api/v1/session
case $came in "200 "*) failed "the session goes on" ;; *) echo "ok: the session is over" ;; esac
gets "and they cannot sign in" 403 device.not_paired sign-in
at_a_terminal "nor unlock at the host" 1 expect "Enter alone" send '2\n' $hidden echo off \
  answer "cat $work/typed" expect "the member is suspended" $at_host
at_a_terminal "nor come back with their passphrase" 1 "${named[@]}" answer "cat $work/typed" expect "suspended" $reenroll
status=0
sudo /usr/bin/vilicus status </dev/null >/dev/null 2>&1 || status=$?
status_at_a_terminal "vilicus status says who" $status
shows "  Ella: locked, suspended"
sudo systemctl restart vilicus.target
wait_for "the name answers" answers
gets "nor after a restart" 403 device.not_paired sign-in
root_runs "the audit log is whole" 0 audit verify
