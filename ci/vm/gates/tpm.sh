# Story 5.7, AC2: the keys of an instance on a host with a TPM. The guest has a software one (e2e/vm).
. "$(dirname "$0")/common.sh"
. "$here/instance.sh"

systemd-analyze has-tpm2 || failed "the guest has no TPM: it was booted with VM_TPM=0"
# shellcheck disable=SC2086
at_a_terminal "the keys are sealed to the TPM" 0 expect "sealed to the TPM" expect "$zone" send 'Europe/Paris\n' \
  expect "The instance is made" $create
opens "the state it was sealed in"
is "only the Core has the instance key" "$(sudo find /run/credentials -name 'vilicus.*' -printf '%P\n' | sort | xargs)" \
  "vilicus-audit.service/vilicus.audit-key vilicus-core.service/vilicus.instance-key"
sudo systemctl stop vilicus.target

# As a boot with another state of Secure Boot does: PCR 7 is extended, and only the next boot takes it back.
before=$(household)
sudo python3 - <<'E'
import glob
import struct

# TPM2_PCR_Extend of handle 7, authorised by an empty password (TPM_RS_PW), with one SHA-256.
body = struct.pack(">I", 7) + struct.pack(">I", 9) + struct.pack(">IHBH", 0x40000009, 0, 0, 0)
body += struct.pack(">IH", 1, 0x000B) + b"\x57" * 32
with open(glob.glob("/dev/tpmrm*")[0], "r+b", buffering=0) as tpm:
    tpm.write(struct.pack(">HII", 0x8002, 10 + len(body), 0x182) + body)
    answer = tpm.read(4096)
assert struct.unpack(">I", answer[6:10]) == (0,), answer.hex()
E
begun=$(date '+%Y-%m-%d %H:%M:%S.%6N')
if sudo systemctl start $core; then failed "the Core started without its key"; fi
wait_for "what to do is said" said $core '^vilicus core: not started: the instance key of this host does not open'
wait_for "systemd says why" said $core 'status=243/CREDENTIALS'
wait_for "so does the audit writer's unit" said vilicus-audit.service '^vilicus audit: not started: the audit key'
echo "ok: neither starts, and both units say what to do"
sudo systemctl stop vilicus.target
# shellcheck disable=SC2086
at_a_terminal "the command says the same and makes nothing" 1 expect "does not open $sealed, $store/vilicus.audit-key on this host" $create
unchanged "nothing changed" "$before"
# Whoever starts over and forgets the audit key would have an audit writer that never starts.
sudo find $data $store \( -name 'core.db*' -o -name 'vilicus.instance-key' \) -delete
before=$(household)
# shellcheck disable=SC2086
at_a_terminal "no instance is made beside the audit key" 1 expect "does not open $store/vilicus.audit-key on this host" $create
unchanged "nor anything else" "$before"

# A TPM the kernel does not drive.
driver=$(readlink -f /sys/class/tpm/tpm0/device/driver)
device=$(basename "$(readlink -f /sys/class/tpm/tpm0/device)")
back() { echo "$device" | sudo tee "$driver/bind" >/dev/null 2>&1 || true; reset_units; }
trap back EXIT
echo "$device" | sudo tee "$driver/unbind" >/dev/null
sudo find $data $store -name 'core.db*' -delete -o -name 'vilicus.*' -delete -o -name 'audit.db*' -delete
before=$(household)
# shellcheck disable=SC2086
at_a_terminal "it is not passed over in silence" 1 expect "a TPM that cannot be used" send 'no\n' expect "Nothing was changed" $create
unchanged "nor is anything made" "$before"
# shellcheck disable=SC2086
at_a_terminal "a file protects the keys once the operator says so" 0 expect "a TPM that cannot be used" send 'yes\n' \
  expect "$zone" send 'Europe/Paris\n' expect "The instance is made" $create
opens "the keys of a file"
