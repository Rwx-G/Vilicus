# Story 12.7, AC10 (R200): what D197 knows of the inside of systemd and nobody promised, each piece tried on its own on
# the systemd of the guest. All of it happens in a view of the mounts of its own, so the secret of the guest and its
# machine id stay as they are.
. "$(dirname "$0")/common.sh"

version=$(systemd-creds --version | sed -n '1s/^systemd \([0-9]*\).*/\1/p')
echo "systemd of the guest: $(systemd-creds --version | head -n 1)"
grep -qF "tried with systemd $version" "$files/packaging/README.md" ||
  failed "systemd $version is none of the versions packaging/README.md names: read the three pieces below, then add it to \
TRIED_SYSTEMD and to the README"

sudo unshare --mount --propagation private bash -s "$version" <<'SCRIPT' || failed "the inside of systemd is not what D197 rests on"
set -eu
version=$1
broken=
piece() {
  if [ "$2" = yes ]; then echo "ok: $1"; else broken=yes; echo "NO LONGER SO WITH systemd $version: $1"; fi
}
mount -t tmpfs gate /var/lib/systemd
mkdir /var/lib/systemd/gate
cd /var/lib/systemd/gate
secret=/var/lib/systemd/credential.secret
machine() { echo "$1" >machine-id; }
machine 11111111111111111111111111111111
mount --bind machine-id /etc/machine-id
seal() { printf %s "$2" | systemd-creds encrypt --with-key=host --name="$1" - - 2>/dev/null; }
opens() { test "$(systemd-creds decrypt --name="$1" "$2" - 2>/dev/null)" = "$3"; }
yes_if() { if "$@"; then echo yes; else echo no; fi; }

seal one first >one.cred
cp -p $secret kept
kind=$(base64 -d one.cred | head -c 16 | od -An -tx1 | tr -d ' \n')
piece "what is sealed under the secret begins with the id the check looks for" "$(yes_if test "$kind" = 5a1c6a86df9d4096b1d5a65e0862f19a)"

# 1: the head of the file. Of the whole file only that decides whether systemd deletes it.
length=$(stat -c %s $secret)
spoil() {
  cp -p kept $secret
  python3 - $secret "$1" <<'E'
import sys
with open(sys.argv[1], "r+b") as file:
    file.seek(int(sys.argv[2]))
    byte = file.read(1)[0]
    file.seek(int(sys.argv[2]))
    file.write(bytes([byte ^ 1]))
E
  opens one one.cred first || true
  if [ -e $secret ]; then echo stays; else echo deleted; fi
}
piece "the file is 16 bytes of the machine id and 4096 more, and is deleted when one of the 16 is another" \
  "$(yes_if test "$length $(spoil 0) $(spoil 15) $(spoil 16) $(spoil 4111)" = "4112 deleted deleted stays stays")"

# 2: the id behind the hash.
cp -p kept $secret
head=$(head -c 16 $secret | od -An -tx1 | tr -d ' \n')
hash=$(systemd-id128 machine-id --app-specific=d3acecba0dad4cdfb8c9381528936c58)
piece "those 16 bytes are the hash of the machine id under the id the check uses" "$(yes_if test "$head" = "$hash")"

# 3: the variable. The secret of the host is another one meanwhile, and does not open it.
machine 22222222222222222222222222222222
rm $secret
seal other second >other.cred
hash=$(systemd-id128 machine-id --app-specific=d3acecba0dad4cdfb8c9381528936c58)
{ python3 -c "import sys; sys.stdout.buffer.write(bytes.fromhex('$hash'))"; tail -c +17 kept; } >lent
chmod 0400 lent
before=$(sha256sum <$secret)
named=no
if ! opens one one.cred first && SYSTEMD_CREDENTIAL_SECRET=$PWD/lent opens one one.cred first && opens other other.cred second &&
  [ "$(sha256sum <$secret)" = "$before" ]; then named=yes; fi
piece "SYSTEMD_CREDENTIAL_SECRET has systemd-creds open with another file, and leaves that of the host alone" $named
[ -z "$broken" ]
SCRIPT
echo "ok: systemd $version is as D197 has it"
