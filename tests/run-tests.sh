#!/bin/bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCANNER="$REPO_ROOT/src/scripts/security-check.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$TMP/etc/ssh" "$TMP/boot/config/shares"

cat > "$TMP/etc/shadow" <<'DATA'
root::0:0:99999:7:::
DATA
cat > "$TMP/etc/ssh/sshd-effective" <<'DATA'
port 22
permitemptypasswords yes
passwordauthentication yes
DATA
cat > "$TMP/listeners.txt" <<'DATA'
LISTEN 0 128 0.0.0.0:23 0.0.0.0:* users:(("in.telnetd",pid=1,fd=3))
LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=2,fd=3))
DATA
cat > "$TMP/boot/config/shares/media.cfg" <<'DATA'
shareExport="e"
shareSecurity="public"
shareExportNFS="e"
shareSecurityNFS="public"
DATA
cat > "$TMP/boot/config/shares/private.cfg" <<'DATA'
shareExport="e"
shareSecurity="private"
shareExportNFS="-"
shareSecurityNFS="private"
DATA
cat > "$TMP/boot/config/flash.cfg" <<'DATA'
flashExport="e"
flashSecurity="public"
DATA
cat > "$TMP/boot/config/ident.cfg" <<'DATA'
USE_SSL="no"
DATA
cat > "$TMP/etc/unraid-version" <<'DATA'
version="7.2.4"
DATA

BAD_JSON="$TMP/bad.json"
UNRAID_SECURITY_ROOT="$TMP" \
UNRAID_SECURITY_LISTENERS_FILE="$TMP/listeners.txt" \
UNRAID_SECURITY_SSHD_EFFECTIVE_FILE="$TMP/etc/ssh/sshd-effective" \
  bash "$SCANNER" > "$BAD_JSON"

python3 - "$BAD_JSON" <<'PY'
import json, sys
p=sys.argv[1]
data=json.load(open(p))
by_id={f['id']: f for f in data['findings']}
assert by_id['root-account']['status']=='fail'
assert by_id['telnet-listener']['status']=='fail'
assert by_id['ssh-empty-passwords']['status']=='fail'
assert by_id['ssh-password-auth']['status']=='warning'
assert by_id['public-smb-shares']['status']=='fail'
assert 'media' in by_id['public-smb-shares']['observed']
assert by_id['flash-share']['status']=='fail'
assert by_id['public-nfs-shares']['status']=='warning'
assert by_id['webgui-tls']['status']=='warning'
assert by_id['unraid-version']['observed']=='7.2.4'
PY

# Secure fixture
cat > "$TMP/etc/shadow" <<'DATA'
root:$6$examplehash:0:0:99999:7:::
DATA
cat > "$TMP/etc/ssh/sshd-effective" <<'DATA'
port 22
permitemptypasswords no
passwordauthentication no
DATA
cat > "$TMP/listeners.txt" <<'DATA'
LISTEN 0 128 127.0.0.1:443 0.0.0.0:* users:(("nginx",pid=4,fd=3))
DATA
cat > "$TMP/boot/config/shares/media.cfg" <<'DATA'
shareExport="e"
shareSecurity="private"
shareExportNFS="-"
shareSecurityNFS="private"
DATA
cat > "$TMP/boot/config/flash.cfg" <<'DATA'
flashExport="-"
flashSecurity="private"
DATA
cat > "$TMP/boot/config/ident.cfg" <<'DATA'
USE_SSL="yes"
DATA

GOOD_JSON="$TMP/good.json"
UNRAID_SECURITY_ROOT="$TMP" \
UNRAID_SECURITY_LISTENERS_FILE="$TMP/listeners.txt" \
UNRAID_SECURITY_SSHD_EFFECTIVE_FILE="$TMP/etc/ssh/sshd-effective" \
  bash "$SCANNER" > "$GOOD_JSON"

python3 - "$GOOD_JSON" <<'PY'
import json, sys
p=sys.argv[1]
data=json.load(open(p))
by_id={f['id']: f for f in data['findings']}
for key in ['root-account','telnet-listener','ftp-listener','ssh-listener','ssh-empty-passwords','ssh-password-auth','public-smb-shares','flash-share','public-nfs-shares','webgui-tls']:
    assert by_id[key]['status'] in ('pass','info'), (key, by_id[key])
assert by_id['webgui-tls']['status']=='pass'
assert by_id['flash-share']['status']=='pass'
PY

# Listener collection: missing evidence must be reported as unknown, never as pass.
# The secure fixture above stays in place; only the listener source changes.
expect_listeners() {
  local label="$1" json="$2" telnet="$3" ftp="$4" ssh="$5" mgmt="$6"
  python3 - "$label" "$json" "$telnet" "$ftp" "$ssh" "$mgmt" <<'PY'
import json, sys
label, path, *want = sys.argv[1:]
by_id = {f['id']: f for f in json.load(open(path))['findings']}
ids = ['telnet-listener', 'ftp-listener', 'ssh-listener', 'management-listeners']
got = [by_id[i]['status'] for i in ids]
assert got == want, (label, dict(zip(ids, got)), 'expected', want)
assert by_id['webgui-tls']['status'] == 'pass', (label, 'unrelated check changed')
PY
}

scan_with_path() {
  UNRAID_SECURITY_ROOT="$TMP" \
  UNRAID_SECURITY_SSHD_EFFECTIVE_FILE="$TMP/etc/ssh/sshd-effective" \
  PATH="$1" "$BASH" "$SCANNER"
}

# A supplied listener file that does not exist.
UNRAID_SECURITY_ROOT="$TMP" \
UNRAID_SECURITY_LISTENERS_FILE="$TMP/does-not-exist.txt" \
UNRAID_SECURITY_SSHD_EFFECTIVE_FILE="$TMP/etc/ssh/sshd-effective" \
  bash "$SCANNER" > "$TMP/missing-file.json"
expect_listeners "missing file" "$TMP/missing-file.json" unknown unknown unknown unknown

# Neither ss nor netstat is installed.
mkdir -p "$TMP/no-tools" "$TMP/stubs"
for tool in awk basename cat date grep head tail; do
  ln -s "$(command -v "$tool")" "$TMP/no-tools/$tool"
done
scan_with_path "$TMP/no-tools" > "$TMP/no-tools.json"
expect_listeners "no tools" "$TMP/no-tools.json" unknown unknown unknown unknown

# Both tools exist but fail.
printf '#!/bin/sh\nexit 1\n' > "$TMP/stubs/ss"
printf '#!/bin/sh\nexit 1\n' > "$TMP/stubs/netstat"
chmod +x "$TMP/stubs/ss" "$TMP/stubs/netstat"
scan_with_path "$TMP/stubs:$PATH" > "$TMP/failing-tools.json"
expect_listeners "failing tools" "$TMP/failing-tools.json" unknown unknown unknown unknown

# ss fails, but netstat works: use netstat's answer.
cat > "$TMP/stubs/netstat" <<'DATA'
#!/bin/sh
echo 'Active Internet connections (only servers)'
echo 'Proto Recv-Q Send-Q Local Address Foreign Address State PID/Program name'
echo 'tcp 0 0 0.0.0.0:23 0.0.0.0:* LISTEN 1/telnetd'
DATA
scan_with_path "$TMP/stubs:$PATH" > "$TMP/netstat-fallback.json"
expect_listeners "netstat fallback" "$TMP/netstat-fallback.json" fail pass pass info

# ss succeeds and finds nothing: that is real negative evidence.
printf '#!/bin/sh\nexit 0\n' > "$TMP/stubs/ss"
scan_with_path "$TMP/stubs:$PATH" > "$TMP/no-listeners.json"
expect_listeners "no listeners" "$TMP/no-listeners.json" pass pass pass info

# Share checks: unreadable settings must be unknown, but a proven problem still wins.
expect_shares() {
  local label="$1" smb="$2" nfs="$3" flash="$4"
  UNRAID_SECURITY_ROOT="$TMP" \
  UNRAID_SECURITY_LISTENERS_FILE="$TMP/listeners.txt" \
  UNRAID_SECURITY_SSHD_EFFECTIVE_FILE="$TMP/etc/ssh/sshd-effective" \
  UNRAID_SECURITY_SHARE_DIR="$TMP/case/shares" \
  UNRAID_SECURITY_FLASH_CFG="$TMP/case/flash.cfg" \
    bash "$SCANNER" > "$TMP/shares.json"
  python3 - "$label" "$TMP/shares.json" "$smb" "$nfs" "$flash" <<'PY'
import json, sys
label, path, *want = sys.argv[1:]
by_id = {f['id']: f for f in json.load(open(path))['findings']}
ids = ['public-smb-shares', 'public-nfs-shares', 'flash-share']
got = [by_id[i]['status'] for i in ids]
assert got == want, (label, dict(zip(ids, got)), 'expected', want)
PY
}

mkdir -p "$TMP/case"
expect_shares "missing directory and flash.cfg" unknown unknown unknown

mkdir "$TMP/case/shares"
printf 'flashExport="-"\n' > "$TMP/case/flash.cfg"
expect_shares "readable, no shares" pass pass pass

printf 'shareExport="e"\nshareSecurity="private"\nshareExportNFS="-"\n' > "$TMP/case/shares/ok.cfg"
expect_shares "readable, private share" pass pass pass

ln -s "$TMP/does-not-exist" "$TMP/case/shares/broken.cfg"
expect_shares "one unreadable share file" unknown unknown pass

rm "$TMP/case/shares/broken.cfg"
: > "$TMP/case/shares/empty.cfg"
expect_shares "one empty share file" unknown unknown pass

printf 'shareExport="e"\nshareSecurity="public"\nshareExportNFS="e"\nshareSecurityNFS="public"\n' > "$TMP/case/shares/open.cfg"
printf 'flashSecurity="public"\n' > "$TMP/case/flash.cfg"
expect_shares "public share beside an empty file; flash export not set" fail warning unknown

echo "All v1 scanner tests passed."
