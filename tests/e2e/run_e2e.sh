#!/bin/bash
# End to end test against a local fake Google. Needs: agy, mitmdump, openssl, python3.
#   AGY_BIN=/path/to/agy tests/e2e/run_e2e.sh [block|observe] [gzip: 0|1]
# Takes about 2-4 minutes. Everything it writes goes to $E2E_WORK (default /tmp/agy-guard-e2e).
set -u
here=$(cd "$(dirname "$0")" && pwd)
mode=${1:-block}; gz=${2:-0}
export E2E_WORK=${E2E_WORK:-/tmp/agy-guard-e2e}
export AGY_BIN=${AGY_BIN:-$(command -v agy || true)}
export PROXY_PORT=${PROXY_PORT:-3128} UP_PORT=${UP_PORT:-8771}
[ -n "$AGY_BIN" ] && [ -x "$AGY_BIN" ] || { echo "set AGY_BIN to the agy binary" >&2; exit 2; }
for t in mitmdump openssl python3; do command -v $t >/dev/null || { echo "$t not found" >&2; exit 2; }; done

mkdir -p "$E2E_WORK" && cd "$E2E_WORK" || exit 2
label=$mode-gz$gz
rm -rf up.jsonl proxy.log rules.json "guard_$label" "guard_$label-compact"; mkdir "guard_$label"

if [ ! -f fake_google.pem ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -keyout fake_google.key -out fake_google.pem -days 3 -subj "/CN=fake-google" \
    -addext "subjectAltName=DNS:oauth2.googleapis.com,DNS:www.googleapis.com,DNS:play.googleapis.com,DNS:daily-cloudcode-pa.googleapis.com,DNS:cloudcode-pa.googleapis.com" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,digitalSignature,keyCertSign" \
    -addext "extendedKeyUsage=serverAuth" 2>/dev/null || exit 2
fi
base=${SSL_CERT_FILE:-}
for p in "$base" /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/cert.pem; do
  [ -n "$p" ] && [ -f "$p" ] && { base=$p; break; }
done
cat "$base" fake_google.pem > test_base.pem

UP_TLS_CERT=fake_google.pem UP_TLS_KEY=fake_google.key EV_DELAY=1.0 UP_GZIP=$gz python3 -I "$here/fake_cloudcode.py" >/dev/null 2>up.err &
UP=$!
PROXY_USER=u:p python3 -I "$here/tiny_proxy.py" >/dev/null 2>proxy.err &
PX=$!
trap 'kill $UP $PX 2>/dev/null' EXIT
for i in $(seq 1 50); do
  (exec 3<>/dev/tcp/127.0.0.1/$UP_PORT) 2>/dev/null && (exec 3<>/dev/tcp/127.0.0.1/$PROXY_PORT) 2>/dev/null && break
  sleep 0.2
done

echo "== mode=$mode upstream-gzip=$gz work=$E2E_WORK"
AGY_GUARD_DIR=$E2E_WORK/guard_$label AGY_GUARD_MODE=$mode timeout 420 env -u PYTHONUNBUFFERED python3 -I -u "$here/e2e_guard.py"
rc=$?
if [ "$mode" = block ]; then
  echo "== compaction"
  mkdir -p "$E2E_WORK/guard_$label-compact"
  AGY_GUARD_DIR=$E2E_WORK/guard_$label-compact timeout 300 env -u PYTHONUNBUFFERED python3 -I -u "$here/e2e_compact.py" || rc=1
fi
echo "== exit status $rc (logs: $E2E_WORK/guard_$label/guard.log)"
exit $rc
