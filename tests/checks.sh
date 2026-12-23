#!/usr/bin/env bash
# tests/checks.sh: runs the checks against a small web server on 127.0.0.1.
# dig, whois, nmap, crt.sh and ipinfo.io are played by stand-ins, so no question leaves the machine.
# Usage: bash tests/checks.sh        (needs python3, openssl and curl)

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
T=$(mktemp -d)
trap 'kill "$SERVER" 2>/dev/null; rm -rf "$T"' EXIT
cp -r "$ROOT/toolkit.sh" "$ROOT/lib" "$ROOT/modules" "$T/"
mkdir "$T/bin" "$T/cert"

# ── Certificates: one signed by an authority of our own with sixty names, one self-signed on a curve, one short RSA key
cd "$T/cert" || exit 1
{
  openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 90 -subj "/CN=Test Authority"
  openssl req -newkey rsa:2048 -nodes -keyout long.key -out long.csr -subj "/CN=test.example"
  { printf 'subjectAltName=DNS:test.example'; for i in {1..60}; do printf ',DNS:a-long-name-%s.test.example' "$i"; done; } > names
  openssl x509 -req -in long.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 90 -extfile names -out long.pem
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout curve.key -out curve.pem -days 90 -subj "/CN=curve.example"
  openssl req -x509 -newkey rsa:1024 -nodes -keyout short.key -out short.pem -days 5 -subj "/CN=short.example"
} 2>/dev/null

cat > "$T/server.py" <<'PY'
import http.server, ssl, sys, threading, warnings
warnings.simplefilter('ignore')
HEADERS = [('Server', 'TestServer/1.0'), ('Strict-Transport-Security', 'max-age=31536000'),
           ('Content-Security-Policy', "default-src 'self'"), ('X-Frame-Options', 'ALLOWALL'),
           ('X-Content-Type-Options', 'sniff'), ('Referrer-Policy', 'unsafe-url'), ('Set-Cookie', 'sid=1; HttpOnly')]
PAGE = b'''<html><head><title>Test page</title><meta name="generator" content="WordPress 6.4">
<script src="/jquery-3.7.1.min.js"></script></head><body>We track parcels.</body></html>'''
class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self, body=True):
        self.send_response_only(200 if self.path in ('/', '/robots.txt', '/.env') else 404)
        for name, value in HEADERS: self.send_header(name, value)
        self.end_headers()
        if body: self.wfile.write(PAGE)
    def do_HEAD(self): self.do_GET(False)
    def log_message(self, *a): pass
class Server(http.server.ThreadingHTTPServer):
    def handle_error(self, *a): pass
def serve(cert=None, old=False):
    s = Server(('127.0.0.1', 0), Page)
    if cert:
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        if old: c.set_ciphers('ALL:@SECLEVEL=0'); c.minimum_version = ssl.TLSVersion.TLSv1
        c.load_cert_chain(cert + '.pem', cert + '.key')
        s.socket = c.wrap_socket(s.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s.server_port
print(serve(), serve('long'), serve('curve'), serve('short', old=True), flush=True)
threading.Event().wait()
PY
python3 "$T/server.py" > "$T/ports" & SERVER=$!
until [[ -s "$T/ports" ]]; do kill -0 "$SERVER" 2>/dev/null || { echo "the test server did not start"; exit 1; }; sleep 0.1; done
read -r HTTP LONG CURVE SHORT < "$T/ports"

# ── Stand-ins ─────────────────────────────────────────────────────────────────
cat > "$T/bin/dig" <<'SH'
#!/usr/bin/env bash
case "$*" in
  "+short test.example"|"+short A test.example") echo 192.0.2.10 ;;
  "+short www.sub1.example") printf 'edge.example.\n192.0.2.20\n' ;;
  "+short NS test.example") echo ns1.test.example. ;;
  "+short A ns1.test.example.") echo 192.0.2.53 ;;
  "+short TXT test.example") echo '"v=spf1 +all"' ;;
  "+short www.test.example A") echo 192.0.2.10 ;;
  "+short NS leaky.example") echo ns1.leaky.example. ;;
  "AXFR leaky.example @ns1.leaky.example") echo "leaky.example. 3600 IN SOA ns1.leaky.example. admin.leaky.example. 1 7200 900 1209600 300" ;;
esac
SH
cat > "$T/bin/whois" <<'SH'
#!/usr/bin/env bash
printf 'Registrar: Example Registrar\nDomain Status: clientTransferProhibited\nRegistrant Organization: REDACTED\n'
SH
cat > "$T/bin/nmap" <<'SH'
#!/usr/bin/env bash
[[ "$*" == *"-oG -"* ]] || exit 0
printf 'Host: 127.0.0.1 ()\tStatus: Up\n'
printf 'Host: 127.0.0.1 ()\tPorts: 22/open/tcp//ssh//OpenSSH 9.6 (Ubuntu)/, 80/open/tcp//http///, 443/closed/tcp//https///\tIgnored State: closed (21)\n'
SH
cat > "$T/bin/curl" <<SH
#!/usr/bin/env bash
case "\$*" in
  *//127.0.0.1*) exec $(command -v curl) --noproxy '*' --connect-to 127.0.0.1:443:127.0.0.1:$CURVE "\$@" ;;
  *//crt.sh/*) printf '[{"name_value":"www.test.example"},{"name_value":"old.test.example\\\\nwww.test.example\\\\n*.test.example"}]' ;;
  *//ipinfo.io/192.0.2.*/json*) printf '{\n  "city": "Kuwait City",\n  "country": "KW",\n  "loc": "29.3697,47.9783",\n  "org": "AS64500 Example Net"\n}' ;;
  *) printf 000 ;;
esac
SH
# A grep without -P, like the one on macOS
cat > "$T/bin/grep" <<SH
#!/usr/bin/env bash
[[ "\$1" == -*P* ]] && { echo "grep: invalid option -- P" >&2; exit 2; }
exec $(command -v grep) "\$@"
SH
chmod +x "$T/bin/"*

# ── Helpers ───────────────────────────────────────────────────────────────────
PASSED=0; FAILED=0
# run <number> <target> [answers]: what the check prints goes to OUT, what it writes to REPORT
run() {
  rm -rf "$T/reports"
  OUT=$(printf "${3:-}" | PATH="$T/bin:$PATH" TERM=dumb bash "$T/toolkit.sh" --module "$1" "$2" 2>&1 | tr -d '\033' | sed 's/\[[0-9;]*m//g')
  REPORT=$(cat "$T"/reports/*.txt 2>/dev/null)
}
judge() { if [[ "$1" == yes ]]; then PASSED=$((PASSED+1)); else FAILED=$((FAILED+1)); echo "FAILED  $2"; fi; }
prints() { [[ "$OUT" == *"$2"* ]] && judge yes || judge no "$1: \"$2\" is missing"; }
silent() { [[ "$OUT" != *"$2"* ]] && judge yes || judge no "$1: \"$2\" should not be there"; }
writes() { [[ "$REPORT" == *"$2"* ]] && judge yes || judge no "$1: \"$2\" is not in the report"; }

# ── The target reaches every check as it was given ────────────────────────────
for n in 1 2 4; do run "$n" 127.0.0.1 '\n'; writes "check $n" $'Target  : 127.0.0.1\n'; done
for n in 3 6 7; do run "$n" test.example; writes "check $n" $'Target  : test.example\n'; done
for n in 5 8; do run "$n" "http://127.0.0.1:$HTTP"; writes "check $n" "Target: http://127.0.0.1:$HTTP"; done
run 3 '' 'test.example\n'; writes "check 3, target typed at the prompt" $'Target  : test.example\n'
silent "the path of the report" "/lib/../"
run 5 '' '\n'; prints "check 5 without a target" "No target specified."; silent "check 5 without a target" "Fetching"

# ── What each check finds ─────────────────────────────────────────────────────
run 2 127.0.0.1 '1\n'
prints "check 2" "Port 22  tcp ssh"; prints "check 2" "Port 80  tcp http"; silent "check 2" "Port 443  tcp"

run 3 test.example
prints "check 3" "ns1.test.example.  → 192.0.2.53"; prints "check 3" "SPF uses +all"

run 3 leaky.example; writes "check 3, a zone that is given away" "[FINDING] Zone transfer succeeded on ns1.leaky.example"

run 4 127.0.0.1 "$LONG\n"
prints "check 4, long certificate" "Certificate valid for"; prints "check 4, long certificate" "a-long-name-60.test.example"
prints "check 4, long certificate" "Negotiated Protocol: TLSv1.3"
silent "check 4, long certificate" "ENABLED"; silent "check 4, long certificate" "self-signed"
run 4 127.0.0.1 "$CURVE\n"
prints "check 4, curve" "self-signed"; silent "check 4, curve" "below minimum"
run 4 127.0.0.1 "$SHORT\n"
prints "check 4, old server" "TLS1 — ENABLED"; prints "check 4, old server" "Key length 1024 bits is below minimum"
run 4 127.0.0.1 "$HTTP\n"
prints "check 4, no TLS" "Could not connect"; silent "check 4, no TLS" "EXPIRED"

run 5 "http://127.0.0.1:$HTTP"
prints "check 5" "2/9 headers"; prints "check 5" "Weak: X-Frame-Options  ALLOWALL"; writes "check 5" "[WEAK] Referrer-Policy: unsafe-url"
prints "check 5" "Missing Secure flag"
prints "check 5, the line is whole" "Server banner disclosed: TestServer/1.0  [LOW]"; silent "check 5, the line is whole" $'\r'

run 6 test.example
prints "check 6" "old.test.example"; prints "check 6" "Found 2 unique domains"; silent "check 6" "*.test.example"

run 7 test.example
prints "check 7" "AS64500 Example Net"; prints "check 7" "29.3697,47.9783"; prints "check 7" "Example Registrar"
run 7 www.sub1.example
prints "check 7, alias" "www.sub1.example → 192.0.2.20"

run 8 "http://127.0.0.1:$HTTP"
prints "check 8" "Detected: WordPress"; prints "check 8" "jQuery  v3.7.1"; prints "check 8" "Title:       Test page"
silent "check 8" "Ruby on Rails"
writes "check 8" "[FINDING] Anyone can read .env"; writes "check 8" "[ACCESSIBLE] robots.txt"

run 10 '' '4\n'
prints "check 10" "Path Traversal: 2 events"; silent "check 10" "syntax error"

run 11 127.0.0.1 "yes\n$CURVE\n1\n"
for part in "Full Recon Report" "DNS Enumerator" "Whois & IP Intelligence" "SSL/TLS Analyzer" "HTTP Header Inspector" "Web Technology" "Subdomain Finder" "Port Scanner"; do writes "check 11" "$part"; done
writes "check 11" "[FINDING] Possible self-signed certificate"

echo "$PASSED passed, $FAILED failed"
[[ $FAILED -eq 0 ]]
