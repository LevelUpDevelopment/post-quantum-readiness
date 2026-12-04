#!/usr/bin/env bash
# Regression test for the scan package. Run it after any change to scan.sh, a query, a rule or the handshake test.
#
#   bash run-tests.sh           scan against the mock Azure CLI, guard test, handshake test against local servers,
#                               the checklist workbook, the skill format that Claude and Codex share,
#                               and a build of the hand-off package
#   bash run-tests.sh --kql     the same, plus a Kusto syntax check of every query (needs npm and network access)
#
# Needs bash, jq, python3 and openssl. The handshake part also needs a Node.js built with OpenSSL 3.5 or later;
# without one that part is skipped and reported as SKIP.
# Nothing here touches Azure: the "az" it runs is tests/mock-az/az, and the TLS servers listen on 127.0.0.1 only.

set -u
SKILL="$(cd "$(dirname "$0")/.." && pwd)"
PKG_SRC="$SKILL/scripts/pq-azure-scan"
RUN_KQL=0
[ "${1:-}" = "--kql" ] && RUN_KQL=1

for tool in jq python3 openssl; do
  command -v "$tool" >/dev/null 2>&1 || { echo "Missing tool: $tool" >&2; exit 2; }
done

WORK="$(mktemp -d 2>/dev/null || mktemp -d -t pqtest)"
SERVER_PID=""
cleanup() { [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null; rm -rf "$WORK"; }
trap cleanup EXIT

PASS=0; FAIL=0; SKIP=0
ok()   { PASS=$((PASS + 1)); printf '  PASS  %s\n' "$1"; }
bad()  { FAIL=$((FAIL + 1)); printf '  FAIL  %s\n' "$1"; }
skip() { SKIP=$((SKIP + 1)); printf '  SKIP  %s\n' "$1"; }
check() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }

# Work on copies, so the test also passes when the skill folder is read-only.
cp -R "$PKG_SRC" "$WORK/pkg"
mkdir -p "$WORK/bin" "$WORK/run" "$WORK/certs"
cp "$SKILL/tests/mock-az/az" "$WORK/bin/az"
chmod +x "$WORK/bin/az"
openssl req -x509 -newkey rsa:2048 -nodes -keyout /dev/null -subj "/CN=mock.example.test" -days 30 -outform DER 2>/dev/null \
  | openssl base64 -A > "$WORK/bin/test-cert.b64"
export MOCK_LOG="$WORK/mock.log" MOCK_STATE="$WORK/mock-state"
MOCK_PATH="$WORK/bin:$PATH"

# ---- 1. lint --------------------------------------------------------------------------------
echo "1. Lint"
if command -v shellcheck >/dev/null 2>&1; then
  check "shellcheck is clean on scan.sh and tls-handshake-test.sh" shellcheck "$WORK/pkg/scan.sh" "$WORK/pkg/tls-handshake-test.sh"
else
  skip "shellcheck is not installed"
fi
check "scan.sh parses" bash -n "$WORK/pkg/scan.sh"
check "tls-handshake-test.sh parses" bash -n "$WORK/pkg/tls-handshake-test.sh"
check "make-workbook.py parses and the checklist template is valid JSON" \
  python3 -I -c "import ast, json, sys; ast.parse(open(sys.argv[1]).read()); json.load(open(sys.argv[2], encoding='utf-8'))" \
  "$WORK/pkg/lib/make-workbook.py" "$WORK/pkg/lib/checklist-template.json"
if grep -rlI $'\r' "$WORK/pkg" >/dev/null 2>&1; then bad "no Windows line endings in the package"; else ok "no Windows line endings in the package"; fi

# ---- 2. scan against the mock Azure CLI -----------------------------------------------------
echo "2. Scan against the mock Azure CLI"
( cd "$WORK/run" && PATH="$MOCK_PATH" bash "$WORK/pkg/scan.sh" --yes > "$WORK/scan.log" 2>&1 )
SCAN_RC=$?
R="$(find "$WORK/run" -maxdepth 1 -type d -name 'pq-azure-scan-results-*' | head -1)"
if [ "$SCAN_RC" -eq 0 ] && [ -n "$R" ]; then ok "scan finished and wrote a results folder"; else bad "scan finished and wrote a results folder (see $WORK/scan.log)"; fi

if [ -n "$R" ]; then
  NQ="$(find "$WORK/pkg/queries" -name '*.kql' | wc -l | tr -d ' ')"
  check "summary reports $NQ queries run and exactly 1 failed (the mock fails one on purpose)" \
    grep -q "Inventory queries: $NQ run, 1 failed" "$R/summary.txt"
  check "a failed query is logged and does not stop the scan" grep -q '^query 63-iot-hubs' "$R/errors.log"
  check "paging: all 3 storage accounts arrive across two pages" test "$(jq 'length' "$R/graph/43-storage-accounts.json")" = "3"
  check "throttling: a 429 reply is retried" test "$(jq 'length' "$R/graph/36b-arc-servers.json")" = "1"
  check "a vault that denies access is logged, and the other vault is still read" \
    bash -c "grep -q '^vault kv-two keys' '$R/errors.log' && jq -e 'map(select(.vault == \"kv-one\" and .error == null)) | length >= 5' '$R/detail/key-vault-keys.json'"
  check "RSA key sizes are worked out (2048, 4096, and 3072 with a leading zero byte)" \
    jq -e '[.[] | select(.rsaBits != null) | .rsaBits] | sort == [2048, 3072, 4096]' "$R/detail/key-vault-keys.json"
  check "the public modulus is not kept in the results" bash -c "! grep -q '\"n\":' '$R/detail/key-vault-keys.json'"
  check "the certificate body is not kept, but its signature algorithm is" \
    bash -c "! grep -q '\"cer\"' '$R/detail/key-vault-certificates.json' && grep -q 'sha256WithRSAEncryption' '$R/detail/key-vault-certificates.json'"
  check "fields outside the chosen list never reach the results" bash -c "! grep -rq 'SHOULD-NOT-APPEAR' '$R'"
  check "the hostname list has live hosts and leaves out wildcards, stopped apps and internal apps" \
    bash -c "grep -qx 'app-http.azurewebsites.net' '$R/endpoints.txt' && grep -qx 'www.example.test' '$R/endpoints.txt' && ! grep -q 'wild' '$R/endpoints.txt' && ! grep -q 'app-denied' '$R/endpoints.txt' && ! grep -q 'ca-internal' '$R/endpoints.txt'"
  check "every JSON result has a CSV twin when it has rows" test -s "$R/graph/43-storage-accounts.csv"
  if command -v zip >/dev/null 2>&1; then check "the results zip is written" test -s "$R.zip"; else skip "zip is not installed"; fi
  check "the mock saw no command it did not expect" bash -c "! grep -q '^UNEXPECTED' '$MOCK_LOG'"

  if python3 -I - "$WORK/pkg/scan.sh" "$MOCK_LOG" > "$WORK/allow.txt" 2>&1 <<'PY'
import json, re, sys
src = open(sys.argv[1]).read()
allowed = {l.strip() for l in re.search(r"ALLOWED_COMMANDS='(.*?)'", src, re.S).group(1).splitlines() if l.strip()}
seen = set()
for line in open(sys.argv[2]):
    if line.startswith("UNEXPECTED"):
        continue
    path = []
    for a in json.loads(line):
        if a.startswith("-"):
            break
        path.append(a)
    seen.add(" ".join(path))
extra = seen - allowed
print("outside the allowlist:", sorted(extra))
sys.exit(1 if extra else 0)
PY
  then ok "every command that reached the Azure CLI is on the allowlist"; else bad "every command that reached the Azure CLI is on the allowlist ($(cat "$WORK/allow.txt"))"; fi

  if python3 -I - "$R/first-pass-findings.csv" > "$WORK/findings.txt" 2>&1 <<'PY'
import csv, sys
rows = list(csv.reader(open(sys.argv[1])))
problems = []
if any(len(r) != 18 for r in rows):
    problems.append("not every row has 18 columns")
got = {(r[0], r[1]) for r in rows[1:]}
names = {r[1] for r in rows[1:]}
expect = [
    ("High", "stbadone"), ("High", "cache-plain"), ("High", "re-old"), ("High", "amr/default"), ("High", "app-http"),
    ("High", "ca-insecure"), ("High", "nsg1 / ssh-open"), ("High", "nsg1 / range"), ("High", "nsg1 / any"),
    ("High", "vpn-weak"), ("High", "fd-classic"), ("High", "pg1"),
    ("Medium", "kv-one / rsa2048"), ("Medium", "kv-one / ec256"), ("Medium", "kv-one / api-p256"), ("Medium", "vpn-g24"),
    ("Medium", "vpn-g14"), ("Medium", "vpn-default"), ("Medium", "agw-old"), ("Medium", "apim1"),
    ("Medium", "aadds.example.test"), ("Medium", "vm-a"), ("Medium", "key-p256"), ("Medium", "cos1"), ("Medium", "stold"),
    ("Medium", "old.example.test"), ("Medium", "my1"), ("Medium", "acradmin"), ("Medium", "nsg1 / alt-web"),
    ("Low", "kv-one / ec384"), ("Low", "kv-one / rsa4096"), ("Low", "kv-one / certkey"),
    ("Low", "kv-one / web-rsa2048-expired"), ("Low", "kv-one / root-rsa4096"), ("Low", "vpn-good"), ("Low", "vm-ade"),
    ("Low", "aks-old"), ("Low", "agw-nopolicy"), ("Low", "vm-b"), ("Low", "key-p384"),
]
for e in expect:
    if e not in got:
        problems.append("missing: %s %s" % e)
for clean in ["nsg1 / web", "nsg1 / https-only", "aks-new", "agw-good", "stgood", "acrok", "func-ok", "vm-win"]:
    if clean in names:
        problems.append("should not be flagged: " + clean)
order = [r[0] for r in rows[1:]]
if order != sorted(order, key=["High", "Medium", "Low"].index):
    problems.append("rows are not sorted High, Medium, Low")
print("; ".join(problems))
sys.exit(1 if problems else 0)
PY
  then ok "first-pass findings: 18 columns, the expected rows, nothing clean flagged, sorted by priority"
  else bad "first-pass findings ($(cat "$WORK/findings.txt"))"; fi

  WB="$R/Post-Quantum-Readiness-Checklist.xlsx"
  check "the scan writes the checklist workbook and names it in the summary" \
    bash -c "test -s '$WB' && grep -q '^Checklist workbook: Post-Quantum-Readiness-Checklist.xlsx' '$R/summary.txt' && grep -q 'Checklist: .*Post-Quantum-Readiness-Checklist.xlsx' '$WORK/scan.log'"
  if python3 -I "$SKILL/tests/xlsx_check.py" filled "$WB" "$R" 0 > "$WORK/wb.txt" 2>&1
  then ok "the workbook has the five tabs, the 55 checks, and every finding of the scan on the Findings tab"
  else bad "checklist workbook after the scan ($(cat "$WORK/wb.txt"))"; fi
  if command -v zip >/dev/null 2>&1; then
    check "the results zip holds the workbook" \
      python3 -I -c "import sys, zipfile; sys.exit(0 if any(n.endswith('/Post-Quantum-Readiness-Checklist.xlsx') for n in zipfile.ZipFile(sys.argv[1]).namelist()) else 1)" "$R.zip"
  fi
fi

# ---- 3. the read-only guard -----------------------------------------------------------------
echo "3. Read-only guard"
cp -R "$PKG_SRC" "$WORK/guardpkg"
if python3 -I - "$WORK/guardpkg/scan.sh" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
marker = 'STARTED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"'
if marker not in s:
    sys.exit(1)
inject = marker + '''
for bad in "keyvault secret show --vault-name v --name s" "storage account keys list -n x" "webapp config appsettings list --ids x" "keyvault key delete --id x" "group delete -n rg --yes" "rest --method post --url https://x" "account get-access-token"; do
  # shellcheck disable=SC2086
  az_ro $bad >/dev/null 2>&1; echo "GUARD rc=$?"
done
exit 0
'''
open(p, "w").write(s.replace(marker, inject))
PY
then
  : > "$MOCK_LOG"
  ( cd "$WORK/run" && PATH="$MOCK_PATH" bash "$WORK/guardpkg/scan.sh" --yes > "$WORK/guard.log" 2>&1 )
  check "seven commands outside the allowlist are all refused" test "$(grep -c '^GUARD rc=97$' "$WORK/guard.log")" = "7"
  check "none of them reached the Azure CLI" bash -c "! grep -Eq 'secret\", \"show|keys\", \"list|appsettings|delete|\"rest\"|get-access-token' '$MOCK_LOG'"
else
  bad "could not find the injection point in scan.sh (the guard test needs the STARTED= line)"
fi
if ( cd "$WORK/run" && PATH="$MOCK_PATH" bash "$WORK/pkg/scan.sh" </dev/null > "$WORK/notty.log" 2>&1 ); then
  bad "without --yes and without a keyboard the scan refuses to start"
else
  check "without --yes and without a keyboard the scan refuses to start" grep -q 'Run with --yes' "$WORK/notty.log"
fi

# ---- 4. handshake test against local servers --------------------------------------------------
echo "4. Handshake test"
BASE=$((20000 + RANDOM % 20000))
NODE_OK=0
if command -v node >/dev/null 2>&1; then
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/certs/rsa2048.key.pem" -out "$WORK/certs/rsa2048.crt.pem" -subj "/O=Mock CA/CN=localhost" -days 30 2>/dev/null
  openssl req -x509 -newkey rsa:3072 -nodes -keyout "$WORK/certs/rsa3072.key.pem" -out "$WORK/certs/rsa3072.crt.pem" -subj "/CN=localhost" -days 30 -sha384 2>/dev/null
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$WORK/certs/ec256.key.pem" -out "$WORK/certs/ec256.crt.pem" -subj "/CN=localhost" -days 30 2>/dev/null
  node "$SKILL/tests/tls-servers.js" "$WORK/certs" "$BASE" > "$WORK/servers.log" 2>&1 &
  SERVER_PID=$!
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    grep -Eq 'READY|UNSUPPORTED' "$WORK/servers.log" 2>/dev/null && break
    sleep 0.5
  done
  grep -q 'READY' "$WORK/servers.log" 2>/dev/null && NODE_OK=1
fi

if [ "$NODE_OK" -eq 1 ]; then
  mkdir -p "$WORK/hs/pq-azure-scan-results-TEST"
  HS="$WORK/hs/pq-azure-scan-results-TEST"
  if [ -n "$R" ]; then cp "$R/first-pass-findings.csv" "$R/manifest.json" "$R/errors.log" "$HS/" 2>/dev/null; fi
  {
    printf '# test list\r\n'
    printf 'localhost:%s\r\n' "$BASE"
    printf 'https://localhost:%s/some/path\n' "$((BASE + 1))"
    printf '  localhost:%s  \n\n' "$((BASE + 2))"
    printf 'localhost:%s   # inline comment\n' "$((BASE + 4))"
    printf 'localhost:%s\nlocalhost:%s\n127.0.0.1:1\nbad host name\n' "$((BASE + 5))" "$((BASE + 3))"
  } > "$WORK/hs/pq-azure-scan-results-TEST/endpoints.txt"
  CONNECT_TIMEOUT=5 bash "$WORK/pkg/tls-handshake-test.sh" "$WORK/hs/pq-azure-scan-results-TEST/endpoints.txt" > "$WORK/hs.log" 2>&1
  if python3 -I - "$WORK/hs/pq-azure-scan-results-TEST/tls-handshake-results.csv" "$BASE" > "$WORK/hs.txt" 2>&1 <<'PY'
import csv, sys
rows = {int(d["port"]): d for d in csv.DictReader(open(sys.argv[1]))}
b = int(sys.argv[2])
problems = []
def want(port, **kv):
    d = rows.get(port)
    if d is None:
        problems.append("no row for port offset %d" % (port - b)); return
    for k, v in kv.items():
        allowed = v if isinstance(v, tuple) else (v,)
        if d[k] not in allowed:
            problems.append("offset %d: %s is %r, wanted %r" % (port - b, k, d[k], v))
tested = rows.get(b, {}).get("X25519MLKEM768") in ("yes", "no")
want(b, reachable="yes", tls_version="TLSv1.3", tls_1_3="yes", tls_1_2="yes", tls_1_1="no", certificate_key="RSA 2048",
     certificate_signature="sha256WithRSAEncryption")
want(b + 1, tls_version="TLSv1.3", certificate_key="EC P-256")
want(b + 2, tls_version="TLSv1.2", tls_1_3="no", tls_1_2="yes", certificate_key="RSA 3072", certificate_signature="sha384WithRSAEncryption")
for p in (b, b + 1, b + 2):
    if not rows.get(p, {}).get("key_exchange_this_client_got"):
        problems.append("offset %d: the key exchange this client got is empty" % (p - b))
want(b + 3, reachable="yes", tls_version="", post_quantum_status="Unconfirmed")
want(b + 5, tls_1_0=("yes", "not tested"), tls_1_1=("yes", "not tested"))
want(1, reachable="no")
if tested:
    want(b, SecP384r1MLKEM1024="yes", X25519MLKEM768="yes", SecP256r1MLKEM768="yes", post_quantum_status="PQ hybrid on", meets_nsa_key_size="yes")
    want(b + 1, SecP384r1MLKEM1024="no", X25519MLKEM768="no", SecP256r1MLKEM768="no", post_quantum_status="Quantum-vulnerable", meets_nsa_key_size="no")
    want(b + 2, post_quantum_status="Quantum-vulnerable")
    want(b + 4, SecP384r1MLKEM1024="no", X25519MLKEM768="yes", SecP256r1MLKEM768="no", post_quantum_status="PQ hybrid on", meets_nsa_key_size="no")
else:
    problems.append("post-quantum groups were not tested even though Node offers them")
if len(rows) != 7:
    problems.append("expected 7 rows, got %d" % len(rows))
print("; ".join(problems))
sys.exit(1 if problems else 0)
PY
  then ok "handshake results are right for all seven hosts (hybrid, classical, TLS 1.2 only, legacy, not TLS, unreachable)"
  else bad "handshake results ($(cat "$WORK/hs.txt"))"; fi
  check "the tool used for the post-quantum test is named" grep -q 'Post-quantum test with: .*OpenSSL' "$WORK/hs.log"
  check "a line that is not a hostname is skipped" grep -q 'skipped (not a hostname)' "$WORK/hs.log"
  if [ -f "$HS/first-pass-findings.csv" ]; then
    if grep -q '^Checklist: .*hostnames added' "$WORK/hs.log" \
       && python3 -I "$SKILL/tests/xlsx_check.py" filled "$HS/Post-Quantum-Readiness-Checklist.xlsx" "$HS" 7 > "$WORK/wb-hs.txt" 2>&1
    then ok "the handshake test adds one row per host to the workbook and keeps the scan's rows"
    else bad "checklist workbook after the handshake test ($(cat "$WORK/wb-hs.txt" 2>/dev/null))"; fi
    if command -v zip >/dev/null 2>&1; then
      check "the refreshed results zip holds the workbook" \
        python3 -I -c "import sys, zipfile; sys.exit(0 if any(n.endswith('/Post-Quantum-Readiness-Checklist.xlsx') for n in zipfile.ZipFile(sys.argv[1]).namelist()) else 1)" "$HS.zip"
    fi
  fi
  # OpenSSL 3.5 prints "Peer Temp Key" where older versions print "Server Temp Key". This stand-in relabels the line.
  cat > "$WORK/bin/openssl-peer" <<SH
#!/usr/bin/env bash
set -o pipefail
"$(command -v openssl)" "\$@" | sed 's/^Server Temp Key:/Peer Temp Key:/'
SH
  chmod +x "$WORK/bin/openssl-peer"
  OPENSSL="$WORK/bin/openssl-peer" CONNECT_TIMEOUT=5 bash "$WORK/pkg/tls-handshake-test.sh" "$WORK/hs/pq-azure-scan-results-TEST/endpoints.txt" > "$WORK/hs3.log" 2>&1
  check "the key exchange is read when OpenSSL labels the line Peer Temp Key, as 3.5 does" \
    python3 -I -c "import csv, sys; rows = {d['port']: d for d in csv.DictReader(open(sys.argv[1]))}; sys.exit(0 if rows[sys.argv[2]]['key_exchange_this_client_got'] else 1)" "$WORK/hs/pq-azure-scan-results-TEST/tls-handshake-results.csv" "$BASE"
  NODE=/nonexistent OPENSSL="$(command -v openssl)" CONNECT_TIMEOUT=5 bash "$WORK/pkg/tls-handshake-test.sh" "$WORK/hs/pq-azure-scan-results-TEST/endpoints.txt" > "$WORK/hs2.log" 2>&1
  if grep -q 'Post-quantum test with: not tested' "$WORK/hs2.log"; then
    check "with no capable tool the post-quantum columns say not tested and the rest still runs" \
      bash -c "grep -q 'cannot offer the hybrid groups' '$WORK/hs2.log' && grep -q 'Unconfirmed' '$WORK/hs2.log'"
  else
    skip "this OpenSSL can offer hybrid groups itself, so the 'no tool available' path cannot be shown here"
  fi
else
  skip "handshake test: needs a Node.js built with OpenSSL 3.5 or later to run the local hybrid servers"
fi

# ---- 5. checklist workbook ---------------------------------------------------------------------
echo "5. Checklist workbook"
mkdir -p "$WORK/wb"
if python3 -I "$WORK/pkg/lib/make-workbook.py" --out "$WORK/wb/blank.xlsx" > /dev/null 2> "$WORK/wb-blank.txt" \
   && python3 -I "$SKILL/tests/xlsx_check.py" blank "$WORK/wb/blank.xlsx" >> "$WORK/wb-blank.txt" 2>&1
then ok "a blank checklist can be built: five tabs, 55 checks, dropdowns, one formula"
else bad "blank checklist ($(cat "$WORK/wb-blank.txt"))"; fi
if python3 -I "$SKILL/tests/xlsx_check.py" same "$WORK/wb/blank.xlsx" "$PKG_SRC/Post-Quantum-Readiness-Checklist.xlsx" > "$WORK/wb-same.txt" 2>&1
then ok "the blank checklist kept in the package matches the template"
else bad "the blank checklist in the package is out of date; rebuild it with lib/make-workbook.py --out ($(cat "$WORK/wb-same.txt"))"; fi
if python3 -I "$SKILL/tests/xlsx_check.py" hostile "$WORK/pkg/lib/make-workbook.py" "$WORK/wb" > "$WORK/wb-hostile.txt" 2>&1
then ok "text that looks like a formula or carries control characters stays plain text in the workbook"
else bad "workbook with hostile input ($(cat "$WORK/wb-hostile.txt"))"; fi
SIBLING="$SKILL/../post-quantum-aws-scan"
if [ -d "$SIBLING/scripts/pq-aws-scan/lib" ]; then
  check "the workbook builder, checklist text, workbook checker and handshake test are the same files as in the AWS package" \
    bash -c "cmp -s '$PKG_SRC/lib/make-workbook.py' '$SIBLING/scripts/pq-aws-scan/lib/make-workbook.py' && cmp -s '$PKG_SRC/lib/checklist-template.json' '$SIBLING/scripts/pq-aws-scan/lib/checklist-template.json' && cmp -s '$PKG_SRC/tls-handshake-test.sh' '$SIBLING/scripts/pq-aws-scan/tls-handshake-test.sh' && cmp -s '$SKILL/tests/xlsx_check.py' '$SIBLING/tests/xlsx_check.py'"
else
  skip "the AWS package is not beside this one, so the shared files cannot be compared"
fi
cp -R "$PKG_SRC" "$WORK/nowbpkg"
rm -f "$WORK/nowbpkg/lib/make-workbook.py"
mkdir -p "$WORK/run2"
( cd "$WORK/run2" && PATH="$MOCK_PATH" bash "$WORK/nowbpkg/scan.sh" --yes --skip-entra --skip-keyvault > "$WORK/scan2.log" 2>&1 )
R2="$(find "$WORK/run2" -maxdepth 1 -type d -name 'pq-azure-scan-results-*' | head -1)"
check "when the workbook cannot be built the scan still finishes and says so" \
  bash -c "test -n '$R2' && grep -q '^Checklist workbook: not written' '$R2/summary.txt' && test -s '$R2/first-pass-findings.csv' && grep -q 'was not written' '$WORK/scan2.log'"

# ---- 6. skill format for Claude and Codex -----------------------------------------------------
echo "6. Skill format for Claude and Codex"
if python3 -I "$SKILL/tests/skill_format_check.py" "$SKILL" > "$WORK/format.txt" 2>&1
then ok "SKILL.md and agents/openai.yaml meet the rules Claude and Codex share (name, one-line description within 1,024 characters, no extra keys)"
else bad "skill format ($(cat "$WORK/format.txt"))"; fi
check "AGENTS.md in the package gives an agent the rules and both commands" \
  bash -c "grep -q 'ALLOWED_COMMANDS' '$PKG_SRC/AGENTS.md' && grep -q 'bash scan.sh' '$PKG_SRC/AGENTS.md' && grep -q 'bash tls-handshake-test.sh' '$PKG_SRC/AGENTS.md' && grep -q 'az account show' '$PKG_SRC/AGENTS.md'"

# ---- 7. hand-off package ---------------------------------------------------------------------
echo "7. Hand-off package"
unpack() { python3 -I -c "import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])" "$1" "$2"; }
if command -v zip >/dev/null 2>&1; then
  mkdir -p "$WORK/out" "$WORK/out2" "$WORK/unz" "$WORK/unz/inner" "$WORK/unz2"
  if bash "$SKILL/scripts/build-package.sh" "$WORK/out" > /dev/null 2>&1 && unpack "$WORK/out/pq-azure-scan.zip" "$WORK/unz" 2>/dev/null; then
    check "the package zip holds the scan, the readme, AGENTS.md and this skill" \
      bash -c "test -f '$WORK/unz/pq-azure-scan/scan.sh' && test -f '$WORK/unz/pq-azure-scan/README.md' && test -s '$WORK/unz/pq-azure-scan/AGENTS.md' && test -s '$WORK/unz/pq-azure-scan/post-quantum-azure-scan.skill'"
    check "the package zip holds the blank checklist and what the scan needs to fill it in" \
      bash -c "python3 -I '$SKILL/tests/xlsx_check.py' blank '$WORK/unz/pq-azure-scan/Post-Quantum-Readiness-Checklist.xlsx' && test -f '$WORK/unz/pq-azure-scan/lib/make-workbook.py' && test -f '$WORK/unz/pq-azure-scan/lib/checklist-template.json'"
    if unpack "$WORK/unz/pq-azure-scan/post-quantum-azure-scan.skill" "$WORK/unz/inner" 2>/dev/null; then
      check "the skill inside the package has SKILL.md and the same scan.sh" \
        bash -c "test -f '$WORK/unz/inner/post-quantum-azure-scan/SKILL.md' && cmp -s '$PKG_SRC/scan.sh' '$WORK/unz/inner/post-quantum-azure-scan/scripts/pq-azure-scan/scan.sh'"
      check "the skill inside the package does not contain another copy of itself" \
        bash -c "! find '$WORK/unz/inner' -name '*.skill' | grep -q ."
      # The readme's install step for Codex: unpack the .skill file into the skills folder.
      CODEX_SKILLS="$WORK/codex-home/.agents/skills"
      mkdir -p "$CODEX_SKILLS"
      if command -v unzip >/dev/null 2>&1; then unzip -q "$WORK/unz/pq-azure-scan/post-quantum-azure-scan.skill" -d "$CODEX_SKILLS" 2>/dev/null
      else unpack "$WORK/unz/pq-azure-scan/post-quantum-azure-scan.skill" "$CODEX_SKILLS" 2>/dev/null; fi
      if python3 -I "$SKILL/tests/skill_format_check.py" "$CODEX_SKILLS/post-quantum-azure-scan" post-quantum-azure-scan > "$WORK/format2.txt" 2>&1 \
         && bash "$CODEX_SKILLS/post-quantum-azure-scan/scripts/pq-azure-scan/scan.sh" --help > /dev/null 2>&1
      then ok "unpacked into a Codex skills folder it sits at post-quantum-azure-scan/SKILL.md, passes the format check and its scan starts"
      else bad "skill unpacked into a Codex skills folder ($(cat "$WORK/format2.txt" 2>/dev/null))"; fi
    else
      bad "the skill inside the package can be unpacked"
    fi
  else
    bad "build-package.sh writes pq-azure-scan.zip"
  fi
  if bash "$SKILL/scripts/build-package.sh" "$WORK/out2" --no-skill > /dev/null 2>&1 && unpack "$WORK/out2/pq-azure-scan.zip" "$WORK/unz2" 2>/dev/null; then
    check "--no-skill leaves the skill out" bash -c "test -f '$WORK/unz2/pq-azure-scan/scan.sh' && ! test -e '$WORK/unz2/pq-azure-scan/post-quantum-azure-scan.skill'"
  else
    bad "build-package.sh --no-skill writes pq-azure-scan.zip"
  fi
else
  skip "zip is not installed, so the hand-off package cannot be built here"
fi

# ---- 8. optional Kusto check -----------------------------------------------------------------
if [ "$RUN_KQL" -eq 1 ]; then
  echo "8. Kusto syntax check"
  mkdir -p "$WORK/kql"
  if ( cd "$WORK/kql" && npm init -y >/dev/null 2>&1 && npm install @kusto/language-service-next >/dev/null 2>&1 ); then
    if node "$SKILL/tests/check-kql.js" "$WORK/kql/node_modules/@kusto/language-service-next" "$WORK/pkg/queries" > "$WORK/kql.log" 2>&1; then
      ok "$(tail -1 "$WORK/kql.log")"
    else
      bad "Kusto check: $(grep -v 'queries checked' "$WORK/kql.log" | head -5 | tr '\n' ' ')"
    fi
  else
    skip "could not install the Kusto language service (no npm or no network)"
  fi
fi

echo
echo "$PASS passed, $FAIL failed, $SKIP skipped"
[ "$FAIL" -eq 0 ]
