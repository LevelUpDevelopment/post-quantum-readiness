#!/usr/bin/env bash
# shellcheck disable=SC2016  # jq filters below use $ on purpose inside single quotes
# Regression test for the AWS scan package. Run it after any change to scan.sh, a check, a rule or the handshake test.
#
#   bash run-tests.sh     scan against the mock AWS CLI, guard test, handshake test against local servers,
#                         the checklist workbook,
#                         and a build of the hand-off package
#
# Needs bash, jq, python3 and openssl. The handshake part also needs a Node.js built with OpenSSL 3.5 or later;
# without one that part is skipped and reported as SKIP.
# Nothing here touches AWS: the "aws" it runs is tests/mock-aws/aws, and the TLS servers listen on 127.0.0.1 only.
#
# The mock returns the sensitive fields the real API returns (VPN pre-shared keys, Lambda environment variables,
# CloudFront origin headers, Amplify environment variables, access key ids, bucket policy text), each carrying
# the marker SHOULD-NOT-APPEAR. The most important check below is that the marker is nowhere in the results.

set -u
SKILL="$(cd "$(dirname "$0")/.." && pwd)"
PKG_SRC="$SKILL/scripts/pq-aws-scan"

for tool in jq python3 openssl; do
  command -v "$tool" >/dev/null 2>&1 || { echo "Missing tool: $tool" >&2; exit 2; }
done

WORK="$(mktemp -d 2>/dev/null || mktemp -d -t pqtest)"
SERVER_PID=""
cleanup() { [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null; chmod -R u+w "$WORK" 2>/dev/null; rm -rf "$WORK"; }
trap cleanup EXIT

PASS=0; FAIL=0; SKIP=0
ok()   { PASS=$((PASS + 1)); printf '  PASS  %s\n' "$1"; }
bad()  { FAIL=$((FAIL + 1)); printf '  FAIL  %s\n' "$1"; }
skip() { SKIP=$((SKIP + 1)); printf '  SKIP  %s\n' "$1"; }
check() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }

# Work on copies, so the test also passes when the skill folder is read-only.
cp -R "$PKG_SRC" "$WORK/pkg"
chmod -R u+w "$WORK/pkg"
mkdir -p "$WORK/bin" "$WORK/run" "$WORK/certs"
cp "$SKILL/tests/mock-aws/aws" "$WORK/bin/aws"
chmod +x "$WORK/bin/aws"
export MOCK_LOG="$WORK/mock.log"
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

if python3 -I - "$WORK/pkg" > "$WORK/checks.txt" 2>&1 <<'PY'
import os, re, subprocess, sys
pkg = sys.argv[1]
src = open(os.path.join(pkg, "scan.sh")).read()
allowed = {l.strip() for l in re.search(r"ALLOWED_COMMANDS='(.*?)'", src, re.S).group(1).splitlines() if l.strip()}
problems = []
for name in sorted(os.listdir(os.path.join(pkg, "checks"))):
    text = open(os.path.join(pkg, "checks", name)).read().splitlines()
    fields = {l.split(":", 1)[0]: l.split(":", 1)[1].strip() for l in text[1:] if ":" in l}
    if not text or not text[0].startswith("# "):
        problems.append(name + ": first line is not a description")
    if fields.get("scope") not in ("regional", "global"):
        problems.append(name + ": scope must be regional or global")
    if fields.get("command") not in allowed:
        problems.append(name + ": command is not on the allowlist: " + str(fields.get("command")))
    rows = fields.get("rows", "")
    r = subprocess.run(["jq", "-c", "(%s) | . + {region: \"x\"}" % rows], input="{}", capture_output=True, text=True)
    if not rows or r.returncode != 0:
        problems.append(name + ": rows filter does not compile")
print("; ".join(problems))
sys.exit(1 if problems else 0)
PY
then ok "every check file has a description, a scope, an allowlisted command and a row filter that compiles"
else bad "check files ($(cat "$WORK/checks.txt"))"; fi

# ---- 2. scan against the mock AWS CLI -------------------------------------------------------
echo "2. Scan against the mock AWS CLI"
( cd "$WORK/run" && PATH="$MOCK_PATH" bash "$WORK/pkg/scan.sh" --yes > "$WORK/scan.log" 2>&1 )
SCAN_RC=$?
R="$(find "$WORK/run" -maxdepth 1 -type d -name 'pq-aws-scan-results-*' | head -1)"
if [ "$SCAN_RC" -eq 0 ] && [ -n "$R" ]; then ok "scan finished and wrote a results folder"; else bad "scan finished and wrote a results folder (see $WORK/scan.log)"; fi

if [ -n "$R" ]; then
  NC="$(find "$WORK/pkg/checks" -name '*.check' | wc -l | tr -d ' ')"
  check "summary reports $NC checks run and exactly 1 failed (the mock denies one on purpose)" \
    grep -q "Checks: $NC run, 1 failed somewhere" "$R/summary.txt"
  check "a denied call is logged with its region and does not stop the scan" grep -q '^57-msk-clusters in eu-west-1' "$R/errors.log"
  check "a service that is not offered in a region goes to notes.log, not errors.log" \
    bash -c "grep -q '^27-app-runner-services in eu-west-1' '$R/notes.log' && ! grep -q 'app-runner' '$R/errors.log'"
  check "rows from every region are merged into one file, each carrying its region" \
    jq -e 'length == 4 and ([.[].region] | unique == ["us-east-1", "us-east-2"])' "$R/inventory/20-load-balancers.json"
  check "all three regions were scanned" jq -e '.regions == ["eu-west-1", "us-east-1", "us-east-2"]' "$R/manifest.json"
  check "each group of regions is announced when it starts" grep -q '^    started: eu-west-1 us-east-1 us-east-2$' "$WORK/scan.log"
  check "AWS's own KMS aliases that point to no key are left out, and every other alias is kept" \
    jq -e '[.[].alias] | sort == ["alias/aws/s3", "alias/orphan", "alias/signing"]' "$R/inventory/41-kms-aliases.json"
  check "SENSITIVE FIELDS: nothing the scan did not name reaches the results (pre-shared keys, environment variables, headers, key ids, policy text)" \
    bash -c "! grep -rq 'SHOULD-NOT-APPEAR' '$R'"
  check "VPN tunnels keep their algorithm lists and nothing else" \
    jq -e '.[] | select(.id == "vpn-weak") | .tunnels[0] | (keys | sort) == ["ikeVersions","outsideIp","phase1DhGroups","phase1Encryption","phase1Integrity","phase2DhGroups","phase2Encryption","phase2Integrity"] and .phase1DhGroups == [2, 14]' "$R/inventory/11-vpn-connections.json"
  check "KMS rotation is read as on, off or not applicable" \
    jq -e '(map({(.keyId): .rotationEnabled}) | add) as $m | $m["key-rot"] == true and $m["key-sym"] == false and $m["key-rsa"] == null and $m["key-aws"] == null' "$R/detail/kms-key-details.json"
  check "a key that denies access is logged, and the other keys are still read" \
    bash -c "grep -q '^KMS key key-denied in us-east-2' '$R/errors.log' && jq -e 'map(select(.error == null)) | length == 7' '$R/detail/kms-key-details.json'"
  check "bucket policies are reduced to two answers: TLS only, and minimum TLS" \
    jq -e '(map({(.bucket): .}) | add) as $b | $b["b-tls"].tlsOnly == true and $b["b-tls"].minimumTls == "1.2" and $b["b-nopolicy"].hasPolicy == false and $b["b-otherpolicy"].tlsOnly == false and ($b["b-denied"].error | length > 0)' "$R/detail/s3-bucket-settings.json"
  check "parameter groups keep only the TLS and password settings, with the databases that use them" \
    jq -e '.[] | select(.parameterGroup == "pg15-custom") | ([.parameters[].name] | sort) == ["password_encryption", "rds.force_ssl"] and .usedBy[0].id == "pg-public"' "$R/detail/rds-parameters.json"
  check "the hostname list has public HTTPS endpoints and leaves out internal, private and disabled ones" \
    bash -c "grep -qx 'alb-pq-123.us-east-2.elb.amazonaws.com:443' '$R/endpoints.txt' && grep -qx 'apipq.execute-api.us-east-2.amazonaws.com' '$R/endpoints.txt' && grep -qx 'www.example.test' '$R/endpoints.txt' && grep -qx 'kms.us-east-2.amazonaws.com' '$R/endpoints.txt' && ! grep -q 'nlb-tls' '$R/endpoints.txt' && ! grep -q 'apipriv' '$R/endpoints.txt' && ! grep -q 'apinone' '$R/endpoints.txt' && ! grep -q 'd333off' '$R/endpoints.txt'"
  check "every JSON result has a CSV twin when it has rows" test -s "$R/inventory/50-rds-instances.csv"
  if command -v zip >/dev/null 2>&1; then check "the results zip is written" test -s "${R%/}.zip"; else skip "zip is not installed"; fi
  check "the mock saw no command it did not expect" bash -c "! grep -q '^UNEXPECTED' '$MOCK_LOG'"

  if python3 -I - "$WORK/pkg/scan.sh" "$MOCK_LOG" > "$WORK/allow.txt" 2>&1 <<'PY'
import json, re, sys
src = open(sys.argv[1]).read()
allowed = {l.strip() for l in re.search(r"ALLOWED_COMMANDS='(.*?)'", src, re.S).group(1).splitlines() if l.strip()}
seen = set()
for line in open(sys.argv[2]):
    if line.startswith("UNEXPECTED"):
        continue
    a = json.loads(line)
    seen.add(" ".join(a[:2]))
extra = seen - allowed
unused = allowed - seen
print("outside the allowlist: %s; on the allowlist but never exercised by the mock: %s" % (sorted(extra), sorted(unused)))
sys.exit(1 if extra or unused else 0)
PY
  then ok "every command that reached the AWS CLI is on the allowlist, and every allowlisted command is exercised"
  else bad "allowlist ($(cat "$WORK/allow.txt"))"; fi

  if python3 -I - "$R/first-pass-findings.csv" > "$WORK/findings.txt" 2>&1 <<'PY'
import csv, sys
rows = list(csv.reader(open(sys.argv[1])))
problems = []
if any(len(r) != 18 for r in rows):
    problems.append("not every row has 18 columns")
got = {(r[0], r[1]) for r in rows[1:]}
names = {r[1] for r in rows[1:]}
expect = [
    ("High", "alb-pq port 80"), ("High", "clb-http port 80"), ("High", "d222bad.cloudfront.net origin legacy.example.test"),
    ("High", "sg-db (database)"), ("High", "sg-all (everything)"), ("High", "sg-v6ssh (ssh-v6)"), ("High", "sg-range (range)"),
    ("High", "vpn-weak"), ("High", "mysql-custom (used by mysql-a)"), ("High", "pg15-custom (used by pg-public)"),
    ("High", "rg-plain"), ("High", "mc-plain"), ("High", "os-a"), ("High", "trail-novalidation"), ("High", "Root user"), ("High", "s-ftp"),
    ("Medium", "alb-old port 443"), ("Medium", "nlb-tls port 443"), ("Medium", "nlb-tls port 8080"), ("Medium", "clb-http port 443"),
    ("Medium", "d222bad.cloudfront.net"), ("Medium", "orders (apiold)"), ("Medium", "api.example.test"), ("Medium", "sg-alt (alt-web)"),
    ("Medium", "vpn-default"), ("Medium", "vpn-g24"), ("Medium", "vpn-g14"), ("Medium", "pg-public"), ("Medium", "mysql-a"),
    ("Medium", "pg18-custom (used by pg18)"), ("Medium", "proxy-a"), ("Medium", "rg-pref"), ("Medium", "msk-a"),
    ("Medium", "EBS volumes in us-east-2"), ("Medium", "kp-rsa"), ("Medium", "kp-ed"), ("Medium", "Lambda functions in us-east-2"),
    ("Medium", "eks-old"), ("Medium", "alias/signing"), ("Medium", "cert-cf.example.test"), ("Medium", "cert-a.example.test"),
    ("Medium", "ca-rsa2048"), ("Medium", "IAM access keys"), ("Medium", "S3 buckets"), ("Medium", "example.test"),
    ("Low", "alb-pq port 443"), ("Low", "www.example.test"), ("Low", "billing (apipq)"), ("Low", "v2.example.test"), ("Low", "vpn-good"),
    ("Low", "dx-plain"), ("Low", "aur-prod"), ("Low", "EBS encryption by default"), ("Low", "key-p384"), ("Low", "key-sym"),
    ("Low", "cert-b.example.test"), ("Low", "cert-c.example.test"), ("Low", "cert-d.example.test"), ("Low", "Secrets Manager in us-east-2"),
    ("Low", "SAML identity providers (1)"), ("Low", "old-wildcard"), ("Low", "legacy-live"), ("Low", "example.test."), ("Low", "s-new"),
    ("Low", "strong.test"),
]
for e in expect:
    if e not in got:
        problems.append("missing: %s %s" % e)
for clean in ["sg-web (web)", "sg-private (private)", "vpn-gone", "internal (apipriv)", "legacy (apinone)", "alb-old port 80",
              "nlb-tls port 9000", "key-aws", "key-mldsa", "key-rot", "key-off", "ca-mldsa", "rg-ok", "eks-new", "trail-ok", "pg18",
              "aur-prod-1", "plain.test.", "off.example.test", "d333off.cloudfront.net"]:
    if clean in names:
        problems.append("should not be flagged: " + clean)
pq = {r[1] for r in rows[1:] if r[2] == "PQ hybrid on"}
if pq != {"alb-pq port 443", "www.example.test", "d222bad.cloudfront.net", "billing (apipq)"}:
    problems.append("PQ hybrid on rows are %s" % sorted(pq))
if any(r[6] != "AWS" or r[8] != "123456789012" or r[9] == "" for r in rows[1:]):
    problems.append("platform, account or region column is wrong on some row")
order = [r[0] for r in rows[1:]]
if order != sorted(order, key=["High", "Medium", "Low"].index):
    problems.append("rows are not sorted High, Medium, Low")
fixed = [r[4] for r in rows[1:] if r[1] == "d222bad.cloudfront.net" and r[3].startswith("Minimum viewer TLS")]
if len(fixed) != 1 or "own domain name" not in fixed[0]:
    problems.append("a distribution on the default cloudfront.net certificate should be told it needs its own domain name: %s" % fixed)
print("; ".join(problems))
sys.exit(1 if problems else 0)
PY
  then ok "first-pass findings: 18 columns, the expected rows, nothing clean flagged, account and region filled, sorted by priority"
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

  check "the results digest runs on the folder and on the zip" \
    bash -c "python3 -I '$SKILL/scripts/summarize_results.py' '$R' | grep -q 'FIRST-PASS FINDINGS' && { ! command -v zip >/dev/null 2>&1 || python3 -I '$SKILL/scripts/summarize_results.py' '${R%/}.zip' --json | jq -e '.findings | length > 50' >/dev/null; }"
fi

# ---- 3. the read-only guard -----------------------------------------------------------------
echo "3. Read-only guard"
inject_guard() {  # inject_guard file : makes scan.sh try forbidden commands right after the confirmation, then stop
  python3 -I - "$1" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
marker = 'STARTED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"'
if marker not in s:
    sys.exit(1)
inject = marker + '''
for bad in "secretsmanager get-secret-value --secret-id x" "ssm get-parameter --name x --with-decryption" "s3api get-object --bucket b --key k /tmp/x" "kms decrypt --ciphertext-blob x" "ec2 terminate-instances --instance-ids i-1" "iam create-access-key --user-name u" "lambda get-function --function-name f" "s3api list-objects-v2 --bucket b" "ec2 get-password-data --instance-id i-1"; do
  # shellcheck disable=SC2086
  aws_ro "$HOME_REGION" $bad >/dev/null 2>&1; echo "GUARD rc=$?"
done
exit 0
'''
open(p, "w").write(s.replace(marker, inject))
PY
}
cp -R "$PKG_SRC" "$WORK/guardpkg"; chmod -R u+w "$WORK/guardpkg"
if inject_guard "$WORK/guardpkg/scan.sh"; then
  : > "$MOCK_LOG"
  ( cd "$WORK/run" && PATH="$MOCK_PATH" bash "$WORK/guardpkg/scan.sh" --yes > "$WORK/guard.log" 2>&1 )
  check "nine commands outside the allowlist are all refused (secret reads, data reads, writes)" test "$(grep -c '^GUARD rc=97$' "$WORK/guard.log")" = "9"
  check "none of them reached the AWS CLI" bash -c "! grep -Eq 'get-secret-value|get-parameter|get-object|decrypt|terminate|create-access-key|get-function|list-objects|get-password-data' '$MOCK_LOG'"
else
  bad "could not find the injection point in scan.sh (the guard test needs the STARTED= line)"
fi
# Second line of defence: even if someone adds a secret-reading command to the allowlist, the deny list still stops it.
cp -R "$PKG_SRC" "$WORK/guardpkg2"; chmod -R u+w "$WORK/guardpkg2"
python3 -I - "$WORK/guardpkg2/scan.sh" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
s = s.replace("\nsecretsmanager list-secrets\n", "\nsecretsmanager list-secrets\nsecretsmanager get-secret-value\nssm get-parameter\nlambda get-function\n", 1)
open(p, "w").write(s)
PY
if inject_guard "$WORK/guardpkg2/scan.sh"; then
  : > "$MOCK_LOG"
  ( cd "$WORK/run" && PATH="$MOCK_PATH" bash "$WORK/guardpkg2/scan.sh" --yes > "$WORK/guard2.log" 2>&1 )
  check "secret-reading commands are still refused after being added to the allowlist" \
    bash -c "test \"\$(grep -c '^GUARD rc=97\$' '$WORK/guard2.log')\" = 9 && ! grep -Eq 'get-secret-value|get-parameter|get-function' '$MOCK_LOG'"
else
  bad "could not prepare the second guard test"
fi
if ( cd "$WORK/run" && PATH="$MOCK_PATH" bash "$WORK/pkg/scan.sh" </dev/null > "$WORK/notty.log" 2>&1 ); then
  bad "without --yes and without a keyboard the scan refuses to start"
else
  check "without --yes and without a keyboard the scan refuses to start" grep -q 'Run with --yes' "$WORK/notty.log"
fi
: > "$MOCK_LOG"
( cd "$WORK/run" && PATH="$MOCK_PATH" bash "$WORK/pkg/scan.sh" --yes --regions "us-east-1" --skip-s3 --skip-iam > "$WORK/narrow.log" 2>&1 )
check "--regions, --skip-s3 and --skip-iam narrow the scan" \
  bash -c "grep -q 'Regions:        1 (us-east-1)' '$WORK/narrow.log' && test \"\$(grep -c 'describe-load-balancers' '$MOCK_LOG')\" = 2 && ! grep -q 'get-bucket-policy' '$MOCK_LOG' && ! grep -q 'list-access-keys' '$MOCK_LOG'"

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
  mkdir -p "$WORK/hs/pq-aws-scan-results-TEST"
  HS="$WORK/hs/pq-aws-scan-results-TEST"
  if [ -n "$R" ]; then cp "$R/first-pass-findings.csv" "$R/manifest.json" "$R/errors.log" "$HS/" 2>/dev/null; fi
  {
    printf '# test list\r\n'
    printf 'localhost:%s\r\n' "$BASE"
    printf 'https://localhost:%s/some/path\n' "$((BASE + 1))"
    printf '  localhost:%s  \n\n' "$((BASE + 2))"
    printf 'localhost:%s   # inline comment\n' "$((BASE + 4))"
    printf 'localhost:%s\nlocalhost:%s\n127.0.0.1:1\nbad host name\n' "$((BASE + 5))" "$((BASE + 3))"
  } > "$WORK/hs/pq-aws-scan-results-TEST/endpoints.txt"
  CONNECT_TIMEOUT=5 bash "$WORK/pkg/tls-handshake-test.sh" "$WORK/hs/pq-aws-scan-results-TEST/endpoints.txt" > "$WORK/hs.log" 2>&1
  if python3 -I - "$WORK/hs/pq-aws-scan-results-TEST/tls-handshake-results.csv" "$BASE" > "$WORK/hs.txt" 2>&1 <<'PY'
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
  if command -v zip >/dev/null 2>&1; then
    check "the results zip is refreshed with the handshake results" test -s "$WORK/hs/pq-aws-scan-results-TEST.zip"
  fi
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
  OPENSSL="$WORK/bin/openssl-peer" CONNECT_TIMEOUT=5 bash "$WORK/pkg/tls-handshake-test.sh" "$WORK/hs/pq-aws-scan-results-TEST/endpoints.txt" > "$WORK/hs3.log" 2>&1
  check "the key exchange is read when OpenSSL labels the line Peer Temp Key, as 3.5 does" \
    python3 -I -c "import csv, sys; rows = {d['port']: d for d in csv.DictReader(open(sys.argv[1]))}; sys.exit(0 if rows[sys.argv[2]]['key_exchange_this_client_got'] else 1)" "$WORK/hs/pq-aws-scan-results-TEST/tls-handshake-results.csv" "$BASE"
  NODE=/nonexistent OPENSSL="$(command -v openssl)" CONNECT_TIMEOUT=5 bash "$WORK/pkg/tls-handshake-test.sh" "$WORK/hs/pq-aws-scan-results-TEST/endpoints.txt" > "$WORK/hs2.log" 2>&1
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
# One workbook for two scans: this suite's AWS results and a small stand-in for an Azure results folder.
if [ -n "$R" ]; then
  mkdir -p "$WORK/wb/pq-azure-scan-results-STANDIN"
  {
    head -1 "$R/first-pass-findings.csv"
    printf '%s\n' '"High","app-plain","Not encrypted","HTTPS only is off","Turn on HTTPS only","2 TLS 1.3","Azure","App Service","sub-a","eastus","You","","","","","","","Source: graph/30-web-apps.json"'
    printf '%s\n' '"Low","kv-a","Not enabled","No rotation policy","Set a rotation policy","1 Inventory","Azure","Key Vault","sub-a","eastus","You","","","","","","","Source: detail/key-vault-keys.json"'
  } > "$WORK/wb/pq-azure-scan-results-STANDIN/first-pass-findings.csv"
  printf '%s\n' '{"scan": "Post-quantum readiness scan for Azure", "version": "2026-12-04", "finished": "2026-12-04T10:00:00Z"}' > "$WORK/wb/pq-azure-scan-results-STANDIN/manifest.json"
  if python3 -I "$WORK/pkg/lib/make-workbook.py" --results "$R" --results "$WORK/wb/pq-azure-scan-results-STANDIN" --out "$WORK/wb/both.xlsx" > /dev/null 2> "$WORK/wb-both.txt" \
     && python3 -I "$SKILL/tests/xlsx_check.py" combined "$WORK/wb/both.xlsx" "$R" "$WORK/wb/pq-azure-scan-results-STANDIN" >> "$WORK/wb-both.txt" 2>&1
  then ok "one workbook can hold an AWS scan and an Azure scan, each row with its own platform"
  else bad "workbook from two scans ($(cat "$WORK/wb-both.txt"))"; fi
fi
SIBLING="$SKILL/../post-quantum-azure-scan"
if [ -d "$SIBLING/scripts/pq-azure-scan/lib" ]; then
  check "the workbook builder, checklist text, workbook checker and handshake test are the same files as in the Azure package" \
    bash -c "cmp -s '$PKG_SRC/lib/make-workbook.py' '$SIBLING/scripts/pq-azure-scan/lib/make-workbook.py' && cmp -s '$PKG_SRC/lib/checklist-template.json' '$SIBLING/scripts/pq-azure-scan/lib/checklist-template.json' && cmp -s '$PKG_SRC/tls-handshake-test.sh' '$SIBLING/scripts/pq-azure-scan/tls-handshake-test.sh' && cmp -s '$SKILL/tests/xlsx_check.py' '$SIBLING/tests/xlsx_check.py'"
else
  skip "the Azure package is not beside this one, so the shared files cannot be compared"
fi
cp -R "$PKG_SRC" "$WORK/nowbpkg"
rm -f "$WORK/nowbpkg/lib/make-workbook.py"
mkdir -p "$WORK/run2"
( cd "$WORK/run2" && PATH="$MOCK_PATH" bash "$WORK/nowbpkg/scan.sh" --yes --regions "us-east-1" --skip-s3 --skip-iam > "$WORK/scan2.log" 2>&1 )
R2="$(find "$WORK/run2" -maxdepth 1 -type d -name 'pq-aws-scan-results-*' | head -1)"
check "when the workbook cannot be built the scan still finishes and says so" \
  bash -c "test -n '$R2' && grep -q '^Checklist workbook: not written' '$R2/summary.txt' && test -s '$R2/first-pass-findings.csv' && grep -q 'was not written' '$WORK/scan2.log'"

# ---- 6. hand-off package ---------------------------------------------------------------------
echo "6. Hand-off package"
unpack() { python3 -I -c "import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])" "$1" "$2"; }
if command -v zip >/dev/null 2>&1; then
  mkdir -p "$WORK/out" "$WORK/out2" "$WORK/unz" "$WORK/unz/inner" "$WORK/unz2"
  if bash "$SKILL/scripts/build-package.sh" "$WORK/out" > /dev/null 2>&1 && unpack "$WORK/out/pq-aws-scan.zip" "$WORK/unz" 2>/dev/null; then
    check "the package zip holds the scan, the readme and this skill" \
      bash -c "test -f '$WORK/unz/pq-aws-scan/scan.sh' && test -f '$WORK/unz/pq-aws-scan/README.md' && test -s '$WORK/unz/pq-aws-scan/post-quantum-aws-scan.skill'"
    check "the package zip holds the blank checklist and what the scan needs to fill it in" \
      bash -c "python3 -I '$SKILL/tests/xlsx_check.py' blank '$WORK/unz/pq-aws-scan/Post-Quantum-Readiness-Checklist.xlsx' && test -f '$WORK/unz/pq-aws-scan/lib/make-workbook.py' && test -f '$WORK/unz/pq-aws-scan/lib/checklist-template.json'"
    if unpack "$WORK/unz/pq-aws-scan/post-quantum-aws-scan.skill" "$WORK/unz/inner" 2>/dev/null; then
      check "the skill inside the package has SKILL.md and the same scan.sh" \
        bash -c "test -f '$WORK/unz/inner/post-quantum-aws-scan/SKILL.md' && cmp -s '$PKG_SRC/scan.sh' '$WORK/unz/inner/post-quantum-aws-scan/scripts/pq-aws-scan/scan.sh'"
      check "the skill inside the package does not contain another copy of itself" \
        bash -c "! find '$WORK/unz/inner' -name '*.skill' | grep -q ."
    else
      bad "the skill inside the package can be unpacked"
    fi
  else
    bad "build-package.sh writes pq-aws-scan.zip"
  fi
  if bash "$SKILL/scripts/build-package.sh" "$WORK/out2" --no-skill > /dev/null 2>&1 && unpack "$WORK/out2/pq-aws-scan.zip" "$WORK/unz2" 2>/dev/null; then
    check "--no-skill leaves the skill out" bash -c "test -f '$WORK/unz2/pq-aws-scan/scan.sh' && ! test -e '$WORK/unz2/pq-aws-scan/post-quantum-aws-scan.skill'"
  else
    bad "build-package.sh --no-skill writes pq-aws-scan.zip"
  fi
else
  skip "zip is not installed, so the hand-off package cannot be built here"
fi

echo
echo "$PASS passed, $FAIL failed, $SKIP skipped"
[ "$FAIL" -eq 0 ]
