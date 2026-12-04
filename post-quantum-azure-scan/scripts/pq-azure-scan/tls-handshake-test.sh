#!/usr/bin/env bash
# Outside-in TLS test. For every host in the list it makes ordinary TLS handshakes and records:
#   the TLS version and cipher a client gets, which TLS versions are accepted,
#   whether the hybrid post-quantum key exchange groups are accepted,
#   and the server certificate's key type, signature and expiry.
# When the host list sits in a scan results folder, it also adds one row per host to the Findings tab of
# Post-Quantum-Readiness-Checklist.xlsx in that folder.
#
# It only connects to the hosts in the file you give it. It sends no data and signs in to nothing.
#
# Usage:  bash tls-handshake-test.sh path/to/endpoints.txt
#
# The post-quantum part needs OpenSSL 3.5 or later, or a Node.js that is built with it.
# The script finds out which one is available and says so. To point at a specific OpenSSL:
#   OPENSSL=/path/to/openssl bash tls-handshake-test.sh endpoints.txt

set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
LIST="${1:-endpoints.txt}"
OPENSSL="${OPENSSL:-openssl}"
NODE="${NODE:-node}"
T="${CONNECT_TIMEOUT:-10}"

die() { printf 'STOPPED: %s\n' "$*" >&2; exit 1; }

[ -f "$LIST" ] || die "No host list found at $LIST. Give the path to endpoints.txt from the scan results."
command -v "$OPENSSL" >/dev/null 2>&1 || die "OpenSSL was not found. AWS CloudShell and Azure Cloud Shell have it built in."

TIMEOUT_BIN=""
if [ "${NO_TIMEOUT_BIN:-0}" != "1" ]; then
  if command -v timeout >/dev/null 2>&1; then TIMEOUT_BIN="timeout"
  elif command -v gtimeout >/dev/null 2>&1; then TIMEOUT_BIN="gtimeout"; fi
fi

run_limited() {  # run_limited seconds command...   (no keyboard input, stops after the time limit)
  local secs="$1" pid watcher rc
  shift
  if [ -n "$TIMEOUT_BIN" ]; then
    "$TIMEOUT_BIN" "$secs" "$@" </dev/null
    return $?
  fi
  "$@" </dev/null &
  pid=$!
  ( sleep "$secs"; kill "$pid" 2>/dev/null ) >/dev/null 2>&1 &
  watcher=$!
  wait "$pid" 2>/dev/null
  rc=$?
  kill "$watcher" 2>/dev/null
  wait "$watcher" 2>/dev/null
  return "$rc"
}

hs_ok() { printf '%s\n' "$1" | grep -Eq '^New, (TLSv1|SSLv3)[0-9.]*, Cipher is [A-Za-z0-9_-]+$'; }

csv() {  # prints its arguments as one CSV line
  local first=1 v
  for v in "$@"; do
    v="${v//\"/\"\"}"
    case "$v" in [=+@]*) v="'$v" ;; esac
    if [ "$first" -eq 1 ]; then first=0; else printf ','; fi
    printf '"%s"' "$v"
  done
  printf '\n'
}

# ---- which tool can offer the hybrid groups -------------------------------------------------
openssl_can_offer() {  # openssl_can_offer GROUP
  local out
  out="$(run_limited 5 "$OPENSSL" s_client -groups "$1" -connect 127.0.0.1:1 2>&1)"
  if printf '%s\n' "$out" | grep -Eqi 'SSL_CONF_cmd|cannot be set|failed to set|unknown option|invalid argument'; then return 1; fi
  printf '%s\n' "$out" | grep -Eqi 'connect|refused|errno'
}

OPENSSL_VERSION="$("$OPENSSL" version 2>/dev/null | head -1)"
PQ_METHOD="none"
PQ_TOOL="not tested: no OpenSSL 3.5 or later found"
if openssl_can_offer X25519MLKEM768; then
  PQ_METHOD="openssl"
  PQ_TOOL="$OPENSSL_VERSION"
elif command -v "$NODE" >/dev/null 2>&1 && [ -f "$HERE/lib/pq-probe.js" ]; then
  NODE_SSL="$("$NODE" -p 'process.versions.openssl' 2>/dev/null)"
  NODE_MAJOR="$(printf '%s' "$NODE_SSL" | cut -d. -f1)"
  NODE_MINOR="$(printf '%s' "$NODE_SSL" | cut -d. -f2)"
  case "$NODE_MAJOR$NODE_MINOR" in *[!0-9]*|"") NODE_MAJOR=0; NODE_MINOR=0 ;; esac
  if [ "$NODE_MAJOR" -gt 3 ] || { [ "$NODE_MAJOR" -eq 3 ] && [ "$NODE_MINOR" -ge 5 ]; }; then
    PQ_METHOD="node"
    PQ_TOOL="Node.js $("$NODE" -v 2>/dev/null) (OpenSSL $NODE_SSL)"
  fi
fi

OUTDIR="$(cd "$(dirname "$LIST")" && pwd)"
RESULT="$OUTDIR/tls-handshake-results.csv"

printf 'TLS handshake test\n\n'
printf '  Host list:              %s\n' "$LIST"
printf '  OpenSSL:                %s\n' "$OPENSSL_VERSION"
printf '  Post-quantum test with: %s\n' "$PQ_TOOL"
if [ "$PQ_METHOD" = "none" ]; then
  printf '\n  This machine cannot offer the hybrid groups, so the post-quantum columns will say "not tested".\n'
  printf '  Everything else is still tested. See the readme for where to rerun it.\n'
fi
printf '\n'

csv host port reachable tls_version cipher key_exchange_this_client_got tls_1_3 tls_1_2 tls_1_1 tls_1_0 \
    SecP384r1MLKEM1024 X25519MLKEM768 SecP256r1MLKEM768 post_quantum_status meets_nsa_key_size \
    certificate_key certificate_signature certificate_expires certificate_issuer handshake_signature \
    post_quantum_tested_with note > "$RESULT"

version_probe() {  # version_probe hostport host flag  -> yes | no | not tested
  local hp="$1" host="$2" flag="$3" out
  case "$flag" in
    -tls1|-tls1_1)
      out="$(run_limited "$T" "$OPENSSL" s_client -connect "$hp" -servername "$host" "$flag" -cipher 'DEFAULT:@SECLEVEL=0' 2>&1)"
      if printf '%s\n' "$out" | grep -Eqi 'error setting cipher list|Error with command'; then
        out="$(run_limited "$T" "$OPENSSL" s_client -connect "$hp" -servername "$host" "$flag" 2>&1)"
      fi
      ;;
    *) out="$(run_limited "$T" "$OPENSSL" s_client -connect "$hp" -servername "$host" "$flag" 2>&1)" ;;
  esac
  if hs_ok "$out"; then printf 'yes'
  elif printf '%s\n' "$out" | grep -Eqi 'no protocols available|unknown option'; then printf 'not tested'
  else printf 'no'
  fi
}

pq_probe() {  # pq_probe hostport host port group -> yes | no | not tested
  local hp="$1" host="$2" port="$3" group="$4" out
  case "$PQ_METHOD" in
    openssl)
      out="$(run_limited "$T" "$OPENSSL" s_client -connect "$hp" -servername "$host" -tls1_3 -groups "$group" 2>&1)"
      if hs_ok "$out"; then printf 'yes'
      elif printf '%s\n' "$out" | grep -Eqi 'SSL_CONF_cmd|cannot be set'; then printf 'not tested'
      else printf 'no'
      fi
      ;;
    node)
      out="$(run_limited "$((T + 3))" "$NODE" "$HERE/lib/pq-probe.js" "$host" "$port" "$group" "$T" 2>/dev/null | tail -1)"
      case "$out" in
        yes) printf 'yes' ;;
        no) printf 'no' ;;
        *) printf 'not tested' ;;
      esac
      ;;
    *) printf 'not tested' ;;
  esac
}

TOTAL=0; N_PQ=0; N_CLASSICAL=0; N_UNTESTED=0; N_DOWN=0

while IFS= read -r line || [ -n "$line" ]; do
  line="${line%%#*}"
  line="$(printf '%s' "$line" | tr -d '\r' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's#^[A-Za-z][A-Za-z0-9+.-]*://##' -e 's#/.*$##')"
  [ -n "$line" ] || continue
  case "$line" in
    *:*) host="${line%%:*}"; port="${line##*:}" ;;
    *) host="$line"; port=443 ;;
  esac
  case "$port" in ''|*[!0-9]*) port=443 ;; esac
  case "$host" in *[!A-Za-z0-9._-]*|'') printf '  skipped (not a hostname): %s\n' "$line"; continue ;; esac
  hp="$host:$port"
  TOTAL=$((TOTAL + 1))
  printf '  %-58s ' "$hp"

  base="$(run_limited "$T" "$OPENSSL" s_client -connect "$hp" -servername "$host" 2>&1)"
  if ! printf '%s\n' "$base" | grep -q '^CONNECTED('; then
    N_DOWN=$((N_DOWN + 1))
    printf 'not reachable from here\n'
    csv "$host" "$port" no "" "" "" "" "" "" "" "" "" "" "Unconfirmed" "" "" "" "" "" "" "$PQ_TOOL" \
        "Could not connect from this machine. Private or internal hosts need to be tested from inside the network" >> "$RESULT"
    continue
  fi
  if ! hs_ok "$base"; then
    N_DOWN=$((N_DOWN + 1))
    printf 'connected, but no TLS handshake\n'
    csv "$host" "$port" yes "" "" "" "" "" "" "" "" "" "" "Unconfirmed" "" "" "" "" "" "" "$PQ_TOOL" \
        "The port answered but a plain TLS handshake failed. It may need STARTTLS, a client certificate, or is not TLS" >> "$RESULT"
    continue
  fi

  proto="$(printf '%s\n' "$base" | sed -n 's/^New, \([A-Za-z0-9.]*\), Cipher is .*$/\1/p' | head -1)"
  cipher="$(printf '%s\n' "$base" | sed -n 's/^New, [A-Za-z0-9.]*, Cipher is \(.*\)$/\1/p' | head -1)"
  kx="$(printf '%s\n' "$base" | sed -n 's/^Negotiated TLS1\.3 group: *//p' | head -1)"
  if [ -z "$kx" ]; then
    # OpenSSL 3.5 labels this line "Peer Temp Key". Older versions say "Server Temp Key".
    kx="$(printf '%s\n' "$base" | sed -n -e 's/^Peer Temp Key: *//p' -e 's/^Server Temp Key: *//p' | head -1 | sed 's/, [0-9]* bits$//')"
  fi
  sigtype="$(printf '%s\n' "$base" | sed -n 's/^Peer signature type: *//p' | head -1)"
  sigdigest="$(printf '%s\n' "$base" | sed -n 's/^Peer signing digest: *//p' | head -1)"
  hsig="$sigtype"
  if [ -n "$sigdigest" ]; then hsig="${sigtype:+$sigtype with }$sigdigest"; fi

  pem="$(printf '%s\n' "$base" | sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p' | sed '/-----END CERTIFICATE-----/q')"
  ckey=""; csig=""; cexp=""; cissuer=""
  if [ -n "$pem" ]; then
    ctext="$(printf '%s\n' "$pem" | "$OPENSSL" x509 -noout -text 2>/dev/null)"
    calg="$(printf '%s\n' "$ctext" | sed -n 's/^ *Public Key Algorithm: *//p' | head -1)"
    cbits="$(printf '%s\n' "$ctext" | sed -n 's/^ *\(RSA \)\{0,1\}Public-Key: *(\([0-9]*\) bit.*$/\2/p' | head -1)"
    ccurve="$(printf '%s\n' "$ctext" | sed -n 's/^ *NIST CURVE: *//p' | head -1)"
    if [ -z "$ccurve" ]; then ccurve="$(printf '%s\n' "$ctext" | sed -n 's/^ *ASN1 OID: *//p' | head -1)"; fi
    case "$calg" in
      rsaEncryption|rsassaPss|RSASSA-PSS) ckey="RSA $cbits" ;;
      id-ecPublicKey) ckey="EC ${ccurve:-$cbits bit}" ;;
      *) ckey="$calg${cbits:+ $cbits bit}" ;;
    esac
    csig="$(printf '%s\n' "$ctext" | sed -n 's/^ *Signature Algorithm: *//p' | head -1)"
    cexp="$(printf '%s\n' "$pem" | "$OPENSSL" x509 -noout -enddate 2>/dev/null | sed 's/^notAfter=//')"
    cissuer="$(printf '%s\n' "$pem" | "$OPENSSL" x509 -noout -issuer 2>/dev/null | sed 's/^issuer= *//' | cut -c1-120)"
  fi

  v13="$(version_probe "$hp" "$host" -tls1_3)"
  v12="$(version_probe "$hp" "$host" -tls1_2)"
  v11="$(version_probe "$hp" "$host" -tls1_1)"
  v10="$(version_probe "$hp" "$host" -tls1)"

  g1="not tested"; g2="not tested"; g3="not tested"
  if [ "$v13" = "yes" ] || [ "$PQ_METHOD" = "node" ]; then
    g1="$(pq_probe "$hp" "$host" "$port" SecP384r1MLKEM1024)"
    g2="$(pq_probe "$hp" "$host" "$port" X25519MLKEM768)"
    g3="$(pq_probe "$hp" "$host" "$port" SecP256r1MLKEM768)"
  elif [ "$PQ_METHOD" != "none" ]; then
    g1="no"; g2="no"; g3="no"
  fi

  note=""
  if [ "$g1" = "yes" ] || [ "$g2" = "yes" ] || [ "$g3" = "yes" ]; then
    status="PQ hybrid on"; N_PQ=$((N_PQ + 1))
  elif [ "$g1" = "no" ] && [ "$g2" = "no" ] && [ "$g3" = "no" ]; then
    status="Quantum-vulnerable"; N_CLASSICAL=$((N_CLASSICAL + 1))
    note="No hybrid post-quantum group was accepted, so the key exchange is classical only"
  else
    status="Unconfirmed"; N_UNTESTED=$((N_UNTESTED + 1))
    note="Post-quantum groups were not tested from this machine"
  fi
  nsa=""
  case "$g1" in yes) nsa="yes" ;; no) nsa="no" ;; esac
  if [ "$v13" = "no" ]; then note="${note:+$note. }TLS 1.3 is not accepted"; fi
  if [ "$v10" = "yes" ] || [ "$v11" = "yes" ]; then note="${note:+$note. }TLS 1.0 or 1.1 is still accepted"; fi

  printf '%-8s %-22s %s\n' "$proto" "${kx:-?}" "$status"
  csv "$host" "$port" yes "$proto" "$cipher" "$kx" "$v13" "$v12" "$v11" "$v10" "$g1" "$g2" "$g3" "$status" "$nsa" \
      "$ckey" "$csig" "$cexp" "$cissuer" "$hsig" "$PQ_TOOL" "$note" >> "$RESULT"
done < "$LIST"

printf '\nTested %s hosts: %s accept a hybrid post-quantum group, %s are classical only, %s not tested for it, %s not reachable.\n' \
  "$TOTAL" "$N_PQ" "$N_CLASSICAL" "$N_UNTESTED" "$N_DOWN"
printf 'Results: %s\n' "$RESULT"

# If the list sits in a scan results folder, add the hosts to the checklist workbook and refresh that
# folder's zip so one file holds everything.
case "$(basename "$OUTDIR")" in
  pq-aws-scan-results-*|pq-azure-scan-results-*)
    if command -v python3 >/dev/null 2>&1 && [ -f "$HERE/lib/make-workbook.py" ] && [ -f "$OUTDIR/first-pass-findings.csv" ]; then
      if python3 -I "$HERE/lib/make-workbook.py" --results "$OUTDIR" >/dev/null 2>&1; then
        printf 'Checklist: %s/Post-Quantum-Readiness-Checklist.xlsx (hostnames added to the Findings tab)\n' "$OUTDIR"
      else
        printf 'The checklist workbook could not be refreshed. tls-handshake-results.csv holds the results.\n'
      fi
    fi
    if command -v zip >/dev/null 2>&1; then
      ( cd "$(dirname "$OUTDIR")" && rm -f "$(basename "$OUTDIR").zip" && zip -q -r "$(basename "$OUTDIR").zip" "$(basename "$OUTDIR")" ) \
        && printf 'File to send back: %s.zip\n' "$OUTDIR"
    fi
    ;;
esac
