#!/usr/bin/env bash
# Post-quantum readiness scan for Azure.
#
# What it does: reads configuration that says where cryptography is used and how
# (TLS settings, certificates, keys, VPN policies, exposure), and writes it to a results folder.
# The last step puts the findings on the Findings tab of Post-Quantum-Readiness-Checklist.xlsx in that folder.
#
# What it does not do: it changes nothing in Azure, and it never reads a secret value,
# a private key, a storage key, an app setting or a connection string.
# Every Azure CLI call goes through az_ro below, which refuses any command not on ALLOWED_COMMANDS.
#
# Usage:  bash scan.sh [--yes] [--skip-entra] [--skip-keyvault] [--subscriptions "id1 id2"]

set -u

VERSION="2026-12-04"
HERE="$(cd "$(dirname "$0")" && pwd)"

# The complete list of Azure CLI commands this script can run. All of them only read.
ALLOWED_COMMANDS='
account show
account list
extension show
version
graph query
keyvault key list
keyvault key show
keyvault key rotation-policy show
keyvault certificate list
keyvault certificate show
keyvault secret list
webapp config show
postgres flexible-server parameter list
mysql flexible-server parameter list
network dns dnssec-config show
monitor diagnostic-settings list
ad app list
ad sp list
'

ASSUME_YES=0
SKIP_ENTRA=0
SKIP_KEYVAULT=0
SUBS=""
MAX_PER_VAULT="${MAX_PER_VAULT:-200}"   # most keys, certificates per vault to read in detail
AZ_TIMEOUT="${AZ_TIMEOUT:-180}"         # seconds allowed for one Azure CLI call
AZ_TIMEOUT_LONG="${AZ_TIMEOUT_LONG:-900}"

usage() {
  cat <<'EOF'
Usage: bash scan.sh [options]

  --yes                    Do not ask for confirmation before starting
  --skip-entra             Skip the Entra app registration and SAML application lists
  --skip-keyvault          Skip the per-vault read of key, certificate and secret details
  --subscriptions "a b"    Only scan these subscription ids (default: every subscription you can read)
  --help                   Show this text

The scan only reads. It writes a results folder and a zip file next to where you run it.
The folder holds Post-Quantum-Readiness-Checklist.xlsx with the findings filled in.
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --yes|-y) ASSUME_YES=1 ;;
    --skip-entra) SKIP_ENTRA=1 ;;
    --skip-keyvault) SKIP_KEYVAULT=1 ;;
    --subscriptions) shift; SUBS="${1:-}" ;;
    --help|-h) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

say() { printf '%s\n' "$*"; }
die() { printf 'STOPPED: %s\n' "$*" >&2; exit 1; }

# ---- prerequisites ------------------------------------------------------------------------
command -v az >/dev/null 2>&1 || die "The Azure CLI (az) was not found. Azure Cloud Shell (Bash) has it built in."
command -v jq >/dev/null 2>&1 || die "jq was not found. Azure Cloud Shell (Bash) has it built in."
[ -d "$HERE/queries" ] || die "The queries folder is missing. Unzip the whole package and run scan.sh from inside it."
[ -f "$HERE/lib/findings.jq" ] || die "The lib folder is missing. Unzip the whole package and run scan.sh from inside it."

TIMEOUT_BIN=""
if command -v timeout >/dev/null 2>&1; then TIMEOUT_BIN="timeout"
elif command -v gtimeout >/dev/null 2>&1; then TIMEOUT_BIN="gtimeout"; fi

STAMP="$(date -u +%Y%m%d-%H%M%S)"
OUT="$PWD/pq-azure-scan-results-$STAMP"
TMP="$(mktemp -d 2>/dev/null || mktemp -d -t pqscan)" || die "Could not create a temporary folder."
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$OUT/graph" "$OUT/detail" || die "Could not create $OUT"
: > "$OUT/errors.log"
: > "$TMP/commands.log"
: > "$TMP/counts.tsv"

CUR_TIMEOUT="$AZ_TIMEOUT"

# ---- the only way this script talks to Azure ----------------------------------------------
az_ro() {
  local path="" a
  for a in "$@"; do
    case "$a" in
      -*) break ;;
      *) path="${path:+$path }$a" ;;
    esac
  done
  if ! printf '%s\n' "$ALLOWED_COMMANDS" | grep -Fxq -- "$path"; then
    printf 'BLOCKED, not on the read-only list: az %s\n' "$path" >&2
    return 97
  fi
  printf '%s\n' "$path" >> "$TMP/commands.log"
  if [ -n "$TIMEOUT_BIN" ]; then
    "$TIMEOUT_BIN" "$CUR_TIMEOUT" az "$@" --only-show-errors --output json </dev/null
  else
    az "$@" --only-show-errors --output json </dev/null
  fi
}

errline() { tr '\n\r\t' '   ' < "$1" 2>/dev/null | cut -c1-500; }

log_error() {  # log_error "what" errfile
  printf '%s: %s\n' "$1" "$(errline "$2")" >> "$OUT/errors.log"
}

to_csv() {  # to_csv file.json  -> file.csv next to it
  local json="$1" csv="${1%.json}.csv"
  if ! jq -r -f "$HERE/lib/csv.jq" "$json" > "$csv" 2>/dev/null; then rm -f "$csv"; return 0; fi
  [ -s "$csv" ] || rm -f "$csv"
}

finish_detail() {  # finish_detail name  (reads $TMP/name.ndjson, writes detail/name.json and .csv)
  local name="$1" n
  jq -s '.' "$TMP/$name.ndjson" > "$OUT/detail/$name.json" 2>/dev/null || echo '[]' > "$OUT/detail/$name.json"
  to_csv "$OUT/detail/$name.json"
  n="$(jq 'length' "$OUT/detail/$name.json" 2>/dev/null || echo 0)"
  printf 'detail/%s\t%s\n' "$name" "$n" >> "$TMP/counts.tsv"
  say "    $name: $n rows"
}

# ---- sign-in and scope --------------------------------------------------------------------
if ! az_ro account show > "$TMP/account.json" 2> "$TMP/err.txt"; then
  die "You are not signed in to Azure. Run 'az login' first (Cloud Shell signs you in automatically). $(errline "$TMP/err.txt")"
fi
TENANT="$(jq -r '.tenantId // ""' "$TMP/account.json")"
WHO="$(jq -r '.user.name // ""' "$TMP/account.json")"

if ! az_ro extension show --name resource-graph > /dev/null 2> "$TMP/err.txt"; then
  die "The Azure CLI needs Microsoft's resource-graph extension. Run this once, then start the scan again:
    az extension add --name resource-graph"
fi

az_ro account list --query "[?tenantId=='$TENANT'].{id:id,name:name,state:state}" > "$TMP/subs.json" 2> "$TMP/err.txt" || echo '[]' > "$TMP/subs.json"
SUB_COUNT="$(jq 'length' "$TMP/subs.json" 2>/dev/null || echo 0)"
az_ro version > "$TMP/azversion.json" 2>/dev/null || echo '{}' > "$TMP/azversion.json"

say "Post-quantum readiness scan for Azure, version $VERSION"
say ""
say "  Signed in as:   $WHO"
say "  Tenant:         $TENANT"
if [ -n "$SUBS" ]; then
  say "  Subscriptions:  only $SUBS"
else
  say "  Subscriptions:  all $SUB_COUNT that this account can read"
fi
say "  Results folder: $OUT"
say ""
say "This scan only reads. It changes nothing and never reads secret values or private keys."
if [ "$ASSUME_YES" -ne 1 ]; then
  if [ -t 0 ]; then
    printf 'Start the scan? [y/N] '
    read -r answer
    case "$answer" in y|Y|yes|YES|Yes) ;; *) say "Stopped before the scan started."; rm -rf "$OUT"; exit 0 ;; esac
  else
    rm -rf "$OUT"
    die "Run with --yes when there is no keyboard attached to answer the confirmation."
  fi
fi

STARTED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

# ---- part 1: inventory queries (Azure Resource Graph) -------------------------------------
GRAPH_TOTAL=0
GRAPH_FAILED=0

run_graph() {
  local name="$1"
  local file="$HERE/queries/$1.kql" out="$OUT/graph/$1.json" pages="$TMP/pages.ndjson"
  local q token="" page=0 retried=0 count
  local -a args
  q="$(grep -v '^[[:space:]]*//' "$file" | tr '\n' ' ')"
  : > "$pages"
  while :; do
    args=(graph query -q "$q" --first 1000)
    if [ -n "$token" ]; then args+=(--skip-token "$token"); fi
    if [ -n "$SUBS" ]; then
      # shellcheck disable=SC2206
      args+=(--subscriptions $SUBS)
    fi
    if ! az_ro "${args[@]}" > "$TMP/page.json" 2> "$TMP/err.txt"; then
      if [ "$retried" -eq 0 ] && grep -qiE '429|ratelimit|throttl|timed out|timeout' "$TMP/err.txt"; then
        retried=1; sleep 12; continue
      fi
      log_error "query $name" "$TMP/err.txt"
      echo '[]' > "$out"
      printf 'graph/%s\tFAILED\n' "$name" >> "$TMP/counts.tsv"
      GRAPH_FAILED=$((GRAPH_FAILED + 1))
      say "    $name: FAILED (see errors.log)"
      return 0
    fi
    if ! jq -c 'if type == "array" then .[] else (.data // [])[] end' "$TMP/page.json" >> "$pages" 2> "$TMP/err.txt"; then
      log_error "query $name (unreadable reply)" "$TMP/err.txt"
    fi
    token="$(jq -r 'if type == "array" then "" else (.skip_token // .skipToken // "") end' "$TMP/page.json" 2>/dev/null)"
    page=$((page + 1))
    if [ -z "$token" ]; then break; fi
    if [ "$page" -ge 100 ]; then
      printf 'query %s: stopped after 100,000 rows, results are incomplete\n' "$name" >> "$OUT/errors.log"
      break
    fi
  done
  jq -s '.' "$pages" > "$out" 2>/dev/null || echo '[]' > "$out"
  to_csv "$out"
  count="$(jq 'length' "$out" 2>/dev/null || echo 0)"
  printf 'graph/%s\t%s\n' "$name" "$count" >> "$TMP/counts.tsv"
  say "    $name: $count rows"
}

say ""
say "Part 1 of 4: inventory queries"
for f in "$HERE"/queries/*.kql; do
  [ -f "$f" ] || continue
  GRAPH_TOTAL=$((GRAPH_TOTAL + 1))
  run_graph "$(basename "$f" .kql)"
  sleep 0.4 2>/dev/null || sleep 1
done

# ---- part 2: detail reads that Resource Graph does not hold --------------------------------
say ""
say "Part 2 of 4: detail reads"

detail_keyvault() {
  local vaults="$OUT/graph/40-key-vaults.json"
  local total i=0 vault sub kid managed kname cname cer sig n
  : > "$TMP/key-vault-keys.ndjson"; : > "$TMP/key-vault-certificates.ndjson"; : > "$TMP/key-vault-secrets.ndjson"
  total="$(jq 'length' "$vaults" 2>/dev/null || echo 0)"
  while IFS=$'\t' read -r vault sub; do
    [ -n "$vault" ] || continue
    i=$((i + 1))
    say "    vault $i of $total: $vault"

    # Keys: type and size only. The key show command returns the public half of a key, never the private half.
    if az_ro keyvault key list --vault-name "$vault" > "$TMP/kl.json" 2> "$TMP/err.txt"; then
      n="$(jq 'length' "$TMP/kl.json" 2>/dev/null || echo 0)"
      if [ "$n" -gt "$MAX_PER_VAULT" ]; then
        printf 'vault %s: %s keys, only the first %s were read in detail\n' "$vault" "$n" "$MAX_PER_VAULT" >> "$OUT/errors.log"
      fi
      jq -r --argjson max "$MAX_PER_VAULT" '.[0:$max][] | [(.kid // ""), ((.managed // false) | tostring)] | @tsv' "$TMP/kl.json" > "$TMP/kl.tsv" 2>/dev/null
      while IFS=$'\t' read -r kid managed; do
        [ -n "$kid" ] || continue
        kname="$(printf '%s' "$kid" | awk -F/ '{print $5}')"
        if az_ro keyvault key show --id "$kid" \
             --query "{kid:key.kid,kty:key.kty,crv:key.crv,n:key.n,keyOps:key.keyOps,enabled:attributes.enabled,expires:attributes.expires,created:attributes.created,managed:managed}" \
             > "$TMP/k.json" 2> "$TMP/err.txt"; then
          echo 'null' > "$TMP/rot.json"
          if [ "$managed" != "true" ]; then
            az_ro keyvault key rotation-policy show --vault-name "$vault" --name "$kname" \
              --query "{lifetimeActions:lifetimeActions,expiryTime:attributes.expiryTime}" > "$TMP/rot.try" 2>/dev/null \
              && jq -e . "$TMP/rot.try" >/dev/null 2>&1 && cp "$TMP/rot.try" "$TMP/rot.json"
          fi
          jq -c --arg vault "$vault" --arg sub "$sub" --arg name "$kname" --slurpfile rot "$TMP/rot.json" '
            {vault: $vault, subscriptionId: $sub, name: $name}
            + ( . + {rsaBits: (if (.n // "") != ""
                               then (((.n | gsub("="; "") | length) * 3 / 4) | floor) as $b | ($b - ($b % 2)) * 8
                               else null end)}
                | del(.n) )
            + {rotation: $rot[0]}' "$TMP/k.json" >> "$TMP/key-vault-keys.ndjson" 2>/dev/null
        else
          log_error "vault $vault key $kname" "$TMP/err.txt"
          jq -c -n --arg vault "$vault" --arg sub "$sub" --arg name "$kname" --arg error "$(errline "$TMP/err.txt")" \
            '{vault: $vault, subscriptionId: $sub, name: $name, error: $error}' >> "$TMP/key-vault-keys.ndjson"
        fi
      done < "$TMP/kl.tsv"
    else
      log_error "vault $vault keys" "$TMP/err.txt"
      jq -c -n --arg vault "$vault" --arg sub "$sub" --arg error "$(errline "$TMP/err.txt")" \
        '{vault: $vault, subscriptionId: $sub, name: "(could not list keys)", error: $error}' >> "$TMP/key-vault-keys.ndjson"
    fi

    # Certificates: key type, size, issuer, expiry and signature algorithm. Public certificate only.
    if az_ro keyvault certificate list --vault-name "$vault" > "$TMP/cl.json" 2> "$TMP/err.txt"; then
      n="$(jq 'length' "$TMP/cl.json" 2>/dev/null || echo 0)"
      if [ "$n" -gt "$MAX_PER_VAULT" ]; then
        printf 'vault %s: %s certificates, only the first %s were read in detail\n' "$vault" "$n" "$MAX_PER_VAULT" >> "$OUT/errors.log"
      fi
      jq -r --argjson max "$MAX_PER_VAULT" '.[0:$max][] | [(.id // ""), (.name // ((.id // "") | split("/") | .[4]) // "")] | @tsv' "$TMP/cl.json" > "$TMP/cl.tsv" 2>/dev/null
      while IFS=$'\t' read -r _ cname; do
        [ -n "$cname" ] || continue
        if az_ro keyvault certificate show --vault-name "$vault" --name "$cname" \
             --query "{id:id,keyType:policy.keyProperties.keyType,keySize:policy.keyProperties.keySize,curve:policy.keyProperties.curve,exportable:policy.keyProperties.exportable,reuseKey:policy.keyProperties.reuseKey,issuer:policy.issuerParameters.name,subject:policy.x509CertificateProperties.subject,dnsNames:policy.x509CertificateProperties.subjectAlternativeNames.dnsNames,validityMonths:policy.x509CertificateProperties.validityInMonths,expires:attributes.expires,created:attributes.created,lifetimeActions:policy.lifetimeActions,cer:cer}" \
             > "$TMP/c.json" 2> "$TMP/err.txt"; then
          sig=""
          cer="$(jq -r '.cer // ""' "$TMP/c.json" 2>/dev/null)"
          if [ -n "$cer" ] && command -v openssl >/dev/null 2>&1; then
            sig="$(printf '%s' "$cer" | openssl base64 -d -A 2>/dev/null | openssl x509 -inform DER -noout -text 2>/dev/null | awk -F': ' '/Signature Algorithm/ {print $2; exit}')"
          fi
          jq -c --arg vault "$vault" --arg sub "$sub" --arg name "$cname" --arg sig "$sig" '
            {vault: $vault, subscriptionId: $sub, name: $name}
            + ( . + {autoRenew: ([.lifetimeActions[]? | .action.actionType] | index("AutoRenew") != null),
                     signatureAlgorithm: $sig}
                | del(.cer) | del(.lifetimeActions) )' "$TMP/c.json" >> "$TMP/key-vault-certificates.ndjson" 2>/dev/null
        else
          log_error "vault $vault certificate $cname" "$TMP/err.txt"
          jq -c -n --arg vault "$vault" --arg sub "$sub" --arg name "$cname" --arg error "$(errline "$TMP/err.txt")" \
            '{vault: $vault, subscriptionId: $sub, name: $name, error: $error}' >> "$TMP/key-vault-certificates.ndjson"
        fi
      done < "$TMP/cl.tsv"
    else
      log_error "vault $vault certificates" "$TMP/err.txt"
      jq -c -n --arg vault "$vault" --arg sub "$sub" --arg error "$(errline "$TMP/err.txt")" \
        '{vault: $vault, subscriptionId: $sub, name: "(could not list certificates)", error: $error}' >> "$TMP/key-vault-certificates.ndjson"
    fi

    # Secrets: names and dates only. This script has no command that can read a secret value.
    if az_ro keyvault secret list --vault-name "$vault" \
         --query "[].{id:id,name:name,contentType:contentType,enabled:attributes.enabled,expires:attributes.expires,created:attributes.created,updated:attributes.updated,managed:managed}" \
         > "$TMP/sl.json" 2> "$TMP/err.txt"; then
      jq -c --arg vault "$vault" --arg sub "$sub" '
        .[] | {vault: $vault, subscriptionId: $sub, name: (.name // ((.id // "") | split("/") | .[4]))}
              + (del(.id) | del(.name))' "$TMP/sl.json" >> "$TMP/key-vault-secrets.ndjson" 2>/dev/null
    else
      log_error "vault $vault secrets" "$TMP/err.txt"
      jq -c -n --arg vault "$vault" --arg sub "$sub" --arg error "$(errline "$TMP/err.txt")" \
        '{vault: $vault, subscriptionId: $sub, name: "(could not list secrets)", error: $error}' >> "$TMP/key-vault-secrets.ndjson"
    fi
  done < <(jq -r '.[] | [(.name // ""), (.subscriptionId // "")] | @tsv' "$vaults" 2>/dev/null)
  finish_detail key-vault-keys
  finish_detail key-vault-certificates
  finish_detail key-vault-secrets
}

detail_appservice() {
  local id name sub
  : > "$TMP/app-service-config.ndjson"
  while IFS=$'\t' read -r id name sub; do
    [ -n "$id" ] || continue
    if az_ro webapp config show --ids "$id" > "$TMP/wc.json" 2> "$TMP/err.txt"; then
      jq -c --arg id "$id" --arg name "$name" --arg sub "$sub" '
        (if type == "array" then .[0] else . end)
        | {id: $id, name: $name, subscriptionId: $sub, minTlsVersion, minTlsCipherSuite, scmMinTlsVersion, ftpsState,
           http20Enabled, linuxFxVersion, windowsFxVersion, netFrameworkVersion, nodeVersion, pythonVersion,
           phpVersion, javaVersion, powerShellVersion, remoteDebuggingEnabled}' "$TMP/wc.json" >> "$TMP/app-service-config.ndjson" 2>/dev/null
    else
      log_error "app service config $name" "$TMP/err.txt"
      jq -c -n --arg id "$id" --arg name "$name" --arg sub "$sub" --arg error "$(errline "$TMP/err.txt")" \
        '{id: $id, name: $name, subscriptionId: $sub, error: $error}' >> "$TMP/app-service-config.ndjson"
    fi
    rm -f "$TMP/wc.json"
  done < <(jq -r '.[] | [(.id // ""), (.name // ""), (.subscriptionId // "")] | @tsv' "$OUT/graph/31-app-service-sites.json" 2>/dev/null)
  finish_detail app-service-config
}

detail_db_parameters() {  # detail_db_parameters postgres|mysql graphfile outname jmespath
  local engine="$1" src="$2" outname="$3" query="$4"
  local id name sub rg
  : > "$TMP/$outname.ndjson"
  while IFS=$'\t' read -r id name sub rg; do
    [ -n "$name" ] || continue
    if az_ro "$engine" flexible-server parameter list --resource-group "$rg" --server-name "$name" --subscription "$sub" \
         --query "$query" > "$TMP/p.json" 2> "$TMP/err.txt"; then
      jq -c --arg id "$id" --arg name "$name" --arg sub "$sub" \
        '{id: $id, name: $name, subscriptionId: $sub, parameters: .}' "$TMP/p.json" >> "$TMP/$outname.ndjson" 2>/dev/null
    else
      log_error "$engine parameters $name" "$TMP/err.txt"
      jq -c -n --arg id "$id" --arg name "$name" --arg sub "$sub" --arg error "$(errline "$TMP/err.txt")" \
        '{id: $id, name: $name, subscriptionId: $sub, error: $error}' >> "$TMP/$outname.ndjson"
    fi
  done < <(jq -r '.[] | [(.id // ""), (.name // ""), (.subscriptionId // ""), (.resourceGroup // "")] | @tsv' "$src" 2>/dev/null)
  finish_detail "$outname"
}

detail_dnssec() {
  local id zone sub rg
  : > "$TMP/dns-dnssec.ndjson"
  while IFS=$'\t' read -r id zone sub rg; do
    [ -n "$zone" ] || continue
    if az_ro network dns dnssec-config show --resource-group "$rg" --zone-name "$zone" --subscription "$sub" \
         > "$TMP/d.json" 2> "$TMP/err.txt"; then
      jq -c --arg id "$id" --arg zone "$zone" --arg sub "$sub" \
        '{id: $id, zone: $zone, subscriptionId: $sub, dnssec: "configured", state: (.provisioningState // null), signingKeys: (.signingKeys // null)}' \
        "$TMP/d.json" >> "$TMP/dns-dnssec.ndjson" 2>/dev/null
    else
      jq -c -n --arg id "$id" --arg zone "$zone" --arg sub "$sub" --arg note "$(errline "$TMP/err.txt")" \
        '{id: $id, zone: $zone, subscriptionId: $sub, dnssec: "not found or not readable", note: $note}' >> "$TMP/dns-dnssec.ndjson"
    fi
  done < <(jq -r '.[] | select(((.zoneType // "Public") | tostring | ascii_downcase) == "public")
                  | [(.id // ""), (.name // ""), (.subscriptionId // ""), (.resourceGroup // "")] | @tsv' "$OUT/graph/62-dns-zones.json" 2>/dev/null)
  finish_detail dns-dnssec
}

detail_diagnostics() {
  local id name type sub f
  : > "$TMP/diagnostic-settings.ndjson"
  : > "$TMP/diag-targets.tsv"
  for f in 40-key-vaults 25-application-gateways 24-front-door-and-cdn-profiles 30-api-management; do
    jq -r --arg kind "$f" '.[] | [(.id // ""), (.name // ""), ((.type // $kind) | tostring), (.subscriptionId // "")] | @tsv' \
      "$OUT/graph/$f.json" >> "$TMP/diag-targets.tsv" 2>/dev/null
  done
  while IFS=$'\t' read -r id name type sub; do
    [ -n "$id" ] || continue
    case "$type" in
      40-key-vaults) type="Key Vault" ;;
      25-application-gateways) type="Application Gateway" ;;
      30-api-management) type="API Management" ;;
    esac
    if az_ro monitor diagnostic-settings list --resource "$id" > "$TMP/ds.json" 2> "$TMP/err.txt"; then
      jq -c --arg id "$id" --arg name "$name" --arg type "$type" --arg sub "$sub" '
        (if type == "object" then (.value // []) else . end) as $s
        | {id: $id, name: $name, type: $type, subscriptionId: $sub,
           settings: [ $s[]? | {name,
                                toLogAnalytics: (.workspaceId != null),
                                toStorage: (.storageAccountId != null),
                                toEventHub: (.eventHubAuthorizationRuleId != null),
                                logs: [ .logs[]? | select(.enabled == true) | (.category // .categoryGroup) ]} ]}' \
        "$TMP/ds.json" >> "$TMP/diagnostic-settings.ndjson" 2>/dev/null
    else
      log_error "diagnostic settings $name" "$TMP/err.txt"
      jq -c -n --arg id "$id" --arg name "$name" --arg type "$type" --arg sub "$sub" --arg error "$(errline "$TMP/err.txt")" \
        '{id: $id, name: $name, type: $type, subscriptionId: $sub, error: $error}' >> "$TMP/diagnostic-settings.ndjson"
    fi
  done < "$TMP/diag-targets.tsv"
  finish_detail diagnostic-settings
}

detail_entra() {
  CUR_TIMEOUT="$AZ_TIMEOUT_LONG"
  # App registrations: which credentials exist and when they expire. Entra never returns the secret values,
  # and the hint field (first characters of a secret) is left out on purpose.
  if az_ro ad app list --all \
       --query "[].{appId:appId,displayName:displayName,signInAudience:signInAudience,certificates:keyCredentials[].{keyId:keyId,type:type,usage:usage,displayName:displayName,start:startDateTime,end:endDateTime},secrets:passwordCredentials[].{keyId:keyId,displayName:displayName,start:startDateTime,end:endDateTime}}" \
       > "$TMP/apps.json" 2> "$TMP/err.txt" && jq -c '.[]' "$TMP/apps.json" > "$TMP/entra-app-registrations.ndjson" 2>/dev/null; then
    :
  else
    log_error "Entra app registrations" "$TMP/err.txt"
    : > "$TMP/entra-app-registrations.ndjson"
  fi
  finish_detail entra-app-registrations

  if az_ro ad sp list --all --filter "tags/any(t:t eq 'WindowsAzureActiveDirectoryIntegratedApp')" \
       --query "[?preferredSingleSignOnMode=='saml'].{appId:appId,displayName:displayName,signOnMode:preferredSingleSignOnMode,signingKeyThumbprint:preferredTokenSigningKeyThumbprint,certificates:keyCredentials[].{keyId:keyId,type:type,usage:usage,displayName:displayName,start:startDateTime,end:endDateTime}}" \
       > "$TMP/sps.json" 2> "$TMP/err.txt" && jq -c '.[]' "$TMP/sps.json" > "$TMP/entra-saml-applications.ndjson" 2>/dev/null; then
    :
  else
    log_error "Entra SAML applications" "$TMP/err.txt"
    : > "$TMP/entra-saml-applications.ndjson"
  fi
  finish_detail entra-saml-applications
  CUR_TIMEOUT="$AZ_TIMEOUT"
}

if [ "$SKIP_KEYVAULT" -eq 1 ]; then
  say "    Key Vault details skipped (--skip-keyvault)"
else
  detail_keyvault
fi
detail_appservice
detail_db_parameters postgres "$OUT/graph/52-postgresql-flexible-servers.json" postgresql-parameters \
  "[?name=='require_secure_transport' || name=='password_encryption' || name=='azure.accepted_password_auth_method' || starts_with(name, 'ssl')].{name:name,value:value,defaultValue:defaultValue}"
detail_db_parameters mysql "$OUT/graph/53-mysql-flexible-servers.json" mysql-parameters \
  "[?name=='require_secure_transport' || name=='tls_version' || name=='default_authentication_plugin' || name=='authentication_policy' || starts_with(name, 'ssl')].{name:name,value:value,defaultValue:defaultValue}"
detail_dnssec
detail_diagnostics
if [ "$SKIP_ENTRA" -eq 1 ]; then
  say "    Entra lists skipped (--skip-entra)"
else
  detail_entra
fi

# ---- part 3: first-pass findings -----------------------------------------------------------
say ""
say "Part 3 of 4: first-pass findings"

FINDINGS="$OUT/first-pass-findings.csv"
: > "$TMP/findings.rows"

run_rule() {  # run_rule rule relative/file.json
  local rule="$1" rel="$2"
  [ -f "$OUT/$rel" ] || return 0
  if ! jq -r --arg rule "$rule" --arg src "$rel" -f "$HERE/lib/findings.jq" "$OUT/$rel" >> "$TMP/findings.rows" 2> "$TMP/err.txt"; then
    log_error "finding rule $rule" "$TMP/err.txt"
  fi
}

run_rule storage       graph/43-storage-accounts.json
run_rule mintls        graph/58-minimum-tls-all-services.json
run_rule redis         graph/55-redis-caches.json
run_rule managedredis  graph/56-managed-redis.json
run_rule appsites      graph/31-app-service-sites.json
run_rule appconfig     detail/app-service-config.json
run_rule containerapps graph/33-container-apps.json
run_rule nsg           graph/12-nsg-inbound-open-to-internet.json
run_rule keyvaults     graph/40-key-vaults.json
run_rule kvkeys        detail/key-vault-keys.json
run_rule kvcerts       detail/key-vault-certificates.json
run_rule vpn           graph/13-vpn-connections.json
run_rule frontdoor     graph/24-front-door-and-cdn-profiles.json
run_rule fdcustom      graph/20-front-door-custom-domains.json
run_rule ade           graph/38-vm-disk-encryption-extensions.json
run_rule acr           graph/47-container-registries.json
run_rule aks           graph/35-aks-clusters.json
run_rule appgw         graph/25-application-gateways.json
run_rule pgparams      detail/postgresql-parameters.json
run_rule myparams      detail/mysql-parameters.json
run_rule apim          graph/30-api-management.json
run_rule aadds         graph/61-entra-domain-services.json
run_rule vmssh         graph/36-virtual-machines.json
run_rule sshkeys       graph/39-ssh-public-keys.json
run_rule diag          detail/diagnostic-settings.json
run_rule entra         detail/entra-app-registrations.json
run_rule saml          detail/entra-saml-applications.json
run_rule defender      graph/70-defender-crypto-findings.json

{
  printf '%s\n' '"Priority","Resource","Post-quantum status","Current crypto","Action","NSA action","Platform","Service or product","Account, subscription or site","Region","Controlled by","Owner","Target date","On NSA flag list","Long-lived data","Internet-facing","Mission critical or widely depended on","Notes"'
  grep '^"High"' "$TMP/findings.rows"
  grep '^"Medium"' "$TMP/findings.rows"
  grep '^"Low"' "$TMP/findings.rows"
} > "$FINDINGS" 2>/dev/null
N_HIGH="$(grep -c '^"High"' "$TMP/findings.rows" 2>/dev/null)"; N_HIGH="${N_HIGH:-0}"
N_MED="$(grep -c '^"Medium"' "$TMP/findings.rows" 2>/dev/null)"; N_MED="${N_MED:-0}"
N_LOW="$(grep -c '^"Low"' "$TMP/findings.rows" 2>/dev/null)"; N_LOW="${N_LOW:-0}"
say "    $N_HIGH high, $N_MED medium, $N_LOW low"

# ---- part 4: hostnames for the handshake test, checklist workbook, summary, zip -------------
say ""
say "Part 4 of 4: hostname list, checklist workbook and summary"

: > "$TMP/hosts.txt"
add_hosts() {  # add_hosts graphname 'jq filter that prints one host or URL per line'
  [ -s "$OUT/graph/$1.json" ] || return 0
  jq -r "$2" "$OUT/graph/$1.json" >> "$TMP/hosts.txt" 2>/dev/null
}
add_hosts 20-front-door-custom-domains    '.[] | .hostName // empty'
add_hosts 21-front-door-endpoints         '.[] | .hostName // empty'
add_hosts 24b-front-door-classic-endpoints '.[] | .hostName // empty'
add_hosts 24c-cdn-classic-custom-domains  '.[] | .hostName // empty'
add_hosts 27-application-gateway-listeners '.[] | (.hostName // empty), ((.hostNames // [])[])'
add_hosts 30-api-management               '.[] | .gatewayUrl // empty'
add_hosts 30b-api-management-hostnames    '.[] | .hostName // empty'
add_hosts 31-app-service-sites            '.[] | select((.state // "Running") != "Stopped") | (.defaultHostName // empty), ((.hostNames // [])[])'
add_hosts 33-container-apps               '.[] | select(.external == true) | (.fqdn // empty), ((.customDomains // [])[] | .name // empty)'
add_hosts 55-redis-caches                 '.[] | select(.hostName != null) | "\(.hostName):\(.tlsPort // 6380)"'
add_hosts 43-storage-accounts             '[.[] | .blobEndpoint // empty] | .[0:3][]'
add_hosts 40-key-vaults                   '[.[] | .vaultUri // empty] | .[0:3][]'

{
  printf '%s\n' "# Hostnames found by the scan. One per line, as host or host:port (port 443 when left out)."
  printf '%s\n' "# Remove any line you do not want tested, and add hosts the scan could not see."
  printf '%s\n' "# Only the first three storage accounts and key vaults are listed, because they share Microsoft's front ends."
  sed -e 's#^[A-Za-z][A-Za-z0-9+.-]*://##' -e 's#/.*$##' "$TMP/hosts.txt" \
    | tr '[:upper:]' '[:lower:]' | grep -v '^\*' | grep -v '^[[:space:]]*$' | sort -u
  if [ -s "$OUT/graph/11-public-ip-addresses.json" ]; then
    jq -r '.[] | .fqdn // empty | "# " + . + "    (public IP name; remove the # to test it on port 443)"' \
      "$OUT/graph/11-public-ip-addresses.json" 2>/dev/null | sort -u
  fi
} > "$OUT/endpoints.txt"
N_HOSTS="$(grep -vc '^#' "$OUT/endpoints.txt" 2>/dev/null)"; N_HOSTS="${N_HOSTS:-0}"

FINISHED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
sort "$TMP/commands.log" | uniq -c | sed 's/^ *//' > "$TMP/commands.count"

jq -n --arg version "$VERSION" --arg started "$STARTED" --arg finished "$FINISHED" --arg tenant "$TENANT" \
      --arg user "$WHO" --arg scope "${SUBS:-all readable subscriptions}" \
      --slurpfile subs "$TMP/subs.json" --slurpfile az "$TMP/azversion.json" \
      --rawfile commands "$TMP/commands.count" \
      '{scan: "Post-quantum readiness scan for Azure", version: $version, started: $started, finished: $finished,
        tenantId: $tenant, runBy: $user, scope: $scope, subscriptions: $subs[0],
        azureCli: ($az[0]["azure-cli"] // null),
        commandsRun: ($commands | split("\n") | map(select(length > 0)))}' > "$OUT/manifest.json" 2>/dev/null

# The checklist workbook: the findings above on the Findings tab of the Post-Quantum Readiness Checklist.
# make-workbook.py reads only the files in the results folder and talks to nothing.
WORKBOOK_NAME="Post-Quantum-Readiness-Checklist.xlsx"
WORKBOOK=""
if ! command -v python3 >/dev/null 2>&1; then
  say "    python3 was not found, so $WORKBOOK_NAME was not written. first-pass-findings.csv holds the same rows."
elif [ ! -f "$HERE/lib/make-workbook.py" ] || [ ! -f "$HERE/lib/checklist-template.json" ]; then
  say "    lib/make-workbook.py or lib/checklist-template.json is missing, so $WORKBOOK_NAME was not written."
elif python3 -I "$HERE/lib/make-workbook.py" --results "$OUT" > /dev/null 2> "$TMP/err.txt"; then
  WORKBOOK="$OUT/$WORKBOOK_NAME"
else
  log_error "checklist workbook" "$TMP/err.txt"
  say "    $WORKBOOK_NAME could not be written (see errors.log). first-pass-findings.csv holds the same rows."
fi
N_ERRORS="$(grep -c . "$OUT/errors.log" 2>/dev/null)"; N_ERRORS="${N_ERRORS:-0}"

{
  printf 'Post-quantum readiness scan for Azure, version %s\n' "$VERSION"
  printf 'Started %s, finished %s (UTC)\n' "$STARTED" "$FINISHED"
  printf 'Tenant %s, run by %s\n' "$TENANT" "$WHO"
  printf 'Scope: %s\n\n' "${SUBS:-all readable subscriptions ($SUB_COUNT)}"
  printf 'Inventory queries: %s run, %s failed\n' "$GRAPH_TOTAL" "$GRAPH_FAILED"
  printf 'First-pass findings: %s high, %s medium, %s low\n' "$N_HIGH" "$N_MED" "$N_LOW"
  printf 'Hostnames listed for the handshake test: %s\n' "$N_HOSTS"
  if [ -n "$WORKBOOK" ]; then printf 'Checklist workbook: %s\n' "$WORKBOOK_NAME"; else printf 'Checklist workbook: not written\n'; fi
  printf 'Lines in errors.log: %s\n\n' "$N_ERRORS"
  printf 'Rows per file\n'
  awk -F'\t' '{printf "  %-52s %s\n", $1, $2}' "$TMP/counts.tsv"
  printf '\nAzure CLI commands run (count, command)\n'
  sed 's/^/  /' "$TMP/commands.count"
} > "$OUT/summary.txt"

ZIP="$OUT.zip"
if command -v zip >/dev/null 2>&1; then
  ( cd "$(dirname "$OUT")" && zip -q -r "$(basename "$ZIP")" "$(basename "$OUT")" ) || ZIP=""
else
  ZIP="$OUT.tar.gz"
  ( cd "$(dirname "$OUT")" && tar -czf "$(basename "$ZIP")" "$(basename "$OUT")" ) || ZIP=""
fi

say ""
say "Finished."
say "  Inventory queries:   $GRAPH_TOTAL run, $GRAPH_FAILED failed"
say "  First-pass findings: $N_HIGH high, $N_MED medium, $N_LOW low"
say "  Hostnames to test:   $N_HOSTS"
say "  Errors logged:       $N_ERRORS (errors.log lists each one; a failed step does not stop the rest)"
say ""
say "  Results folder: $OUT"
if [ -n "$WORKBOOK" ]; then say "  Checklist:      $WORKBOOK"; fi
if [ -n "$ZIP" ]; then say "  File to send back: $ZIP"; fi
say ""
say "Next: test the hostnames from the outside. The test adds its rows to the checklist and refreshes the zip."
say "  bash \"$HERE/tls-handshake-test.sh\" \"$OUT/endpoints.txt\""
