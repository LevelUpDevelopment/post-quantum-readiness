#!/usr/bin/env bash
# shellcheck disable=SC2016  # jq filters below use $ on purpose inside single quotes
# Post-quantum readiness scan for AWS.
#
# What it does: reads configuration that says where cryptography is used and how
# (TLS policies, certificates, keys, VPN tunnels, exposure), region by region, and writes it to a results folder.
#
# What it does not do: it changes nothing in AWS. It has no command that fetches a secret value,
# a parameter value, a private key or stored data. Four AWS list calls return sensitive fields nobody asked for
# (VPN pre-shared keys, Lambda environment variables, CloudFront origin headers, Amplify environment variables).
# Every reply is piped straight into a filter that keeps named fields only, so those are dropped in memory
# and are never written or shown.
#
# Every AWS CLI call goes through aws_ro below, which refuses any command not on ALLOWED_COMMANDS.
#
# Usage:  bash scan.sh [--yes] [--regions "us-east-1 us-east-2"] [--skip-s3] [--skip-iam]

set -u

VERSION="2026-12-04"
HERE="$(cd "$(dirname "$0")" && pwd)"

# The complete list of AWS CLI commands this script can run. All of them only read.
ALLOWED_COMMANDS='
sts get-caller-identity
iam list-account-aliases
ec2 describe-regions
acm list-certificates
acm describe-certificate
acm-pca list-certificate-authorities
amplify list-apps
apigateway get-rest-apis
apigateway get-domain-names
apigatewayv2 get-apis
apigatewayv2 get-domain-names
apprunner list-services
cloudfront list-distributions
cloudtrail describe-trails
cognito-idp list-user-pools
directconnect describe-connections
dynamodb list-tables
ec2 describe-security-groups
ec2 describe-vpn-connections
ec2 describe-client-vpn-endpoints
ec2 describe-instances
ec2 describe-key-pairs
ec2 describe-volumes
ec2 get-ebs-encryption-by-default
ecr describe-repositories
ecs list-clusters
efs describe-file-systems
eks list-clusters
eks describe-cluster
elasticache describe-replication-groups
elasticache describe-cache-clusters
elasticbeanstalk describe-environments
elb describe-load-balancers
elbv2 describe-load-balancers
elbv2 describe-listeners
iam get-account-summary
iam list-users
iam list-access-keys
iam list-saml-providers
iam list-open-id-connect-providers
iam list-server-certificates
kafka list-clusters-v2
kms list-keys
kms list-aliases
kms describe-key
kms get-key-rotation-status
lambda list-functions
memorydb describe-clusters
opensearch list-domain-names
opensearch describe-domain
rds describe-db-instances
rds describe-db-clusters
rds describe-db-proxies
rds describe-db-parameters
rds describe-db-cluster-parameters
redshift describe-clusters
rolesanywhere list-trust-anchors
route53 list-hosted-zones
route53 get-dnssec
s3api list-buckets
s3api get-bucket-encryption
s3api get-bucket-policy
secretsmanager list-secrets
sesv2 list-email-identities
sesv2 get-email-identity
signer list-signing-profiles
ssm describe-parameters
sso-admin list-instances
transfer list-servers
transfer describe-server
'

# Operations that can return secret values or stored data. These are refused even if someone adds them above.
DENIED_OPERATIONS='
get-secret-value
batch-get-secret-value
get-parameter
get-parameters
get-parameters-by-path
get-parameter-history
get-object
get-password-data
get-login-password
get-authorization-token
get-session-token
get-federation-token
get-function
get-function-configuration
describe-task-definition
describe-user-pool-client
describe-stacks
get-credential-report
export-certificate
get-records
get-item
'

ASSUME_YES=0
SKIP_S3=0
SKIP_IAM=0
REGIONS=""
PARALLEL="${PARALLEL:-6}"        # regions scanned at the same time
MAX_ITEMS="${MAX_ITEMS:-500}"    # most items of one kind, per region, to read in detail
AWS_TIMEOUT="${AWS_TIMEOUT:-180}"

usage() {
  cat <<'EOF'
Usage: bash scan.sh [options]

  --yes                 Do not ask for confirmation before starting
  --regions "a b"       Only scan these regions (default: every region enabled for the account)
  --skip-s3             Skip the per-bucket read of encryption and TLS policy
  --skip-iam            Skip the per-user read of access key ages
  --help                Show this text

The scan only reads. It writes a results folder and a zip file next to where you run it.
The folder holds Post-Quantum-Readiness-Checklist.xlsx with the findings filled in.
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --yes|-y) ASSUME_YES=1 ;;
    --skip-s3) SKIP_S3=1 ;;
    --skip-iam) SKIP_IAM=1 ;;
    --regions) shift; REGIONS="${1:-}" ;;
    --help|-h) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

say() { printf '%s\n' "$*"; }
die() { printf 'STOPPED: %s\n' "$*" >&2; exit 1; }

# ---- prerequisites ------------------------------------------------------------------------
command -v aws >/dev/null 2>&1 || die "The AWS CLI (aws) was not found. AWS CloudShell has it built in."
command -v jq >/dev/null 2>&1 || die "jq was not found. AWS CloudShell has it built in."
[ -d "$HERE/checks" ] || die "The checks folder is missing. Unzip the whole package and run scan.sh from inside it."
[ -f "$HERE/lib/findings.jq" ] || die "The lib folder is missing. Unzip the whole package and run scan.sh from inside it."

TIMEOUT_BIN=""
if command -v timeout >/dev/null 2>&1; then TIMEOUT_BIN="timeout"
elif command -v gtimeout >/dev/null 2>&1; then TIMEOUT_BIN="gtimeout"; fi

STAMP="$(date -u +%Y%m%d-%H%M%S)"
OUT="$PWD/pq-aws-scan-results-$STAMP"
TMP="$(mktemp -d 2>/dev/null || mktemp -d -t pqscan)" || die "Could not create a temporary folder."
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$OUT/inventory" "$OUT/detail" "$TMP/r/global" || die "Could not create $OUT"
: > "$TMP/commands.log"

export AWS_PAGER=""
export AWS_RETRY_MODE="${AWS_RETRY_MODE:-standard}"
export AWS_MAX_ATTEMPTS="${AWS_MAX_ATTEMPTS:-4}"

# ---- the only way this script talks to AWS -------------------------------------------------
aws_ro() {  # aws_ro REGION SERVICE OPERATION [arguments...]
  local region="$1" service="$2" op="$3"
  shift 3
  case "$op" in
    describe-*|list-*|get-*) ;;
    *) printf 'BLOCKED, not a read operation: aws %s %s\n' "$service" "$op" >&2; return 97 ;;
  esac
  if printf '%s\n' "$DENIED_OPERATIONS" | grep -Fxq -- "$op"; then
    printf 'BLOCKED, this operation can return secrets or data: aws %s %s\n' "$service" "$op" >&2
    return 97
  fi
  if ! printf '%s\n' "$ALLOWED_COMMANDS" | grep -Fxq -- "$service $op"; then
    printf 'BLOCKED, not on the read-only list: aws %s %s\n' "$service" "$op" >&2
    return 97
  fi
  printf '%s %s\n' "$service" "$op" >> "$TMP/commands.log"
  if [ -n "$TIMEOUT_BIN" ]; then
    "$TIMEOUT_BIN" "$AWS_TIMEOUT" aws "$service" "$op" "$@" --region "$region" --output json --cli-read-timeout 60 --cli-connect-timeout 15 </dev/null
  else
    aws "$service" "$op" "$@" --region "$region" --output json --cli-read-timeout 60 --cli-connect-timeout 15 </dev/null
  fi
}

errline() { tr '\n\r\t' '   ' < "$1" 2>/dev/null | sed 's/^ *//' | cut -c1-400; }

record_failure() {  # record_failure LABEL REGION DIR   (reads DIR/err.txt). Returns 0 for a real error, 1 for "not offered here".
  if grep -qiE 'Could not connect to the endpoint URL|not supported in this region|not available in this region|OptInRequired|SubscriptionRequiredException|is not subscribed|UnknownEndpoint|not authorized to use this service' "$3/err.txt" 2>/dev/null; then
    printf '%s in %s: this service is not offered or not turned on here\n' "$1" "$2" >> "$3/notes.log"
    return 1
  fi
  printf '%s in %s: %s\n' "$1" "$2" "$(errline "$3/err.txt")" >> "$3/errors.log"
  return 0
}

to_csv() {  # to_csv file.json  -> file.csv next to it
  local json="$1" csv="${1%.json}.csv"
  if ! jq -r -f "$HERE/lib/csv.jq" "$json" > "$csv" 2>/dev/null; then rm -f "$csv"; return 0; fi
  [ -s "$csv" ] || rm -f "$csv"
}

run_check() {  # run_check FILE CLI_REGION DIR ROW_REGION
  local file="$1" region="$2" dir="$3" rowregion="$4"
  local name command args rows svc op
  local -a rc
  name="$(basename "$file" .check)"
  command="$(sed -n 's/^command: *//p' "$file" | head -1)"
  args="$(sed -n 's/^args: *//p' "$file" | head -1)"
  rows="$(sed -n 's/^rows: *//p' "$file" | head -1)"
  svc="${command%% *}"
  op="${command#* }"
  # shellcheck disable=SC2086
  aws_ro "$region" "$svc" "$op" $args 2> "$dir/err.txt" \
    | jq -c --arg region "$rowregion" "($rows) | . + {region: \$region}" > "$dir/$name.ndjson" 2> "$dir/jqerr.txt"
  rc=("${PIPESTATUS[@]}")
  if [ "${rc[0]}" -ne 0 ]; then
    : > "$dir/$name.ndjson"
    if record_failure "$name" "$rowregion" "$dir"; then : > "$dir/$name.failed"; fi
  elif [ "${rc[1]}" -ne 0 ]; then
    : > "$dir/$name.failed"
    printf '%s in %s: the reply could not be read: %s\n' "$name" "$rowregion" "$(errline "$dir/jqerr.txt")" >> "$dir/errors.log"
  fi
}

detail_rows() {  # detail_rows LABEL REGION DIR OUTNAME FILTER [jq arguments...] -- SERVICE OPERATION [arguments...]
  local label="$1" region="$2" dir="$3" outname="$4" filter="$5"
  shift 5
  local -a jqargs=() rc
  while [ $# -gt 0 ] && [ "$1" != "--" ]; do jqargs+=("$1"); shift; done
  shift
  aws_ro "$region" "$@" 2> "$dir/err.txt" \
    | jq -c --arg region "$region" ${jqargs[@]+"${jqargs[@]}"} "($filter) | . + {region: \$region}" >> "$dir/$outname.ndjson" 2> "$dir/jqerr.txt"
  rc=("${PIPESTATUS[@]}")
  if [ "${rc[0]}" -ne 0 ]; then
    record_failure "$label" "$region" "$dir" || true
    return 1
  fi
  return 0
}

limit_note() {  # limit_note DIR WHAT COUNT
  if [ "$3" -gt "$MAX_ITEMS" ]; then
    printf '%s: %s found, only the first %s were read in detail\n' "$2" "$3" "$MAX_ITEMS" >> "$1/errors.log"
  fi
}

# ---- detail reads inside one region ---------------------------------------------------------
region_details() {
  local region="$1" dir="$2" n a b c d e spec manager state rot
  local -a rc

  # Listeners of each load balancer: protocol, TLS policy, certificates, and whether HTTP is redirected.
  : > "$dir/load-balancer-listeners.ndjson"
  n="$(wc -l < "$dir/20-load-balancers.ndjson" | tr -d ' ')"; limit_note "$dir" "load balancers in $region" "$n"
  while IFS=$'\t' read -r a b c d e; do
    [ -n "$a" ] || continue
    detail_rows "listeners of $b" "$region" "$dir" load-balancer-listeners \
      '.Listeners[]? | {loadBalancer: $name, scheme: $scheme, dnsName: $dns, loadBalancerType: $type, port: .Port, protocol: .Protocol, sslPolicy: .SslPolicy, certificates: [.Certificates[]?.CertificateArn], actions: [.DefaultActions[]? | {type: .Type, redirectProtocol: .RedirectConfig.Protocol}], mutualTls: .MutualAuthentication.Mode}' \
      --arg name "$b" --arg scheme "$c" --arg dns "$d" --arg type "$e" -- elbv2 describe-listeners --load-balancer-arn "$a"
  done < <(jq -r '[.arn, .name, .scheme, .dnsName, .type] | map(. // "-" | tostring) | @tsv' "$dir/20-load-balancers.ndjson" 2>/dev/null | head -n "$MAX_ITEMS")

  # Certificates: signature algorithm and what uses each one.
  : > "$dir/acm-certificate-details.ndjson"
  n="$(wc -l < "$dir/42-acm-certificates.ndjson" | tr -d ' ')"; limit_note "$dir" "ACM certificates in $region" "$n"
  while IFS= read -r a; do
    [ -n "$a" ] || continue
    detail_rows "certificate $a" "$region" "$dir" acm-certificate-details \
      '.Certificate | {arn: .CertificateArn, domainName: .DomainName, alternativeNames: .SubjectAlternativeNames, status: .Status, type: .Type, keyAlgorithm: .KeyAlgorithm, signatureAlgorithm: .SignatureAlgorithm, issuer: .Issuer, notAfter: .NotAfter, inUseBy: (.InUseBy // []), renewalEligibility: .RenewalEligibility}' \
      -- acm describe-certificate --certificate-arn "$a"
  done < <(jq -r '.arn // empty' "$dir/42-acm-certificates.ndjson" 2>/dev/null | head -n "$MAX_ITEMS")

  # KMS keys: type, use, who manages it, and rotation for your own symmetric keys. No key material is read.
  : > "$dir/kms-key-details.ndjson"
  n="$(wc -l < "$dir/40-kms-keys.ndjson" | tr -d ' ')"; limit_note "$dir" "KMS keys in $region" "$n"
  while IFS= read -r a; do
    [ -n "$a" ] || continue
    aws_ro "$region" kms describe-key --key-id "$a" 2> "$dir/err.txt" \
      | jq -c '.KeyMetadata | {keyId: .KeyId, manager: .KeyManager, state: .KeyState, keySpec: .KeySpec, usage: .KeyUsage, origin: .Origin, multiRegion: .MultiRegion, created: .CreationDate}' > "$dir/k.json" 2> "$dir/jqerr.txt"
    rc=("${PIPESTATUS[@]}")
    if [ "${rc[0]}" -ne 0 ] || [ ! -s "$dir/k.json" ]; then
      record_failure "KMS key $a" "$region" "$dir" || true
      jq -c -n --arg id "$a" --arg region "$region" --arg error "$(errline "$dir/err.txt")" '{keyId: $id, error: $error, region: $region}' >> "$dir/kms-key-details.ndjson"
      continue
    fi
    manager="$(jq -r '.manager // ""' "$dir/k.json")"; spec="$(jq -r '.keySpec // ""' "$dir/k.json")"; state="$(jq -r '.state // ""' "$dir/k.json")"
    rot="unknown"
    if [ "$manager" = "CUSTOMER" ] && [ "$spec" = "SYMMETRIC_DEFAULT" ] && [ "$state" = "Enabled" ]; then
      rot="$(aws_ro "$region" kms get-key-rotation-status --key-id "$a" 2>/dev/null | jq -r '.KeyRotationEnabled | tostring' 2>/dev/null)"
    fi
    jq -c --arg rot "${rot:-unknown}" --arg region "$region" --slurpfile aliases "$dir/41-kms-aliases.ndjson" '
      . as $k
      | . + {rotationEnabled: (if $rot == "true" then true elif $rot == "false" then false else null end),
             aliases: [$aliases[] | select(.keyId == $k.keyId) | .alias], region: $region}' "$dir/k.json" >> "$dir/kms-key-details.ndjson" 2>/dev/null
  done < <(jq -r '.keyId // empty' "$dir/40-kms-keys.ndjson" 2>/dev/null | head -n "$MAX_ITEMS")
  rm -f "$dir/k.json"

  # Database parameter groups: only the TLS and password settings.
  : > "$dir/rds-parameters.ndjson"
  local pfilter='{parameterGroup: $group, kind: $kind, usedBy: $users[0], parameters: [.Parameters[]? | .ParameterName as $n | select(["rds.force_ssl","require_secure_transport","ssl_min_protocol_version","ssl_max_protocol_version","ssl_groups","ssl_ciphers","tls_version","password_encryption","rds.accepted_password_auth_method","require_ssl"] | index($n)) | {name: .ParameterName, value: .ParameterValue, source: .Source}]}'
  while IFS= read -r a; do
    [ -n "$a" ] || continue
    jq -c -s --arg g "$a" '[.[] | select((.parameterGroups // []) | index($g)) | {id, engine, engineVersion}]' "$dir/50-rds-instances.ndjson" > "$dir/users.json" 2>/dev/null || echo '[]' > "$dir/users.json"
    detail_rows "parameter group $a" "$region" "$dir" rds-parameters "$pfilter" \
      --arg group "$a" --arg kind "instance" --slurpfile users "$dir/users.json" -- rds describe-db-parameters --db-parameter-group-name "$a"
  done < <(jq -r '.parameterGroups[]? // empty' "$dir/50-rds-instances.ndjson" 2>/dev/null | sort -u | head -n "$MAX_ITEMS")
  while IFS= read -r a; do
    [ -n "$a" ] || continue
    jq -c -s --arg g "$a" '[.[] | select(.parameterGroup == $g) | {id, engine, engineVersion}]' "$dir/51-rds-clusters.ndjson" > "$dir/users.json" 2>/dev/null || echo '[]' > "$dir/users.json"
    detail_rows "cluster parameter group $a" "$region" "$dir" rds-parameters "$pfilter" \
      --arg group "$a" --arg kind "cluster" --slurpfile users "$dir/users.json" -- rds describe-db-cluster-parameters --db-cluster-parameter-group-name "$a"
  done < <(jq -r '.parameterGroup // empty' "$dir/51-rds-clusters.ndjson" 2>/dev/null | sort -u | head -n "$MAX_ITEMS")
  rm -f "$dir/users.json"

  # EKS clusters: version, API server exposure, secrets encryption.
  : > "$dir/eks-cluster-details.ndjson"
  while IFS= read -r a; do
    [ -n "$a" ] || continue
    detail_rows "EKS cluster $a" "$region" "$dir" eks-cluster-details \
      '.cluster | {name: .name, version: .version, platformVersion: .platformVersion, endpoint: .endpoint, endpointPublicAccess: .resourcesVpcConfig.endpointPublicAccess, endpointPrivateAccess: .resourcesVpcConfig.endpointPrivateAccess, publicAccessCidrs: .resourcesVpcConfig.publicAccessCidrs, secretsEncryption: (((.encryptionConfig // []) | length) > 0)}' \
      -- eks describe-cluster --name "$a"
  done < <(jq -r '.name // empty' "$dir/34-eks-clusters.ndjson" 2>/dev/null | head -n "$MAX_ITEMS")

  # OpenSearch domains: HTTPS enforcement, TLS policy, encryption between nodes and at rest.
  : > "$dir/opensearch-domain-details.ndjson"
  while IFS= read -r a; do
    [ -n "$a" ] || continue
    detail_rows "OpenSearch domain $a" "$region" "$dir" opensearch-domain-details \
      '.DomainStatus | {name: .DomainName, engineVersion: .EngineVersion, endpoint: .Endpoint, inVpc: (.VPCOptions.VPCId != null), enforceHttps: .DomainEndpointOptions.EnforceHTTPS, tlsPolicy: .DomainEndpointOptions.TLSSecurityPolicy, customEndpoint: .DomainEndpointOptions.CustomEndpoint, nodeToNodeEncryption: .NodeToNodeEncryptionOptions.Enabled, atRestEncryption: .EncryptionAtRestOptions.Enabled}' \
      -- opensearch describe-domain --domain-name "$a"
  done < <(jq -r '.name // empty' "$dir/56-opensearch-domains.ndjson" 2>/dev/null | head -n "$MAX_ITEMS")

  # Transfer Family servers: protocols and security policy.
  : > "$dir/transfer-server-details.ndjson"
  while IFS= read -r a; do
    [ -n "$a" ] || continue
    detail_rows "Transfer server $a" "$region" "$dir" transfer-server-details \
      '.Server | {id: .ServerId, protocols: .Protocols, securityPolicy: .SecurityPolicyName, endpointType: .EndpointType, state: .State, identityProvider: .IdentityProviderType}' \
      -- transfer describe-server --server-id "$a"
  done < <(jq -r '.id // empty' "$dir/80-transfer-servers.ndjson" 2>/dev/null | head -n "$MAX_ITEMS")

  # SES domains: DKIM signing key length.
  : > "$dir/ses-dkim.ndjson"
  while IFS= read -r a; do
    [ -n "$a" ] || continue
    detail_rows "SES identity $a" "$region" "$dir" ses-dkim \
      '{name: $name, type: .IdentityType, verified: .VerifiedForSendingStatus, dkimEnabled: .DkimAttributes.SigningEnabled, dkimStatus: .DkimAttributes.Status, dkimOrigin: .DkimAttributes.SigningAttributesOrigin, dkimKeyLength: (.DkimAttributes.CurrentSigningKeyLength // .DkimAttributes.NextSigningKeyLength)}' \
      --arg name "$a" -- sesv2 get-email-identity --email-identity "$a"
  done < <(jq -r 'select(.type == "DOMAIN") | .name // empty' "$dir/81-ses-identities.ndjson" 2>/dev/null | head -n "$MAX_ITEMS")
}

scan_region() {
  local region="$1" dir="$TMP/r/$1" f rows errs
  mkdir -p "$dir"
  : > "$dir/errors.log"; : > "$dir/notes.log"
  for f in "$HERE"/checks/*.check; do
    grep -q '^scope: *regional' "$f" || continue
    run_check "$f" "$region" "$dir" "$region"
  done
  region_details "$region" "$dir"
  rows="$(cat "$dir"/*.ndjson 2>/dev/null | wc -l | tr -d ' ')"
  errs="$(grep -c . "$dir/errors.log" 2>/dev/null)"
  printf '    %-16s %6s rows, %s errors\n' "$region" "$rows" "${errs:-0}"
}

# ---- sign-in and scope --------------------------------------------------------------------
HOME_REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-}}"
[ -n "$HOME_REGION" ] || HOME_REGION="$(aws configure get region 2>/dev/null || true)"
[ -n "$HOME_REGION" ] || HOME_REGION="us-east-1"

if ! aws_ro "$HOME_REGION" sts get-caller-identity > "$TMP/identity.json" 2> "$TMP/err.txt"; then
  die "No AWS sign-in was found. In CloudShell you are signed in automatically; elsewhere run 'aws configure' or 'aws sso login' first. $(errline "$TMP/err.txt")"
fi
ACCOUNT="$(jq -r '.Account // ""' "$TMP/identity.json")"
WHO="$(jq -r '.Arn // ""' "$TMP/identity.json")"
ALIAS="$(aws_ro "$HOME_REGION" iam list-account-aliases 2>/dev/null | jq -r '.AccountAliases[0] // ""' 2>/dev/null)"
aws --version > "$TMP/awsversion.txt" 2>&1 || true

if [ -z "$REGIONS" ]; then
  REGIONS="$(aws_ro "$HOME_REGION" ec2 describe-regions 2> "$TMP/err.txt" | jq -r '.Regions[]?.RegionName' 2>/dev/null | sort | tr '\n' ' ')"
  REGIONS="${REGIONS% }"
  [ -n "$REGIONS" ] || die "Could not list the account's regions. Pass them yourself with --regions \"us-east-1 us-east-2\". $(errline "$TMP/err.txt")"
fi
REGION_COUNT="$(printf '%s\n' "$REGIONS" | wc -w | tr -d ' ')"

say "Post-quantum readiness scan for AWS, version $VERSION"
say ""
say "  Account:        $ACCOUNT${ALIAS:+ ($ALIAS)}"
say "  Signed in as:   $WHO"
say "  Regions:        $REGION_COUNT ($REGIONS)"
say "  Results folder: $OUT"
case "$WHO" in
  *:root) say ""; say "  You are signed in as the root user. The scan works, but a read-only role is the safer way to run it." ;;
esac
say ""
say "This scan only reads. It changes nothing and writes no secret values, parameter values or private keys."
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

# ---- part 1: account-wide checks -----------------------------------------------------------
say ""
say "Part 1 of 4: account-wide checks"
G="$TMP/r/global"
: > "$G/errors.log"; : > "$G/notes.log"
for f in "$HERE"/checks/*.check; do
  grep -q '^scope: *global' "$f" || continue
  run_check "$f" "$HOME_REGION" "$G" "global"
done

# DNSSEC signing for each public hosted zone.
: > "$G/route53-dnssec.ndjson"
while IFS=$'\t' read -r zid zname; do
  [ -n "$zid" ] || continue
  aws_ro "$HOME_REGION" route53 get-dnssec --hosted-zone-id "$zid" 2> "$G/err.txt" \
    | jq -c --arg zone "$zname" --arg id "$zid" '{zone: $zone, zoneId: $id, signing: .Status.ServeSignature, keySigningKeys: [.KeySigningKeys[]? | {name: .Name, algorithm: .SigningAlgorithmMnemonic, status: .Status}], region: "global"}' >> "$G/route53-dnssec.ndjson" 2>/dev/null
  if [ "${PIPESTATUS[0]}" -ne 0 ]; then record_failure "DNSSEC for $zname" "global" "$G" || true; fi
done < <(jq -r 'select(.private != true) | [.id, .name] | map(. // "-" | tostring) | @tsv' "$G/77-route53-hosted-zones.ndjson" 2>/dev/null | head -n "$MAX_ITEMS")

# Per bucket: default encryption, and whether the bucket policy refuses requests that do not use TLS.
# The policy text itself is not kept, only those two answers.
: > "$G/s3-bucket-settings.ndjson"
if [ "$SKIP_S3" -eq 1 ]; then
  say "    S3 bucket settings skipped (--skip-s3)"
else
  n="$(wc -l < "$G/78-s3-buckets.ndjson" | tr -d ' ')"; limit_note "$G" "S3 buckets" "$n"
  while IFS=$'\t' read -r bucket bregion; do
    [ -n "$bucket" ] || continue
    r="$HOME_REGION"; [ "$bregion" != "-" ] && r="$bregion"
    berr=""
    enc="$(aws_ro "$r" s3api get-bucket-encryption --bucket "$bucket" 2> "$G/err.txt" \
           | jq -c '[.ServerSideEncryptionConfiguration.Rules[]? | .ApplyServerSideEncryptionByDefault | {algorithm: .SSEAlgorithm, kmsKey: .KMSMasterKeyID}] | .[0] // null' 2>/dev/null)"
    if [ -z "$enc" ]; then
      enc="null"
      if ! grep -q 'ServerSideEncryptionConfigurationNotFoundError' "$G/err.txt" 2>/dev/null; then berr="$(errline "$G/err.txt")"; fi
    fi
    aws_ro "$r" s3api get-bucket-policy --bucket "$bucket" 2> "$G/err.txt" \
      | jq -c '(.Policy | fromjson | .Statement | if type == "array" then . else [.] end) as $st
               | {hasPolicy: true,
                  tlsOnly: any($st[]; .Effect == "Deny" and ((.Condition.Bool["aws:SecureTransport"] | if type == "array" then .[0] else . end | tostring) == "false")),
                  minimumTls: ([$st[] | select(.Effect == "Deny") | .Condition.NumericLessThan["s3:TlsVersion"] // empty | tostring] | .[0] // null)}' > "$G/pol.json" 2>/dev/null
    if [ "${PIPESTATUS[0]}" -ne 0 ] || [ ! -s "$G/pol.json" ]; then
      if grep -q 'NoSuchBucketPolicy' "$G/err.txt" 2>/dev/null; then
        echo '{"hasPolicy":false,"tlsOnly":false,"minimumTls":null}' > "$G/pol.json"
      else
        echo '{"hasPolicy":null,"tlsOnly":null,"minimumTls":null}' > "$G/pol.json"
        berr="${berr:-$(errline "$G/err.txt")}"
      fi
    fi
    if [ -n "$berr" ]; then printf 'S3 bucket %s: %s\n' "$bucket" "$berr" >> "$G/errors.log"; fi
    jq -c -n --arg bucket "$bucket" --arg br "$bregion" --argjson enc "$enc" --arg error "$berr" --slurpfile pol "$G/pol.json" \
      '{bucket: $bucket, bucketRegion: (if $br == "-" then null else $br end), defaultEncryption: $enc} + $pol[0]
       + (if $error == "" then {} else {error: $error} end) + {region: "global"}' >> "$G/s3-bucket-settings.ndjson" 2>/dev/null
  done < <(jq -r '[.name, .bucketRegion] | map(. // "-" | tostring) | @tsv' "$G/78-s3-buckets.ndjson" 2>/dev/null | head -n "$MAX_ITEMS")
  rm -f "$G/pol.json"
fi

# Access keys per user: status and age only. Key ids are not kept.
: > "$G/iam-access-keys.ndjson"
if [ "$SKIP_IAM" -eq 1 ]; then
  say "    IAM access key ages skipped (--skip-iam)"
else
  n="$(wc -l < "$G/71-iam-users.ndjson" | tr -d ' ')"; limit_note "$G" "IAM users" "$n"
  while IFS= read -r user; do
    [ -n "$user" ] || continue
    aws_ro "$HOME_REGION" iam list-access-keys --user-name "$user" 2> "$G/err.txt" \
      | jq -c --arg user "$user" '.AccessKeyMetadata[]? | {userName: $user, status: .Status, created: .CreateDate, region: "global"}' >> "$G/iam-access-keys.ndjson" 2>/dev/null
    if [ "${PIPESTATUS[0]}" -ne 0 ]; then record_failure "access keys of $user" "global" "$G" || true; fi
  done < <(jq -r '.userName // empty' "$G/71-iam-users.ndjson" 2>/dev/null | head -n "$MAX_ITEMS")
fi
say "    account-wide: $(cat "$G"/*.ndjson 2>/dev/null | wc -l | tr -d ' ') rows, $(grep -c . "$G/errors.log" 2>/dev/null) errors"

# ---- part 2: every region, several at a time ------------------------------------------------
say ""
say "Part 2 of 4: $REGION_COUNT regions, $PARALLEL at a time"
say "    A group of regions takes several minutes in CloudShell. Each region's line appears when it is done."
running=0; batch=""
for region in $REGIONS; do
  scan_region "$region" &
  running=$((running + 1)); batch="$batch $region"
  if [ "$running" -ge "$PARALLEL" ]; then say "    started:$batch"; wait; running=0; batch=""; fi
done
if [ -n "$batch" ]; then say "    started:$batch"; fi
wait

# Bring every region's rows together: one file per check.
: > "$OUT/errors.log"; : > "$OUT/notes.log"; : > "$TMP/counts.tsv"
cat "$TMP"/r/*/errors.log >> "$OUT/errors.log" 2>/dev/null
cat "$TMP"/r/*/notes.log >> "$OUT/notes.log" 2>/dev/null
CHECK_TOTAL=0; CHECK_FAILED=0
for name in $(find "$TMP/r" -name '*.ndjson' -exec basename {} .ndjson \; | sort -u); do
  if [ -f "$HERE/checks/$name.check" ]; then sub="inventory"; CHECK_TOTAL=$((CHECK_TOTAL + 1)); else sub="detail"; fi
  cat "$TMP"/r/*/"$name".ndjson 2>/dev/null | jq -s '.' > "$OUT/$sub/$name.json" 2>/dev/null || echo '[]' > "$OUT/$sub/$name.json"
  to_csv "$OUT/$sub/$name.json"
  count="$(jq 'length' "$OUT/$sub/$name.json" 2>/dev/null || echo 0)"
  failed="$(find "$TMP/r" -name "$name.failed" | wc -l | tr -d ' ')"
  if [ "$failed" -gt 0 ]; then
    CHECK_FAILED=$((CHECK_FAILED + 1))
    printf '%s/%s\t%s rows, FAILED in %s place(s)\n' "$sub" "$name" "$count" "$failed" >> "$TMP/counts.tsv"
  else
    printf '%s/%s\t%s\n' "$sub" "$name" "$count" >> "$TMP/counts.tsv"
  fi
done

# ---- part 3: first-pass findings -----------------------------------------------------------
say ""
say "Part 3 of 4: first-pass findings"
FINDINGS="$OUT/first-pass-findings.csv"
: > "$TMP/findings.rows"

run_rule() {  # run_rule rule relative/file.json
  local rule="$1" rel="$2"
  [ -f "$OUT/$rel" ] || return 0
  if ! jq -r --arg rule "$rule" --arg src "$rel" --arg account "$ACCOUNT" -f "$HERE/lib/findings.jq" "$OUT/$rel" >> "$TMP/findings.rows" 2> "$TMP/err.txt"; then
    printf 'finding rule %s: %s\n' "$rule" "$(errline "$TMP/err.txt")" >> "$OUT/errors.log"
  fi
}

run_rule listeners     detail/load-balancer-listeners.json
run_rule classicelb    inventory/21-classic-load-balancers.json
run_rule cloudfront    inventory/22-cloudfront-distributions.json
run_rule restapis      inventory/23-api-gateway-rest-apis.json
run_rule restdomains   inventory/24-api-gateway-rest-domains.json
run_rule httpdomains   inventory/26-api-gateway-http-domains.json
run_rule sg            inventory/10-security-group-rules-open-to-internet.json
run_rule vpn           inventory/11-vpn-connections.json
run_rule dx            inventory/13-direct-connect-connections.json
run_rule rdsinstances  inventory/50-rds-instances.json
run_rule rdsclusters   inventory/51-rds-clusters.json
run_rule rdsparams     detail/rds-parameters.json
run_rule rdsproxies    inventory/52-rds-proxies.json
run_rule elasticache   inventory/53-elasticache-replication-groups.json
run_rule cacheclusters inventory/54-elasticache-clusters.json
run_rule memorydb      inventory/55-memorydb-clusters.json
run_rule opensearch    detail/opensearch-domain-details.json
run_rule msk           inventory/57-msk-clusters.json
run_rule redshift      inventory/58-redshift-clusters.json
run_rule ebs           inventory/59-ebs-volumes.json
run_rule ebsdefault    inventory/60-ebs-default-encryption.json
run_rule keypairs      inventory/31-ec2-key-pairs.json
run_rule lambda        inventory/32-lambda-functions.json
run_rule eks           detail/eks-cluster-details.json
run_rule kms           detail/kms-key-details.json
run_rule acm           detail/acm-certificate-details.json
run_rule pca           inventory/43-private-certificate-authorities.json
run_rule secrets       inventory/44-secrets-manager-secrets.json
run_rule cloudtrail    inventory/79-cloudtrail-trails.json
run_rule iamsummary    inventory/70-iam-account-summary.json
run_rule iamkeys       detail/iam-access-keys.json
run_rule saml          inventory/72-iam-saml-providers.json
run_rule servercerts   inventory/74-iam-server-certificates.json
run_rule dnssec        detail/route53-dnssec.json
run_rule s3            detail/s3-bucket-settings.json
run_rule transfer      detail/transfer-server-details.json
run_rule ses           detail/ses-dkim.json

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

# ---- part 4: hostnames for the handshake test, summary, zip --------------------------------
say ""
say "Part 4 of 4: hostname list and summary"

: > "$TMP/hosts.txt"
add_hosts() {  # add_hosts sub/name 'jq filter that prints one host or URL per line'
  [ -s "$OUT/$1.json" ] || return 0
  jq -r "$2" "$OUT/$1.json" >> "$TMP/hosts.txt" 2>/dev/null
}
add_hosts detail/load-balancer-listeners         '.[] | select(.scheme == "internet-facing" and (.protocol == "HTTPS" or .protocol == "TLS")) | "\(.dnsName):\(.port)"'
add_hosts inventory/21-classic-load-balancers    '.[] | select(.scheme == "internet-facing") | . as $l | .listeners[]? | select(.protocol == "HTTPS" or .protocol == "SSL") | "\($l.dnsName):\(.port)"'
add_hosts inventory/22-cloudfront-distributions  '.[] | select(.enabled == true) | (.domainName // empty), (.aliases[]?)'
add_hosts inventory/23-api-gateway-rest-apis     '.[] | select(.executeApiDisabled != true and (((.endpointTypes // []) | index("PRIVATE")) == null)) | "\(.id).execute-api.\(.region).amazonaws.com"'
add_hosts inventory/24-api-gateway-rest-domains  '.[] | .domainName // empty'
add_hosts inventory/25-api-gateway-http-apis     '.[] | select(.executeApiDisabled != true) | .endpoint // empty'
add_hosts inventory/26-api-gateway-http-domains  '.[] | .domainName // empty'
add_hosts inventory/27-app-runner-services       '.[] | .url // empty'
add_hosts inventory/28-elastic-beanstalk-environments '.[] | .cname // empty'
add_hosts detail/opensearch-domain-details       '.[] | select(.inVpc != true) | (.customEndpoint // .endpoint) // empty'

{
  printf '%s\n' "# Hostnames found by the scan. One per line, as host or host:port (port 443 when left out)."
  printf '%s\n' "# Remove any line you do not want tested, and add hosts the scan could not see."
  sed -e 's#^[A-Za-z][A-Za-z0-9+.-]*://##' -e 's#/.*$##' "$TMP/hosts.txt" \
    | tr '[:upper:]' '[:lower:]' | grep -v '^\*' | grep -v '^[[:space:]]*$' | sort -u
  printf '%s\n' "# AWS's own service endpoints in $HOME_REGION, to record what AWS accepts on its side."
  printf '%s\n' "kms.$HOME_REGION.amazonaws.com" "secretsmanager.$HOME_REGION.amazonaws.com" "s3.$HOME_REGION.amazonaws.com"
} > "$OUT/endpoints.txt"
N_HOSTS="$(grep -vc '^#' "$OUT/endpoints.txt" 2>/dev/null)"; N_HOSTS="${N_HOSTS:-0}"

FINISHED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
N_NOTES="$(grep -c . "$OUT/notes.log" 2>/dev/null)"; N_NOTES="${N_NOTES:-0}"
sort "$TMP/commands.log" | uniq -c | sed 's/^ *//' > "$TMP/commands.count"

jq -n --arg version "$VERSION" --arg started "$STARTED" --arg finished "$FINISHED" --arg account "$ACCOUNT" \
      --arg alias "$ALIAS" --arg user "$WHO" --arg regions "$REGIONS" --arg home "$HOME_REGION" \
      --rawfile cli "$TMP/awsversion.txt" --rawfile commands "$TMP/commands.count" \
      '{scan: "Post-quantum readiness scan for AWS", version: $version, started: $started, finished: $finished,
        accountId: $account, accountAlias: (if $alias == "" then null else $alias end), runBy: $user,
        regions: ($regions | split(" ")), homeRegion: $home, awsCli: ($cli | split("\n")[0]),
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
  printf 'checklist workbook: %s\n' "$(errline "$TMP/err.txt")" >> "$OUT/errors.log"
  say "    $WORKBOOK_NAME could not be written (see errors.log). first-pass-findings.csv holds the same rows."
fi
N_ERRORS="$(grep -c . "$OUT/errors.log" 2>/dev/null)"; N_ERRORS="${N_ERRORS:-0}"

{
  printf 'Post-quantum readiness scan for AWS, version %s\n' "$VERSION"
  printf 'Started %s, finished %s (UTC)\n' "$STARTED" "$FINISHED"
  printf 'Account %s%s, run by %s\n' "$ACCOUNT" "${ALIAS:+ ($ALIAS)}" "$WHO"
  printf 'Regions (%s): %s\n\n' "$REGION_COUNT" "$REGIONS"
  printf 'Checks: %s run, %s failed somewhere\n' "$CHECK_TOTAL" "$CHECK_FAILED"
  printf 'First-pass findings: %s high, %s medium, %s low\n' "$N_HIGH" "$N_MED" "$N_LOW"
  printf 'Hostnames listed for the handshake test: %s\n' "$N_HOSTS"
  if [ -n "$WORKBOOK" ]; then printf 'Checklist workbook: %s\n' "$WORKBOOK_NAME"; else printf 'Checklist workbook: not written\n'; fi
  printf 'Lines in errors.log: %s\n' "$N_ERRORS"
  printf 'Lines in notes.log (services not offered in a region): %s\n\n' "$N_NOTES"
  printf 'Rows per file\n'
  awk -F'\t' '{printf "  %-56s %s\n", $1, $2}' "$TMP/counts.tsv"
  printf '\nAWS CLI commands run (count, command)\n'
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
say "  Checks:              $CHECK_TOTAL run, $CHECK_FAILED failed somewhere"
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
