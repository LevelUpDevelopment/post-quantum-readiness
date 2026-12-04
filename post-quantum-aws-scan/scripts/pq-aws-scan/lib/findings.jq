# First-pass findings for AWS. One rule per run:
#   jq -r --arg rule NAME --arg src SOURCEFILE --arg account ACCOUNT_ID -f lib/findings.jq DATAFILE
# Every rule reads one results file and writes CSV rows in the column order of the checklist's
# Findings tab (all 18 columns, so rows paste straight in): Priority, Resource, Post-quantum status,
# Current crypto, Action, NSA action, Platform, Service or product, Account, Region, Controlled by,
# then Owner, Target date, On NSA flag list, Long-lived data, Internet-facing and Mission critical left
# blank for the reviewer, and Notes holding the results file the row came from.
# These rules only cover settings whose meaning is unambiguous. They are a starting point, not the review.

def str: if . == null then "" else tostring end;

def row($p; $res; $st; $cur; $act; $nsa; $svc; $region; $ctl):
  [$p, ($res | str), $st, $cur, $act, $nsa, "AWS", $svc, $account, ($region | str), $ctl, "", "", "", "", "", "", "Source: " + $src];

def nowstamp: now | strftime("%Y-%m-%dT%H:%M:%S");
def is_past($now): (str != "") and ((str)[0:19] < $now);
def days_old($nowsec): (try ((str)[0:19] + "Z" | fromdateiso8601) catch null) as $t
  | if $t == null then null else (($nowsec - $t) / 86400 | floor) end;
def inlist($list; $v): ($list | index($v)) != null;
def major: (str | split(".") | .[0] | tonumber? // 0);
def by_region(f): group_by(.region) | .[] | f;

# ---- load balancer TLS policies ---------------------------------------------------------------
def elb_policy_kind:
  str as $p
  | if $p == "" then "none"
    elif ($p | test("-PQ-")) then "pq"
    elif ($p | test("2016-08|2015-05|2015-04|TLS-1-0|TLS-1-1|TLS13-1-0|TLS13-1-1|FS-2018-06|FS-1-1")) then "legacy"
    else "classical" end;

def r_listeners:
  .[] | . as $l
  | "\($l.loadBalancer | str) port \($l.port | str)" as $res
  | ($l.protocol | str) as $proto
  | if $proto == "HTTP" then
      (if any($l.actions[]?; .type == "redirect" and (.redirectProtocol | str) == "HTTPS") then empty
       elif ($l.scheme | str) == "internet-facing" then
         row("High"; $res; "Not encrypted"; "Plain HTTP is served to the internet instead of being redirected to HTTPS";
             "Change the listener's default action to a redirect to HTTPS"; "2 TLS 1.3"; "Load balancer listener"; $l.region; "You")
       else
         row("Medium"; $res; "Not encrypted"; "Plain HTTP on an internal load balancer";
             "Move the listener to HTTPS or TLS unless something upstream already encrypts the hop"; "2 TLS 1.3"; "Load balancer listener"; $l.region; "You")
       end)
    elif $proto == "HTTPS" or $proto == "TLS" then
      ($l.sslPolicy | elb_policy_kind) as $k
      | if $k == "pq" then
          row("Low"; $res; "PQ hybrid on"; "TLS policy " + ($l.sslPolicy | str);
              "Nothing to change. Confirm with the handshake test. The certificate is still classical";
              "2 TLS 1.3"; "Load balancer listener"; $l.region; "You")
        elif $k == "legacy" then
          row("Medium"; $res; "Not enforced"; "TLS policy " + ($l.sslPolicy | str) + ", which still accepts TLS 1.0 or 1.1";
              "Switch to a post-quantum policy such as ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09";
              "2 TLS 1.3"; "Load balancer listener"; $l.region; "You")
        else
          row("Medium"; $res; "Quantum-vulnerable"; "TLS policy " + ($l.sslPolicy | str) + ", classical key exchange only";
              "Switch to a post-quantum policy such as ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09. It is a setting change on the listener";
              "2 TLS 1.3"; "Load balancer listener"; $l.region; "You")
        end
    else empty
    end;

def r_classicelb:
  .[] | . as $l | $l.listeners[]? | . as $x
  | "\($l.name | str) port \($x.port | str)" as $res
  | ($x.protocol | str) as $proto
  | if ($proto == "HTTP" or $proto == "TCP") and ($l.scheme | str) == "internet-facing" then
      row("High"; $res; "Not encrypted"; "Classic Load Balancer listener on " + $proto + " with no TLS";
          "Move to an Application or Network Load Balancer with an HTTPS or TLS listener"; "2 TLS 1.3"; "Classic Load Balancer"; $l.region; "You")
    elif $proto == "HTTPS" or $proto == "SSL" then
      row("Medium"; $res; "Quantum-vulnerable"; "Classic Load Balancer, " + $proto + ", policies " + (($x.policies // []) | join(", "));
          "Record the policy, then plan a move to an Application or Network Load Balancer, which have post-quantum TLS policies";
          "5 Updates"; "Classic Load Balancer"; $l.region; "You")
    else empty
    end;

def r_cloudfront:
  .[] | select(.enabled == true) | . as $d
  | (($d.aliases // [])[0] // $d.domainName | str) as $res
  | (if inlist(($d.viewerProtocolPolicies // []); "allow-all") then
       row("Medium"; $res; "Not enforced"; "A cache behavior allows plain HTTP from viewers";
           "Set the viewer protocol policy to redirect HTTP to HTTPS, or HTTPS only"; "2 TLS 1.3"; "CloudFront"; "global"; "You")
     else empty end),
    (if inlist(["SSLv3", "TLSv1", "TLSv1_2016", "TLSv1.1_2016"]; ($d.minimumTls | str)) then
       row("Medium"; $res; "Not enforced"; "Minimum viewer TLS is " + ($d.minimumTls | str);
           (if $d.defaultCertificate == true
            then "CloudFront fixes the minimum at TLSv1 while a distribution uses the default cloudfront.net certificate. Give it your own domain name and certificate, then choose the security policy TLSv1.2_2021 or newer"
            else "Raise the security policy to TLSv1.2_2021 or newer" end);
           "2 TLS 1.3"; "CloudFront"; "global"; "You")
     else empty end),
    ($d.origins[]? | . as $o
     | if ($o.protocolPolicy | str) == "http-only" then
         row("High"; $res + " origin " + ($o.domainName | str); "Not encrypted"; "CloudFront reaches this origin over plain HTTP";
             "Set the origin protocol policy to HTTPS only"; "2 TLS 1.3"; "CloudFront origin"; "global"; "You")
       elif ($o.protocolPolicy | str) == "match-viewer" then
         row("Medium"; $res + " origin " + ($o.domainName | str); "Not enforced"; "Origin protocol matches the viewer, so it can be plain HTTP";
             "Set the origin protocol policy to HTTPS only"; "2 TLS 1.3"; "CloudFront origin"; "global"; "You")
       elif any(($o.tlsVersions // [])[]; . == "SSLv3" or . == "TLSv1" or . == "TLSv1.1") then
         row("Medium"; $res + " origin " + ($o.domainName | str); "Not enforced"; "Origin TLS versions allowed: " + ($o.tlsVersions | join(", "));
             "Allow TLSv1.2 only toward the origin"; "2 TLS 1.3"; "CloudFront origin"; "global"; "You")
       else empty end),
    row("Low"; $res; "PQ hybrid on"; "CloudFront offers hybrid key exchange to viewers by default. The connection to the origin is classical";
        "Confirm the viewer side with the handshake test and track AWS for the origin side"; "2 TLS 1.3"; "CloudFront"; "global"; "Shared");

def api_policy($res; $policy; $svc; $region):
  ($policy | str) as $p
  | if ($p | test("_PQ_")) then
      row("Low"; $res; "PQ hybrid on"; "Security policy " + $p;
          "Nothing to change. Confirm with the handshake test"; "2 TLS 1.3"; $svc; $region; "You")
    elif $p == "" or $p == "TLS_1_0" then
      row("Medium"; $res; "Not enforced"; "Security policy " + (if $p == "" then "not set, so the TLS 1.0 default applies" else $p end);
          "Move to an enhanced policy such as SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09"; "2 TLS 1.3"; $svc; $region; "You")
    else
      row("Medium"; $res; "Quantum-vulnerable"; "Security policy " + $p + ", classical key exchange only";
          "Move to an enhanced policy such as SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09"; "2 TLS 1.3"; $svc; $region; "You")
    end;

def r_restapis:
  .[] | select(inlist((.endpointTypes // []); "PRIVATE") | not) | select(.executeApiDisabled != true)
  | api_policy((.name | str) + " (" + (.id | str) + ")"; .securityPolicy; "API Gateway REST API"; .region);

def r_restdomains:
  .[] | api_policy(.domainName; .securityPolicy; "API Gateway custom domain"; .region);

def r_httpdomains:
  .[] | . as $d | ($d.configurations[]? | .securityPolicy | str) as $p
  | if $p == "TLS_1_0" then
      row("Medium"; $d.domainName; "Not enforced"; "Security policy TLS_1_0";
          "Raise the security policy to TLS_1_2"; "2 TLS 1.3"; "API Gateway HTTP API domain"; $d.region; "You")
    else
      row("Low"; $d.domainName; "Unconfirmed"; "Security policy " + $p;
          "Find out what it negotiates with the handshake test. No post-quantum setting was found for HTTP API domains when this scan was written";
          "2 TLS 1.3"; "API Gateway HTTP API domain"; $d.region; "Shared")
    end;

# ---- network ----------------------------------------------------------------------------------
def sensitive_ports: [22, 23, 135, 139, 445, 1433, 1521, 3306, 3389, 5432, 5985, 5986, 6379, 9200, 11211, 27017];

def r_sg:
  .[] | . as $r
  | "\($r.groupId | str) (\($r.groupName | str))" as $res
  | ($r.protocol | str) as $proto
  | if $proto == "-1" then
      row("High"; $res; "Not enforced"; "Inbound from the internet is allowed on all ports and protocols";
          "Limit the source to known addresses or remove the rule"; "1 Inventory"; "Security group"; $r.region; "You")
    elif $r.fromPort == null then empty
    else
      ($r.fromPort) as $a | ($r.toPort // $r.fromPort) as $b
      | (if $a == $b then "port \($a)" else "ports \($a) to \($b)" end) as $ports
      | if any(sensitive_ports[]; . >= $a and . <= $b) then
          row("High"; $res; "Not enforced"; "Inbound from the internet is allowed on " + $ports + " (protocol " + $proto + ")";
              "Limit the source to known addresses or remove the rule. Management and database ports should not face the internet";
              "1 Inventory"; "Security group"; $r.region; "You")
        elif ($a == 80 and $b == 80) or ($a == 443 and $b == 443) then empty
        else
          row("Medium"; $res; "Unconfirmed"; "Inbound from the internet is allowed on " + $ports + " (protocol " + $proto + ")";
              "Confirm this port needs to face the internet and that what listens on it uses TLS 1.2 or 1.3";
              "1 Inventory"; "Security group"; $r.region; "You")
        end
    end;

def r_vpn:
  .[] | select((.state | str) != "deleted") | . as $v
  | ([$v.tunnels[]? | .phase1DhGroups[]?, .phase2DhGroups[]?] | unique) as $dh
  | ([$v.tunnels[]? | .ikeVersions[]?] | unique) as $ike
  | ([$v.tunnels[]? | .phase1Encryption[]?, .phase2Encryption[]?] | unique) as $enc
  | ([$v.tunnels[]? | .phase1Integrity[]?, .phase2Integrity[]?] | unique) as $int
  | if ($dh | length) == 0 and ($enc | length) == 0 then
      row("Medium"; $v.id; "Not enforced"; "Tunnel options are the defaults, which accept every algorithm AWS supports, weak ones included";
          "Restrict both tunnels to IKEv2, AES-256-GCM, SHA-384 and Diffie-Hellman group 20. AWS added a post-quantum key exchange option for Site-to-Site VPN on November 19, 2026: turn it on if the other device supports it";
          "2 TLS 1.3"; "Site-to-Site VPN"; $v.region; "You")
    else
      ("IKE " + ($ike | join(", ")) + "; encryption " + ($enc | join(", ")) + "; integrity " + ($int | join(", ")) + "; DH groups " + ($dh | map(tostring) | join(", "))) as $cur
      | if any($dh[]; . == 2) or any($int[]; . == "SHA1") then
          row("High"; $v.id; "Quantum-vulnerable"; $cur;
              "Group 2 and SHA-1 are weak today. Restrict the tunnels to IKEv2, AES-256-GCM, SHA-384 and group 20";
              "2 TLS 1.3"; "Site-to-Site VPN"; $v.region; "You")
        elif any($dh[]; . == 22 or . == 23 or . == 24) then
          row("Medium"; $v.id; "Quantum-vulnerable"; $cur;
              "Groups 22 to 24 are on the NSA list of deprecated Diffie-Hellman groups. Move to group 20";
              "2 TLS 1.3"; "Site-to-Site VPN"; $v.region; "You")
        elif any($dh[]; . == 14 or . == 19) or any($ike[]; . == "ikev1") or any($enc[]; . == "AES128" or . == "AES128-GCM-16") or any($int[]; . == "SHA2-256") then
          row("Medium"; $v.id; "Quantum-vulnerable"; $cur;
              "Below the interim bar of AES-256, SHA-384 and group 20 on IKEv2. Raise the tunnel options on both ends";
              "2 TLS 1.3"; "Site-to-Site VPN"; $v.region; "You")
        else
          row("Low"; $v.id; "Quantum-vulnerable"; $cur;
              "Meets the interim classical bar. AWS added a post-quantum key exchange option for Site-to-Site VPN on November 19, 2026: turn it on if the other device supports it";
              "2 TLS 1.3"; "Site-to-Site VPN"; $v.region; "You")
        end
    end;

def r_dx:
  .[] | select((.encryptionMode | str) != "must_encrypt" and (.portEncryptionStatus | str | test("Encryption Up") | not))
  | row("Low"; .name; "Not enabled"; "Direct Connect without MACsec" + (if .macSecCapable == true then " on a port that supports it" else "" end);
        "Traffic on this link relies on encryption higher up, such as TLS or a VPN over the link. Record what provides it";
        "1 Inventory"; "Direct Connect"; .region; "You");

# ---- databases and caches ---------------------------------------------------------------------
def r_rdsinstances:
  .[] | . as $d
  | (if $d.publiclyAccessible == true then
       row("Medium"; $d.id; "Not enforced"; "The publicly accessible flag is on";
           "Turn it off unless the database has to be reached from the internet, and check its security group rules above";
           "1 Inventory"; "RDS " + ($d.engine | str); $d.region; "You")
     else empty end),
    (if $d.storageEncrypted == false then
       row("Medium"; $d.id; "Not encrypted"; "Storage is not encrypted at rest";
           "Encryption cannot be switched on in place. Restore an encrypted copy from a snapshot"; "1 Inventory"; "RDS " + ($d.engine | str); $d.region; "You")
     else empty end),
    (if ($d.caCertificate | str) == "rds-ca-rsa2048-g1" then
       row("Low"; $d.id; "Quantum-vulnerable"; "Server certificate authority rds-ca-rsa2048-g1";
           "Move to rds-ca-ecc384-g1 or rds-ca-rsa4096-g1, which meet the interim classical bar. Check client trust stores first";
           "4 Certificates and signing"; "RDS " + ($d.engine | str); $d.region; "You")
     else empty end),
    (if ($d.clusterId == null) and (($d.engine | str) == "postgres") and (($d.engineVersion | major) < 18) and (($d.engineVersion | major) > 0) then
       row("Low"; $d.id; "Quantum-vulnerable"; "PostgreSQL " + ($d.engineVersion | str);
           "From PostgreSQL 18 the ssl_groups parameter can turn on hybrid post-quantum TLS. Plan the engine upgrade. It does not apply through RDS Proxy";
           "5 Updates"; "RDS postgres"; $d.region; "You")
     else empty end);

def r_rdsclusters:
  .[] | . as $d
  | (if $d.storageEncrypted == false then
       row("Medium"; $d.id; "Not encrypted"; "Cluster storage is not encrypted at rest";
           "Encryption cannot be switched on in place. Restore an encrypted copy from a snapshot"; "1 Inventory"; ($d.engine | str); $d.region; "You")
     else empty end),
    (if (($d.engine | str) == "aurora-postgresql") and (($d.engineVersion | major) < 18) and (($d.engineVersion | major) > 0) then
       row("Low"; $d.id; "Quantum-vulnerable"; "Aurora PostgreSQL " + ($d.engineVersion | str);
           "From PostgreSQL 18 the ssl_groups parameter can turn on hybrid post-quantum TLS. Plan the engine upgrade. It does not apply through RDS Proxy";
           "5 Updates"; "aurora-postgresql"; $d.region; "You")
     else empty end);

def pvalue($n): (.parameters // []) | map(select(.name == $n)) | (.[0].value // null);

def r_rdsparams:
  .[] | . as $g
  | (($g.usedBy // []) | map(.id | str) | join(", ")) as $users
  | "\($g.parameterGroup | str) (used by \($users))" as $res
  | (($g.usedBy // []) | any(.[]; (.engine | str | test("postgres")) and ((.engineVersion | major) >= 18))) as $pg18
  | (if ($g | pvalue("rds.force_ssl") | str) == "0" then
       row("High"; $res; "Not enforced"; "rds.force_ssl is 0, so unencrypted connections are accepted";
           "Set rds.force_ssl to 1"; "2 TLS 1.3"; "RDS parameter group"; $g.region; "You")
     else empty end),
    (if ($g | pvalue("require_secure_transport") | str | ascii_downcase) as $v | ($v == "0" or $v == "off") then
       row("High"; $res; "Not enforced"; "require_secure_transport is off, so unencrypted connections are accepted";
           "Set require_secure_transport to ON"; "2 TLS 1.3"; "RDS parameter group"; $g.region; "You")
     else empty end),
    (if ($g | pvalue("password_encryption") | str | ascii_downcase) == "md5" then
       row("Medium"; $res; "Not enforced"; "password_encryption is md5";
           "Move to scram-sha-256 and reset the affected passwords"; "1 Inventory"; "RDS parameter group"; $g.region; "You")
     else empty end),
    (if $pg18 and (($g | pvalue("ssl_groups") | str | ascii_downcase | test("mlkem")) | not) then
       row("Medium"; $res; "Not enabled"; "PostgreSQL 18 or later, and ssl_groups is " + (($g | pvalue("ssl_groups")) as $v | if $v == null then "at its default" else ($v | str) end) + ", with no hybrid group";
           "Add a hybrid post-quantum group to ssl_groups, then confirm with a client that offers one";
           "2 TLS 1.3"; "RDS parameter group"; $g.region; "You")
     else empty end);

def r_rdsproxies:
  .[] | select(.requireTls == false)
  | row("Medium"; .name; "Not enforced"; "The proxy does not require TLS from clients";
        "Turn on require TLS"; "2 TLS 1.3"; "RDS Proxy"; .region; "You");

def r_elasticache:
  .[] | . as $c
  | (if $c.transitEncryption != true then
       row("High"; $c.id; "Not encrypted"; "Encryption in transit is off";
           "Turn on encryption in transit. On older engine versions this means a new replication group"; "2 TLS 1.3"; "ElastiCache"; $c.region; "You")
     elif ($c.transitEncryptionMode | str) == "preferred" then
       row("Medium"; $c.id; "Not enforced"; "Encryption in transit is preferred, so plain connections still work";
           "Set the transit encryption mode to required once every client uses TLS"; "2 TLS 1.3"; "ElastiCache"; $c.region; "You")
     else empty end),
    (if $c.atRestEncryption != true then
       row("Medium"; $c.id; "Not encrypted"; "Encryption at rest is off";
           "It cannot be switched on in place. Create an encrypted replication group and migrate"; "1 Inventory"; "ElastiCache"; $c.region; "You")
     else empty end);

def r_cacheclusters:
  .[] | select(.replicationGroupId == null) | select(.transitEncryption != true)
  | row("High"; .id; "Not encrypted"; "Standalone " + (.engine | str) + " cache with encryption in transit off";
        "Turn on encryption in transit, or replace the cache with one that has it"; "2 TLS 1.3"; "ElastiCache"; .region; "You");

def r_memorydb:
  .[] | select(.tlsEnabled == false)
  | row("High"; .name; "Not encrypted"; "TLS is off";
        "TLS is set at creation. Create a TLS cluster and migrate"; "2 TLS 1.3"; "MemoryDB"; .region; "You");

def r_opensearch:
  .[] | . as $d
  | (if $d.enforceHttps == false then
       row("High"; $d.name; "Not enforced"; "HTTPS is not required, so plain HTTP is accepted";
           "Turn on require HTTPS"; "2 TLS 1.3"; "OpenSearch"; $d.region; "You")
     else empty end),
    (if ($d.tlsPolicy | str | test("TLS-1-0")) then
       row("Medium"; $d.name; "Not enforced"; "TLS policy " + ($d.tlsPolicy | str);
           "Move to the newest TLS security policy the domain offers"; "2 TLS 1.3"; "OpenSearch"; $d.region; "You")
     else empty end),
    (if $d.nodeToNodeEncryption == false then
       row("Medium"; $d.name; "Not encrypted"; "Traffic between nodes is not encrypted";
           "Turn on node-to-node encryption"; "2 TLS 1.3"; "OpenSearch"; $d.region; "You")
     else empty end);

def r_msk:
  .[] | select((.clientBroker | str) == "PLAINTEXT" or (.clientBroker | str) == "TLS_PLAINTEXT")
  | row((if .clientBroker == "PLAINTEXT" then "High" else "Medium" end); .name; "Not enforced";
        "Client to broker encryption is " + (.clientBroker | str);
        "Set client to broker encryption to TLS only"; "2 TLS 1.3"; "MSK"; .region; "You");

def r_redshift:
  .[] | . as $c
  | (if $c.publiclyAccessible == true then
       row("Medium"; $c.id; "Not enforced"; "The cluster is publicly accessible";
           "Turn off public access unless it is needed, and require SSL in its parameter group"; "1 Inventory"; "Redshift"; $c.region; "You")
     else empty end),
    (if $c.encrypted == false then
       row("Medium"; $c.id; "Not encrypted"; "The cluster is not encrypted at rest";
           "Turn on encryption"; "1 Inventory"; "Redshift"; $c.region; "You")
     else empty end);

def r_ebs:
  by_region(
    . as $rows | ([$rows[] | select(.encrypted != true)] | length) as $n
    | if $n == 0 then empty
      else row("Medium"; "EBS volumes in \($rows[0].region)"; "Not encrypted"; "\($n) of \($rows | length) volumes are not encrypted";
               "Copy each to an encrypted volume at the next maintenance window. The volume ids are in the results file";
               "1 Inventory"; "EBS"; $rows[0].region; "You")
      end);

def r_ebsdefault:
  [.[] | select(.ebsEncryptionByDefault == false) | .region] as $off
  | if ($off | length) == 0 then empty
    else row("Low"; "EBS encryption by default"; "Not enabled"; "Off in \($off | length) of \(length) regions scanned";
             "Turn it on in each region so new volumes are encrypted without anyone having to remember"; "1 Inventory"; "EBS"; ($off | join(" ")); "You")
    end;

# ---- compute ----------------------------------------------------------------------------------
def r_keypairs:
  .[] | . as $k
  | if ($k.keyType | str) == "ed25519" then
      row("Medium"; $k.name; "Quantum-vulnerable"; "SSH key pair, Ed25519";
          "Ed25519 is outside the interim classical set. Replace it with RSA 3072 or larger when the key is next rotated. The server's own SSH settings are not visible to this scan";
          "1 Inventory"; "EC2 key pair"; $k.region; "You")
    else
      row("Medium"; $k.name; "Quantum-vulnerable"; "SSH key pair, " + ($k.keyType | str | ascii_upcase) + ". EC2 creates RSA keys at 2048 bits; an imported key may be larger";
          "Confirm the size. Under 3072 bits is below the interim bar, so replace it when the key is next rotated";
          "1 Inventory"; "EC2 key pair"; $k.region; "You")
    end;

def unsupported_runtimes: ["nodejs", "nodejs4.3", "nodejs6.10", "nodejs8.10", "nodejs10.x", "nodejs12.x", "nodejs14.x", "nodejs16.x", "nodejs18.x", "nodejs20.x",
  "python2.7", "python3.6", "python3.7", "python3.8", "python3.9", "ruby2.5", "ruby2.7", "java8", "go1.x",
  "dotnetcore1.0", "dotnetcore2.0", "dotnetcore2.1", "dotnetcore3.1", "dotnet5.0", "dotnet6", "provided"];
def retiring_runtimes: {"nodejs22.x": "May 30, 2027", "python3.11": "June 30, 2027"};

def r_lambda:
  by_region(
    . as $rows
    | ([$rows[] | select(.runtime != null) | select(inlist(unsupported_runtimes; .runtime))]) as $old
    | ([$rows[] | select(.runtime != null) | select(retiring_runtimes[.runtime] != null)]) as $soon
    | (if ($old | length) > 0 then
         row("Medium"; "Lambda functions in \($rows[0].region)"; "Quantum-vulnerable";
             "\($old | length) of \($rows | length) functions run on runtimes AWS no longer supports: " + ([$old[].runtime] | unique | join(", "));
             "Move them to a supported runtime. Unsupported runtimes get no security patches, TLS library fixes included";
             "5 Updates"; "Lambda"; $rows[0].region; "You")
       else empty end),
      (if ($soon | length) > 0 then
         row("Low"; "Lambda functions in \($rows[0].region)"; "Quantum-vulnerable";
             "\($soon | length) of \($rows | length) functions run on runtimes with an end date: " + ([$soon[].runtime] | unique | map(. + " (" + retiring_runtimes[.] + ")") | join(", "));
             "Plan the runtime upgrade before the date"; "5 Updates"; "Lambda"; $rows[0].region; "You")
       else empty end));

def r_eks:
  .[] | . as $c
  | (($c.version | str) | split(".") | map(tonumber? // 0)) as $v
  | (if ($v | length) >= 2 and (($v[0] < 1) or ($v[0] == 1 and $v[1] < 33)) then
       row("Low"; $c.name; "Quantum-vulnerable"; "Kubernetes " + ($c.version | str);
           "Kubernetes 1.33 and later accept the hybrid group X25519MLKEM768 on the API server. Plan the upgrade, then confirm with the handshake test";
           "5 Updates"; "EKS"; $c.region; "You")
     else empty end),
    (if $c.endpointPublicAccess == true and inlist(($c.publicAccessCidrs // []); "0.0.0.0/0") then
       row("Medium"; $c.name; "Not enforced"; "The API server is reachable from any address on the internet";
           "Limit public access to known addresses or use the private endpoint"; "1 Inventory"; "EKS"; $c.region; "You")
     else empty end),
    (if $c.secretsEncryption == false then
       row("Low"; $c.name; "Not enabled"; "Kubernetes secrets are not encrypted with a KMS key";
           "Turn on secrets encryption with a KMS key"; "1 Inventory"; "EKS"; $c.region; "You")
     else empty end);

# ---- keys and certificates --------------------------------------------------------------------
def r_kms:
  .[] | select(.error == null) | select((.manager | str) == "CUSTOMER") | select((.state | str) == "Enabled") | . as $k
  | (($k.aliases // [])[0] // $k.keyId | str) as $res
  | ($k.keySpec | str) as $spec
  | if $spec == "SYMMETRIC_DEFAULT" then
      (if $k.rotationEnabled == false then
         row("Low"; $res; "Not enabled"; "AES-256 key with automatic rotation off";
             "Turn on automatic rotation. The key itself is not a quantum concern"; "1 Inventory"; "KMS key"; $k.region; "You")
       else empty end)
    elif inlist(["RSA_2048", "ECC_NIST_P256", "ECC_SECG_P256K1", "ECC_NIST_EDWARDS25519", "SM2"]; $spec) then
      row("Medium"; $res; "Quantum-vulnerable"; $spec + " for " + ($k.usage | str);
          "Below the interim bar of RSA 3072 or P-384. Record what it signs or protects, then move to a larger classical key now or to a KMS ML-DSA or ML-KEM key";
          "1 Inventory"; "KMS key"; $k.region; "You")
    elif inlist(["RSA_3072", "RSA_4096", "ECC_NIST_P384", "ECC_NIST_P521"]; $spec) then
      row("Low"; $res; "Quantum-vulnerable"; $spec + " for " + ($k.usage | str);
          "Meets the interim classical bar. KMS offers ML-DSA and ML-KEM keys, so plan the move for what this key signs or protects";
          "1 Inventory"; "KMS key"; $k.region; "You")
    else empty
    end;

def keyalg: str | gsub("-"; "_");

def cert_row($res; $alg; $sig; $expires; $inuse; $svc; $region):
  nowstamp as $now
  | ($alg | keyalg) as $a
  | ($alg | str) as $shown
  | ($shown + (if ($sig | str) != "" then ", signed with " + ($sig | str) else "" end)) as $cur
  | if ($expires | is_past($now)) then
      row("Low"; $res; "Expired or unused"; $cur + ", expired " + (($expires | str)[0:10]);
          "Remove it, and check that nothing still points at it"; "4 Certificates and signing"; $svc; $region; "You")
    elif $inuse == false then
      row("Low"; $res; "Expired or unused"; $cur + ", not attached to anything";
          "Remove it if it is no longer needed"; "4 Certificates and signing"; $svc; $region; "You")
    elif inlist(["RSA_1024", "RSA_2048", "EC_prime256v1"]; $a) then
      row("Medium"; $res; "Quantum-vulnerable"; $cur;
          "Below the interim bar of RSA 3072 or P-384. Request the replacement at that size where clients allow it. Public post-quantum certificates were not available when this scan was written";
          "4 Certificates and signing"; $svc; $region; "You")
    else
      row("Low"; $res; "Quantum-vulnerable"; $cur;
          "Meets the interim classical bar. Plan for ML-DSA once certificate authorities offer it for this use";
          "4 Certificates and signing"; $svc; $region; "Shared")
    end;

def r_acm:
  .[] | cert_row(.domainName; .keyAlgorithm; .signatureAlgorithm; .notAfter; ((.inUseBy // []) | length > 0); "ACM certificate"; .region);

def r_pca:
  .[] | select((.status | str) == "ACTIVE") | . as $c
  | ($c.keyAlgorithm | str) as $a
  | if ($a | test("^ML_DSA")) then empty
    elif inlist(["RSA_2048", "EC_prime256v1"]; $a) then
      row("Medium"; ($c.arn | str | split("/") | .[-1]); "Quantum-vulnerable"; "Private certificate authority, " + $a + ", signing with " + ($c.signingAlgorithm | str);
          "Below the interim bar. AWS Private CA can create ML-DSA authorities, so plan a post-quantum hierarchy alongside this one";
          "3 CAs and roots of trust"; "AWS Private CA"; $c.region; "You")
    else
      row("Low"; ($c.arn | str | split("/") | .[-1]); "Quantum-vulnerable"; "Private certificate authority, " + $a + ", signing with " + ($c.signingAlgorithm | str);
          "Meets the interim classical bar. AWS Private CA can create ML-DSA authorities, so plan a post-quantum hierarchy alongside this one";
          "3 CAs and roots of trust"; "AWS Private CA"; $c.region; "You")
    end;

def r_secrets:
  by_region(
    . as $rows | ([$rows[] | select(.rotationEnabled != true)] | length) as $n
    | if $n == 0 then empty
      else row("Low"; "Secrets Manager in \($rows[0].region)"; "Not enabled"; "\($n) of \($rows | length) secrets have no automatic rotation";
               "Turn on rotation where the secret type supports it, and record an owner for the rest";
               "1 Inventory"; "Secrets Manager"; $rows[0].region; "You")
      end);

# ---- identity, audit, DNS, storage, transfer, mail -----------------------------------------------
def r_cloudtrail:
  .[] | select(.logFileValidation == false)
  | row("High"; .name; "Not enabled"; "Log file validation is off, so the audit log cannot be proven unaltered";
        "Turn on log file validation"; "6 Triage and detection"; "CloudTrail"; (.homeRegion // .region); "You");

def r_iamsummary:
  .[] | . as $s
  | (if $s.rootAccessKeysPresent == true then
       row("High"; "Root user"; "Not enforced"; "The root user has access keys";
           "Delete the root access keys and use roles"; "1 Inventory"; "IAM"; "global"; "You")
     else empty end),
    (if $s.rootMfaEnabled == false then
       row("High"; "Root user"; "Not enabled"; "The root user has no multi-factor sign-in";
           "Add multi-factor sign-in to the root user"; "1 Inventory"; "IAM"; "global"; "You")
     else empty end);

def r_iamkeys:
  now as $nowsec
  | [.[] | select((.status | str) == "Active")] as $active
  | if ($active | length) == 0 then empty
    else
      ([$active[] | select((.created | days_old($nowsec)) as $d | $d != null and $d > 90)] | length) as $old
      | ([$active[].userName] | unique | length) as $users
      | row("Medium"; "IAM access keys"; "Not enforced";
            "\($active | length) active access keys on \($users) users, \($old) of them older than 90 days";
            "Long-lived keys are the credential most often leaked. Replace them with roles or Identity Center sign-in, and rotate what has to stay";
            "1 Inventory"; "IAM"; "global"; "You")
    end;

def r_saml:
  length as $n
  | if $n == 0 then empty
    else row("Low"; "SAML identity providers (\($n))"; "Quantum-vulnerable"; "SAML providers trusted for sign-in: \($n). Their signing certificates are classical";
             "Record each provider and its certificate expiry. The certificate type is set by the identity provider, so track its plan";
             "4 Certificates and signing"; "IAM"; "global"; "Shared")
    end;

def r_servercerts:
  nowstamp as $now
  | .[] | . as $c
  | if ($c.expires | is_past($now)) then
      row("Low"; $c.name; "Expired or unused"; "Certificate stored in IAM, expired " + (($c.expires | str)[0:10]);
          "Remove it"; "4 Certificates and signing"; "IAM server certificate"; "global"; "You")
    else
      row("Low"; $c.name; "Quantum-vulnerable"; "Certificate stored in IAM, the older way to hold server certificates";
          "Move it to ACM, which shows the key type and renews managed certificates"; "4 Certificates and signing"; "IAM server certificate"; "global"; "You")
    end;

def r_dnssec:
  .[] | select((.signing | str) == "SIGNING")
  | row("Low"; .zone; "Quantum-vulnerable"; "DNSSEC signing with " + ([.keySigningKeys[]?.algorithm | str] | unique | join(", "));
        "Route 53 signs with ECDSA P-256, which AWS controls. Record it and track AWS";
        "4 Certificates and signing"; "Route 53"; "global"; "AWS");

def r_s3:
  [.[] | select(.error == null)] as $ok
  | ([$ok[] | select(.tlsOnly != true)] | length) as $n
  | if $n == 0 then empty
    else row("Medium"; "S3 buckets"; "Not enforced"; "\($n) of \($ok | length) buckets have no policy that refuses requests without TLS";
             "Add a bucket policy statement that denies requests when aws:SecureTransport is false. The bucket names are in the results file";
             "2 TLS 1.3"; "S3"; "global"; "You")
    end;

def r_transfer:
  .[] | . as $s
  | (if inlist(($s.protocols // []); "FTP") then
       row("High"; $s.id; "Not encrypted"; "The server accepts plain FTP";
           "Remove FTP and keep SFTP or FTPS"; "2 TLS 1.3"; "Transfer Family"; $s.region; "You")
     else empty end),
    (if ($s.securityPolicy | str | test("PQ")) then empty
     elif ($s.securityPolicy | str | test("2018|2020")) then
       row("Medium"; $s.id; "Not enforced"; "Security policy " + ($s.securityPolicy | str);
           "Move to the current security policy. Transfer Family has policies with ML-KEM key exchange for SSH";
           "2 TLS 1.3"; "Transfer Family"; $s.region; "You")
     else
       row("Low"; $s.id; "Unconfirmed"; "Security policy " + ($s.securityPolicy | str);
           "Check whether this policy includes ML-KEM key exchange for SSH. Transfer Family has policies that do";
           "2 TLS 1.3"; "Transfer Family"; $s.region; "You")
     end);

def r_ses:
  .[] | select(.dkimEnabled == true) | . as $i
  | if ($i.dkimKeyLength | str) == "RSA_1024_BIT" then
      row("Medium"; $i.name; "Quantum-vulnerable"; "DKIM signing with a 1024 bit RSA key";
          "Move DKIM to a 2048 bit key, the largest SES offers"; "4 Certificates and signing"; "SES"; $i.region; "You")
    else
      row("Low"; $i.name; "Quantum-vulnerable"; "DKIM signing, " + (if ($i.dkimKeyLength | str) == "" then "key length not reported" else ($i.dkimKeyLength | str) end);
          "Record it. Mail signing has no post-quantum option yet"; "4 Certificates and signing"; "SES"; $i.region; "Shared")
    end;

( if   $rule == "listeners"     then r_listeners
  elif $rule == "classicelb"    then r_classicelb
  elif $rule == "cloudfront"    then r_cloudfront
  elif $rule == "restapis"      then r_restapis
  elif $rule == "restdomains"   then r_restdomains
  elif $rule == "httpdomains"   then r_httpdomains
  elif $rule == "sg"            then r_sg
  elif $rule == "vpn"           then r_vpn
  elif $rule == "dx"            then r_dx
  elif $rule == "rdsinstances"  then r_rdsinstances
  elif $rule == "rdsclusters"   then r_rdsclusters
  elif $rule == "rdsparams"     then r_rdsparams
  elif $rule == "rdsproxies"    then r_rdsproxies
  elif $rule == "elasticache"   then r_elasticache
  elif $rule == "cacheclusters" then r_cacheclusters
  elif $rule == "memorydb"      then r_memorydb
  elif $rule == "opensearch"    then r_opensearch
  elif $rule == "msk"           then r_msk
  elif $rule == "redshift"      then r_redshift
  elif $rule == "ebs"           then r_ebs
  elif $rule == "ebsdefault"    then r_ebsdefault
  elif $rule == "keypairs"      then r_keypairs
  elif $rule == "lambda"        then r_lambda
  elif $rule == "eks"           then r_eks
  elif $rule == "kms"           then r_kms
  elif $rule == "acm"           then r_acm
  elif $rule == "pca"           then r_pca
  elif $rule == "secrets"       then r_secrets
  elif $rule == "cloudtrail"    then r_cloudtrail
  elif $rule == "iamsummary"    then r_iamsummary
  elif $rule == "iamkeys"       then r_iamkeys
  elif $rule == "saml"          then r_saml
  elif $rule == "servercerts"   then r_servercerts
  elif $rule == "dnssec"        then r_dnssec
  elif $rule == "s3"            then r_s3
  elif $rule == "transfer"      then r_transfer
  elif $rule == "ses"           then r_ses
  else error("unknown rule: " + $rule)
  end
) | @csv
