# First-pass findings. One rule per run:
#   jq -r --arg rule NAME --arg src SOURCEFILE -f lib/findings.jq DATAFILE
# Every rule reads one results file and writes CSV rows in the column order of the
# Findings tab (all 18 columns, so rows paste straight in): Priority, Resource, Post-quantum status,
# Current crypto, Action, NSA action, Platform, Service or product, Subscription, Region, Controlled by,
# then Owner, Target date, On NSA flag list, Long-lived data, Internet-facing and Mission critical left
# blank for the reviewer, and Notes holding the results file the row came from.
# These rules only cover settings whose meaning is unambiguous. They are a starting point, not the review.

def str: if . == null then "" else tostring end;

def row($p; $res; $st; $cur; $act; $nsa; $svc; $sub; $ctl):
  [$p, ($res | str), $st, $cur, $act, $nsa, "Azure", $svc, ($sub | str), "", $ctl, "", "", "", "", "", "", "Source: " + $src];

def tlsnorm: str | ascii_downcase | gsub("[^a-z0-9]"; "");
def weak_tls:
  tlsnorm as $n
  | (["tls", "tls1", "tls10", "tls11", "10", "11", "1", "none", "ssl3", "ssl30"] | index($n)) != null;

def nowstamp: now | strftime("%Y-%m-%dT%H:%M:%S");
def is_past($now): (str != "") and ((str)[0:19] < $now);

def approved_curve: str as $c | (["P-384", "P-521"] | index($c)) != null;

# ---- ports --------------------------------------------------------------------------------
def sensitive_ports: [22, 23, 135, 139, 445, 1433, 1521, 3306, 3389, 5432, 5985, 5986, 6379, 9200, 27017];
def port_tokens: [ str | scan("[0-9]+-[0-9]+|[0-9]+|\\*") ];
def token_hits_sensitive:
  if . == "*" then true
  else (split("-") | map(tonumber)) as $r
       | any(sensitive_ports[]; . >= $r[0] and . <= ($r[1] // $r[0]))
  end;

# ---- SSH public keys ----------------------------------------------------------------------
def sshkind:
  (str | gsub("^\\s+"; "") | split(" ")) as $p
  | ($p[0] // "") as $t
  | (($p[1] // "") | length) as $n
  | if $t == "ssh-rsa" then
      (if $n < 500 then "RSA 2048 or smaller" elif $n < 650 then "RSA 3072" else "RSA 4096 or larger" end)
    elif $t == "ssh-ed25519" then "Ed25519"
    elif ($t | startswith("ecdsa-sha2-nistp")) then "ECDSA P-" + ($t | sub("ecdsa-sha2-nistp"; ""))
    elif $t == "" then "unknown"
    else $t
    end;
def ssh_weak: . == "RSA 2048 or smaller" or . == "Ed25519" or . == "ECDSA P-256";
def ssh_row($res; $kinds; $svc; $sub):
  if ($kinds | length) == 0 then empty
  elif any($kinds[]; ssh_weak) then
    row("Medium"; $res; "Quantum-vulnerable"; "SSH key: " + ($kinds | unique | join(", "));
        "Ed25519, P-256 and RSA under 3072 are outside the interim classical set. Replace with RSA 3072 or larger, or ECDSA P-384, when the key is next rotated. The server's own SSH settings are not visible to this scan";
        "1 Inventory"; $svc; $sub; "You")
  else
    row("Low"; $res; "Quantum-vulnerable"; "SSH key: " + ($kinds | unique | join(", "));
        "Meets the interim classical bar. Check the server's SSH key exchange settings by hand";
        "1 Inventory"; $svc; $sub; "You")
  end;

# ---- rules --------------------------------------------------------------------------------
def r_storage:
  .[] | . as $r
  | (if $r.httpsOnly == false then
       row("High"; $r.name; "Not enforced"; "Secure transfer is off, so plain HTTP is accepted";
           "Turn on secure transfer required"; "2 TLS 1.3"; "Storage account"; $r.subscriptionId; "You")
     else empty end),
    (if $r.minimumTls == null then
       row("Medium"; $r.name; "Not enforced"; "No minimum TLS version is set";
           "Set the minimum TLS version to 1.2 or higher"; "2 TLS 1.3"; "Storage account"; $r.subscriptionId; "You")
     else empty end),
    (if $r.anonymousBlobAccess == true then
       row("Medium"; $r.name; "Not enforced"; "Anonymous blob access is allowed";
           "Turn it off unless a container is meant to be public"; "1 Inventory"; "Storage account"; $r.subscriptionId; "You")
     else empty end),
    (if $r.sftpEnabled == true then
       row("Low"; $r.name; "Quantum-vulnerable"; "SFTP endpoint is enabled";
           "Record the SSH key types of its local users. The SSH key exchange on this endpoint is set by Microsoft";
           "1 Inventory"; "Storage account"; $r.subscriptionId; "Shared")
     else empty end);

def r_mintls:
  .[] | select(.minimumTls | weak_tls)
  | row("Medium"; .name; "Not enforced"; "Minimum TLS version is " + (.minimumTls | str);
        "Raise the minimum TLS version to 1.2 or higher"; "2 TLS 1.3"; (.type | str); .subscriptionId; "You");

def r_redis:
  .[] | . as $r
  | (if $r.nonTlsPortEnabled == true then
       row("High"; $r.name; "Not encrypted"; "The plain text port (6379) is open";
           "Turn off the non-TLS port"; "2 TLS 1.3"; "Azure Cache for Redis"; $r.subscriptionId; "You")
     else empty end),
    row("Low"; $r.name; "Unconfirmed"; "Azure Cache for Redis, " + ($r.sku | str) + " tier";
        "This service retires September 30, 2028. Plan the move to Azure Managed Redis and test its TLS endpoint then";
        "5 Updates"; "Azure Cache for Redis"; $r.subscriptionId; "You");

def r_managedredis:
  .[] | . as $r
  | (if ($r.sku | str | startswith("Enterprise")) then
       row("High"; $r.name; "Unconfirmed"; "Azure Cache for Redis Enterprise, " + ($r.sku | str);
           "The Enterprise tiers retire March 31, 2027. Move to Azure Managed Redis";
           "5 Updates"; "Azure Cache for Redis Enterprise"; $r.subscriptionId; "You")
     else empty end),
    (if ($r.clientProtocol | str | ascii_downcase) == "plaintext" then
       row("High"; $r.name; "Not encrypted"; "Client protocol is Plaintext";
           "Set the client protocol to Encrypted"; "2 TLS 1.3"; "Azure Managed Redis"; $r.subscriptionId; "You")
     else empty end);

def r_appsites:
  .[] | select(.httpsOnly == false)
  | row("High"; .name; "Not enforced"; "HTTPS only is off, so plain HTTP is served";
        "Turn on HTTPS only"; "2 TLS 1.3"; "App Service (" + (.kind | str) + ")"; .subscriptionId; "You");

def r_appconfig:
  .[] | select(.error == null) | . as $r
  | (if ($r.minTlsVersion | weak_tls) then
       row("Medium"; $r.name; "Not enforced"; "Minimum TLS version is " + ($r.minTlsVersion | str);
           "Raise the minimum inbound TLS version to 1.2 or 1.3"; "2 TLS 1.3"; "App Service"; $r.subscriptionId; "You")
     else empty end),
    (if ($r.ftpsState | str) == "AllAllowed" then
       row("Medium"; $r.name; "Not encrypted"; "Plain FTP deployment is allowed";
           "Set FTP state to FTPS only or Disabled"; "2 TLS 1.3"; "App Service"; $r.subscriptionId; "You")
     else empty end);

def r_containerapps:
  .[] | select(.allowInsecure == true)
  | row("High"; .name; "Not enforced"; "Ingress allows plain HTTP";
        "Turn off allow insecure connections"; "2 TLS 1.3"; "Container Apps"; .subscriptionId; "You");

def r_nsg:
  .[] | . as $r
  | ($r.ports | port_tokens) as $t
  | "\($r.nsg | str) / \($r.rule | str)" as $res
  | (if any($t[]; . == "*") then "all ports"
     elif ($t | length) == 1 then "port " + $t[0]
     else "ports " + ($t | join(", ")) end) as $ports
  | ("Inbound from the internet is allowed on " + $ports + " (protocol " + ($r.protocol | str) + ")") as $cur
  | if any($t[]; token_hits_sensitive) then
      row("High"; $res; "Not enforced"; $cur;
          "Limit the source to known addresses or remove the rule. Management and database ports should not face the internet";
          "1 Inventory"; "Network security group"; $r.subscriptionId; "You")
    elif ($t | length) > 0 and ($t | all(. == "80" or . == "443")) then empty
    else
      row("Medium"; $res; "Unconfirmed"; $cur;
          "Confirm this port needs to face the internet and that what listens on it uses TLS 1.2 or 1.3";
          "1 Inventory"; "Network security group"; $r.subscriptionId; "You")
    end;

def r_keyvaults:
  .[] | select(.purgeProtection != true)
  | row("Low"; .name; "Not enabled"; "Purge protection is off";
        "Turn on purge protection so a deleted key cannot take encrypted data with it";
        "1 Inventory"; "Key Vault"; .subscriptionId; "You");

def r_kvkeys:
  .[] | select(.error == null) | . as $k
  | ($k.kty | str) as $kty
  | "\($k.vault | str) / \($k.name | str)" as $res
  | if ($kty | test("^RSA")) then
      (if (($k.rsaBits // 0) < 3072) then
         row("Medium"; $res; "Quantum-vulnerable"; "\($kty) \($k.rsaBits | str) bit";
             "Below the interim minimum of RSA 3072. Record what this key protects, then replace it with RSA 3072 or larger, or P-384";
             "1 Inventory"; "Key Vault key"; $k.subscriptionId; "You")
       else
         row("Low"; $res; "Quantum-vulnerable"; "\($kty) \($k.rsaBits | str) bit";
             "Meets the interim classical bar. Key Vault had no generally available post-quantum key types when this scan was written, so record it and track";
             "1 Inventory"; "Key Vault key"; $k.subscriptionId; "Shared")
       end)
    elif ($kty | test("^EC")) then
      (if ($k.crv | approved_curve) then
         row("Low"; $res; "Quantum-vulnerable"; "\($kty) \($k.crv | str)";
             "Meets the interim classical bar. Key Vault had no generally available post-quantum key types when this scan was written, so record it and track";
             "1 Inventory"; "Key Vault key"; $k.subscriptionId; "Shared")
       else
         row("Medium"; $res; "Quantum-vulnerable"; "\($kty) \($k.crv | str)";
             "This curve is outside the interim classical set, which allows P-384. Record what the key protects and replace it with P-384";
             "1 Inventory"; "Key Vault key"; $k.subscriptionId; "You")
       end)
    else empty
    end;

def r_kvcerts:
  nowstamp as $now
  | .[] | select(.error == null) | . as $c
  | "\($c.vault | str) / \($c.name | str)" as $res
  | ($c.keyType | str) as $kt
  | (if ($kt | test("^RSA")) then "\($kt) \($c.keySize | str) bit"
     elif ($kt | test("^EC")) then "\($kt) \($c.curve | str)"
     else $kt end) as $alg
  | ($alg + (if ($c.signatureAlgorithm | str) != "" then ", signed with " + ($c.signatureAlgorithm | str) else "" end)) as $cur
  | if ($c.expires | is_past($now)) then
      row("Low"; $res; "Expired or unused"; $cur + ", expired " + (($c.expires | str)[0:10]);
          "Remove it or renew it, and check that nothing still trusts it";
          "4 Certificates and signing"; "Key Vault certificate"; $c.subscriptionId; "You")
    elif (($kt | test("^RSA")) and (($c.keySize // 0) < 3072))
         or (($kt | test("^EC")) and (($c.curve | approved_curve) | not)) then
      row("Medium"; $res; "Quantum-vulnerable"; $cur;
          "Below the interim bar of RSA 3072 or P-384. Reissue at that size at the next renewal where clients allow it, and plan for ML-DSA once your certificate authority offers it";
          "4 Certificates and signing"; "Key Vault certificate"; $c.subscriptionId; "You")
    else
      row("Low"; $res; "Quantum-vulnerable"; $cur;
          "Meets the interim classical bar. Plan for ML-DSA once your certificate authority offers it";
          "4 Certificates and signing"; "Key Vault certificate"; $c.subscriptionId; "Shared")
    end;

def r_vpn:
  .[] | . as $r
  | ($r.ipsecPolicies // []) as $pols
  | if ($pols | length) == 0 then
      row("Medium"; $r.name; "Unconfirmed";
          "\($r.connectionType | str) connection, \($r.protocol | str), default IPsec policy";
          "With the default policy the algorithms are whatever the two ends agree on. Record what the other device negotiates, or set a custom policy of AES-256, SHA-384 and ECP384";
          "1 Inventory"; "VPN Gateway connection"; $r.subscriptionId; "You")
    else
      $pols[] as $p
      | "IKE \($p.ikeEncryption | str) / \($p.ikeIntegrity | str) / \($p.dhGroup | str); IPsec \($p.ipsecEncryption | str) / \($p.ipsecIntegrity | str) / \($p.pfsGroup | str)" as $cur
      | ([$p.ikeEncryption, $p.ikeIntegrity, $p.dhGroup, $p.ipsecEncryption, $p.ipsecIntegrity, $p.pfsGroup] | map(str)) as $v
      | if (($p.ipsecEncryption | str) == "None")
           or any($v[]; . == "DES" or . == "DES3" or . == "MD5" or . == "DHGroup1" or . == "DHGroup2" or . == "PFS1" or . == "PFS2") then
          row("High"; $r.name; "Quantum-vulnerable"; $cur;
              "This policy uses an algorithm that is weak today. Move to AES-256, SHA-384 and ECP384";
              "2 TLS 1.3"; "VPN Gateway connection"; $r.subscriptionId; "You")
        elif any($v[]; . == "DHGroup24" or . == "PFS24") then
          row("Medium"; $r.name; "Quantum-vulnerable"; $cur;
              "Group 24 is on the NSA list of deprecated Diffie-Hellman groups. Move to ECP384";
              "2 TLS 1.3"; "VPN Gateway connection"; $r.subscriptionId; "You")
        elif (($p.pfsGroup | str) == "None")
             or any($v[]; . == "DHGroup14" or . == "DHGroup2048" or . == "PFS2048" or . == "PFS14" or . == "ECP256"
                          or . == "SHA1" or . == "AES128" or . == "AES192" or . == "GCMAES128" or . == "GCMAES192") then
          row("Medium"; $r.name; "Quantum-vulnerable"; $cur;
              "Below the interim bar of AES-256, SHA-384 and ECP384. Raise the policy on both ends";
              "2 TLS 1.3"; "VPN Gateway connection"; $r.subscriptionId; "You")
        else
          row("Low"; $r.name; "Quantum-vulnerable"; $cur;
              "Meets the interim classical bar. No post-quantum option was found for Azure VPN Gateway when this scan was written, so record it and track";
              "1 Inventory"; "VPN Gateway connection"; $r.subscriptionId; "Shared")
        end
    end;

def r_frontdoor:
  .[] | select((.type | str | ascii_downcase) == "microsoft.network/frontdoors")
  | row("High"; .name; "Unconfirmed"; "Classic Front Door";
        "Classic Front Door retires March 31, 2027. Move to Front Door Standard or Premium, which offers hybrid post-quantum key exchange to clients by default";
        "5 Updates"; "Front Door (classic)"; .subscriptionId; "You");

def r_fdcustom:
  .[] | select(.tlsSettings.minimumTlsVersion | weak_tls)
  | row("Medium"; (.hostName // .name); "Not enforced"; "Minimum TLS version is " + (.tlsSettings.minimumTlsVersion | str);
        "Raise the minimum TLS version to 1.2 or higher"; "2 TLS 1.3"; "Front Door custom domain"; .subscriptionId; "You");

def r_ade:
  .[]
  | row("Low"; ((.id | str) | split("/") | .[8] // .[-1]); "Quantum-safe (symmetric)"; "Azure Disk Encryption extension";
        "Azure Disk Encryption retires September 15, 2028. Move this machine to encryption at host";
        "5 Updates"; "Virtual machine"; .subscriptionId; "You");

def r_acr:
  .[] | . as $r
  | (if $r.adminUserEnabled == true then
       row("Medium"; $r.name; "Not enforced"; "The admin user is on, which is one shared password for the whole registry";
           "Turn off the admin user and use Entra sign-in"; "1 Inventory"; "Container Registry"; $r.subscriptionId; "You")
     else empty end),
    (if ($r.contentTrust | str | ascii_downcase) == "enabled" then
       row("Low"; $r.name; "Quantum-vulnerable"; "Docker Content Trust is on";
           "Docker Content Trust in Container Registry retires March 31, 2028. Plan the move to another image signing method";
           "4 Certificates and signing"; "Container Registry"; $r.subscriptionId; "You")
     else empty end);

def r_aks:
  .[] | . as $r
  | (($r.kubernetesVersion | str) | split(".") | map(tonumber? // 0)) as $v
  | if ($v | length) >= 2 and (($v[0] < 1) or ($v[0] == 1 and $v[1] < 33)) then
      row("Low"; $r.name; "Quantum-vulnerable"; "Kubernetes " + ($r.kubernetesVersion | str);
          "Kubernetes 1.33 and later accept the hybrid group X25519MLKEM768 on the API server. Plan the upgrade, then confirm with the handshake test";
          "5 Updates"; "AKS"; $r.subscriptionId; "You")
    else empty end;

def r_appgw:
  .[] | . as $r
  | ($r.sslPolicy // {}) as $p
  | if ($r.sslPolicy == null) then
      row("Low"; $r.name; "Unconfirmed"; "No TLS policy is set, so the gateway default applies";
          "Set a predefined policy that requires TLS 1.2 or 1.3, then confirm with the handshake test";
          "2 TLS 1.3"; "Application Gateway"; $r.subscriptionId; "You")
    elif (($p.policyName | str) == "AppGwSslPolicy20150501") or (($p.policyName | str) == "AppGwSslPolicy20170401")
         or ($p.minProtocolVersion | weak_tls) then
      row("Medium"; $r.name; "Not enforced";
          "TLS policy " + ($p.policyName | str) + (if ($p.minProtocolVersion | str) != "" then ", minimum " + ($p.minProtocolVersion | str) else "" end);
          "This policy still accepts TLS 1.0 or 1.1. Move to a 2022 predefined policy or a custom policy with a 1.2 minimum";
          "2 TLS 1.3"; "Application Gateway"; $r.subscriptionId; "You")
    else empty end;

def param($n): (.parameters // []) | map(select(.name == $n)) | (.[0].value // "") | str;

def r_pgparams:
  .[] | select(.error == null) | . as $r
  | (if ($r | param("require_secure_transport") | ascii_downcase) == "off" then
       row("High"; $r.name; "Not enforced"; "require_secure_transport is OFF, so unencrypted connections are accepted";
           "Set require_secure_transport to ON"; "2 TLS 1.3"; "PostgreSQL flexible server"; $r.subscriptionId; "You")
     else empty end),
    (if ($r | param("password_encryption") | ascii_downcase) == "md5" then
       row("Medium"; $r.name; "Not enforced"; "password_encryption is md5";
           "Move to scram-sha-256 and reset the affected passwords"; "1 Inventory"; "PostgreSQL flexible server"; $r.subscriptionId; "You")
     else empty end);

def r_myparams:
  .[] | select(.error == null) | . as $r
  | (if ($r | param("require_secure_transport") | ascii_downcase) == "off" then
       row("High"; $r.name; "Not enforced"; "require_secure_transport is OFF, so unencrypted connections are accepted";
           "Set require_secure_transport to ON"; "2 TLS 1.3"; "MySQL flexible server"; $r.subscriptionId; "You")
     else empty end),
    (if ($r | param("tls_version") | test("TLSv1(,|$|\\.1)")) then
       row("Medium"; $r.name; "Not enforced"; "tls_version is " + ($r | param("tls_version"));
           "Limit tls_version to TLSv1.2 and TLSv1.3"; "2 TLS 1.3"; "MySQL flexible server"; $r.subscriptionId; "You")
     else empty end);

def r_apim:
  .[] | . as $r
  | (($r.protocolSettings // {}) | to_entries
     | map(select((.key | test("Tls10|Tls11|Ssl30|TripleDes168")) and ((.value | str | ascii_downcase) == "true")))
     | map(.key | split(".") | .[-3:] | join("."))) as $on
  | if ($on | length) > 0 then
      row("Medium"; $r.name; "Not enforced"; "Legacy protocols or ciphers are on: " + ($on | join(", "));
          "Turn off TLS 1.0, TLS 1.1, SSL 3.0 and Triple DES on the gateway and toward backends";
          "2 TLS 1.3"; "API Management"; $r.subscriptionId; "You")
    else empty end;

def r_aadds:
  .[] | . as $r
  | (($r.securitySettings // {}) | to_entries
     | map(select((.key | test("ntlmV1|tlsV1|kerberosRc4Encryption")) and ((.value | str | ascii_downcase) == "enabled")))
     | map(.key)) as $on
  | if ($on | length) > 0 then
      row("Medium"; $r.name; "Not enforced"; "Legacy protocols are enabled: " + ($on | join(", "));
          "Disable NTLM v1, TLS 1.0 and Kerberos RC4 once nothing depends on them";
          "2 TLS 1.3"; "Entra Domain Services"; $r.subscriptionId; "You")
    else empty end;

def r_vmssh:
  .[] | . as $r
  | [ ($r.sshPublicKeys // [])[] | (.keyData | sshkind) ] as $kinds
  | ssh_row($r.name; $kinds; "Virtual machine"; $r.subscriptionId);

def r_sshkeys:
  .[] | . as $r
  | (if ($r.publicKey | str) == "" then [] else [ $r.publicKey | sshkind ] end) as $kinds
  | ssh_row($r.name; $kinds; "SSH public key resource"; $r.subscriptionId);

def r_diag:
  .[] | select(.error == null) | select((.settings // []) | length == 0)
  | row("Low"; .name; "Not enabled"; "No diagnostic logs are collected";
        "Send resource logs to Log Analytics. Without them there is no record of the TLS versions and ciphers clients use, or of key use";
        "6 Triage and detection"; (.type | str); .subscriptionId; "You");

def r_entra:
  nowstamp as $now
  | length as $apps
  | [ .[] | (.secrets // [])[] ] as $s
  | [ .[] | (.certificates // [])[] ] as $c
  | ([ ($s + $c)[] | select(.end | is_past($now)) ] | length) as $expired
  | if $apps == 0 then empty
    else
      row("Low"; "Entra app registrations (\($apps))"; "Quantum-vulnerable";
          "\($s | length) client secrets and \($c | length) certificates across \($apps) app registrations, \($expired) already expired";
          "Remove expired credentials and prefer certificates or federated credentials over secrets. Token signing algorithms are set by Microsoft";
          "1 Inventory"; "Microsoft Entra ID"; ""; "Shared")
    end;

def r_saml:
  length as $n
  | if $n == 0 then empty
    else
      row("Low"; "Entra SAML applications (\($n))"; "Quantum-vulnerable";
          "\($n) applications use SAML sign-on with a signing certificate issued by Entra";
          "Record them and keep the expiry dates current. The certificate type is set by Microsoft, so track its plan";
          "4 Certificates and signing"; "Microsoft Entra ID"; ""; "Microsoft")
    end;

def r_defender:
  if length == 0 then empty
  else
    (group_by(.severity | str) | map("\(length) \(.[0].severity | str | ascii_downcase)") | join(", ")) as $by
    | row("Medium"; "Defender for Cloud recommendations (\(length))"; "Unconfirmed";
          "Open recommendations about TLS, encryption, certificates, keys or public access: " + $by;
          "Work through the Defender file. Most of its rows match a finding above";
          "6 Triage and detection"; "Defender for Cloud"; ""; "You")
  end;

( if   $rule == "storage"       then r_storage
  elif $rule == "mintls"        then r_mintls
  elif $rule == "redis"         then r_redis
  elif $rule == "managedredis"  then r_managedredis
  elif $rule == "appsites"      then r_appsites
  elif $rule == "appconfig"     then r_appconfig
  elif $rule == "containerapps" then r_containerapps
  elif $rule == "nsg"           then r_nsg
  elif $rule == "keyvaults"     then r_keyvaults
  elif $rule == "kvkeys"        then r_kvkeys
  elif $rule == "kvcerts"       then r_kvcerts
  elif $rule == "vpn"           then r_vpn
  elif $rule == "frontdoor"     then r_frontdoor
  elif $rule == "fdcustom"      then r_fdcustom
  elif $rule == "ade"           then r_ade
  elif $rule == "acr"           then r_acr
  elif $rule == "aks"           then r_aks
  elif $rule == "appgw"         then r_appgw
  elif $rule == "pgparams"      then r_pgparams
  elif $rule == "myparams"      then r_myparams
  elif $rule == "apim"          then r_apim
  elif $rule == "aadds"         then r_aadds
  elif $rule == "vmssh"         then r_vmssh
  elif $rule == "sshkeys"       then r_sshkeys
  elif $rule == "diag"          then r_diag
  elif $rule == "entra"         then r_entra
  elif $rule == "saml"          then r_saml
  elif $rule == "defender"      then r_defender
  else error("unknown rule: " + $rule)
  end
) | @csv
