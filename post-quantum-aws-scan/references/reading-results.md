# Reading AWS scan results

Contents: what comes back · triage order · errors and notes · first-pass rules · what the rules do not cover · handshake results · the bar · AWS facts (dated) · loading into a findings sheet

## What comes back

A folder named `pq-aws-scan-results-YYYYMMDD-HHMMSS` and a zip of it.

| File | Holds |
|---|---|
| `manifest.json` | Scan version, start and finish, account id and alias, who ran it, regions, CLI version, count of each command run |
| `summary.txt` | The same in text, plus the row count of every result file |
| `errors.log` | One line per failed step: what failed, the region, then AWS's message |
| `notes.log` | Services not offered or not turned on in a region. Expected |
| `first-pass-findings.csv` | Ranked findings in 18 columns, with account and region filled in |
| `inventory/NN-name.json` and `.csv` | One pair per check, every region's rows together, each row carrying `region`. The first line of `checks/NN-name.check` says what it lists |
| `detail/*.json` and `.csv` | Reads that take one call per item: load balancer listeners, ACM certificate details, KMS key details, RDS parameters, EKS and OpenSearch details, Route 53 DNSSEC, S3 bucket settings, IAM access key ages, Transfer servers, SES DKIM |
| `endpoints.txt` | Hostnames found, for the handshake test |
| `tls-handshake-results.csv` | Present only if the handshake test was run |

## Triage order

1. `python3 -I scripts/summarize_results.py PATH` for the digest.
2. Scope: is this the account the user meant, are the regions they use in the list, and who ran it? A run with `--regions` looks clean for every region it skipped. If it ran as root, note it.
3. Errors, because they say which parts of the picture are missing.
4. High findings, then Medium grouped by service.
5. Handshake results.
6. The raw files for what the rules do not cover (below).

Say what was not covered as plainly as what was found. An empty result file means "none found by a role with this access", not "none exist". One run covers one account, so ask whether there are others.

## Errors and notes

| Kind | Typical message | What it means | What to do |
|---|---|---|---|
| permission | AccessDenied, not authorized to perform | The role lacks that read action, or a service control policy blocks it | Name the action from the message. `SecurityAudit` covers most. Rerun after it is granted |
| throttled | Throttling, Rate exceeded, timed out | AWS pushed back | Rerun with `PARALLEL=3`, or raise `AWS_TIMEOUT` |
| old-cli | invalid choice | The CLI does not know the service or operation | Compare the CLI version in the manifest. CloudShell is current; an old local CLI may not be |
| missing | NotFound, NoSuch | The item went away between the list and the read | Usually nothing |
| reply | the reply could not be read, finding rule | A check's filter or a rule failed on real data | A bug here. Fix the check or rule, run the tests, rerun |

`summary.txt` marks a check `FAILED in N place(s)` when it failed in N regions. Rows from the other regions are still there, but zero rows for a failed region carry no information.

`notes.log` is not a problem list. Each line is a service that region does not have.

## First-pass rules

Each rule reads one result file. They flag only settings whose meaning is unambiguous.

| Rule | Reads | Flags |
|---|---|---|
| listeners | `detail/load-balancer-listeners` | Plain HTTP that is not redirected (High when internet-facing), TLS policies that allow TLS 1.0 or 1.1, classical-only policies, and a positive row for policies with `-PQ-` in the name |
| classicelb | `inventory/21` | Classic Load Balancer listeners without TLS (High) and with it (plan the move) |
| cloudfront | `inventory/22` | Viewers allowed on HTTP, old minimum TLS, origins reached over HTTP (High) or with old TLS, and a positive row per distribution |
| restapis, restdomains, httpdomains | `inventory/23`, `24`, `26` | API Gateway security policy: TLS_1_0 or unset, classical only, or a positive row for `_PQ_` policies |
| sg | `inventory/10` | Inbound from the internet. High for management and database ports or all traffic, nothing for 80 and 443 only, Medium otherwise |
| vpn | `inventory/11` | Default tunnel options, group 2 or SHA-1 (High), groups 22 to 24, anything below AES-256, SHA-384 and group 20 |
| dx | `inventory/13` | Direct Connect without MACsec |
| rdsinstances, rdsclusters | `inventory/50`, `51` | Public flag, unencrypted storage, the RSA 2048 server certificate authority, PostgreSQL below 18 |
| rdsparams | `detail/rds-parameters` | `rds.force_ssl` 0 or `require_secure_transport` off (High), md5 passwords, PostgreSQL 18 or later without a hybrid group in `ssl_groups` |
| rdsproxies, elasticache, cacheclusters, memorydb, opensearch, msk, redshift | `inventory/52` to `58`, `detail/opensearch-domain-details` | Encryption in transit off or optional, old TLS policy, encryption at rest off, public access |
| ebs, ebsdefault | `inventory/59`, `60` | One summary row per region for unencrypted volumes, one for encryption by default being off |
| keypairs | `inventory/31` | EC2 key pair types (the size of an RSA pair is not reported by AWS) |
| lambda | `inventory/32` | One summary row per region for unsupported runtimes, one for runtimes with an end date |
| eks | `detail/eks-cluster-details` | Kubernetes below 1.33, API server open to the internet, secrets not encrypted |
| kms | `detail/kms-key-details` | Customer keys only: asymmetric keys below the bar (Medium) or at it (Low), symmetric keys without rotation |
| acm, pca | `detail/acm-certificate-details`, `inventory/43` | Certificates and private authorities below the bar, expired, or unused |
| secrets | `inventory/44` | One summary row per region for secrets without rotation |
| cloudtrail | `inventory/79` | Log file validation off (High) |
| iamsummary, iamkeys, saml, servercerts | `inventory/70`, `detail/iam-access-keys`, `inventory/72`, `74` | Root access keys or no root multi-factor sign-in (High), a summary of active and old access keys, SAML providers, certificates stored in IAM |
| dnssec, s3, transfer, ses | `detail/route53-dnssec`, `detail/s3-bucket-settings`, `detail/transfer-server-details`, `detail/ses-dkim` | Signed zones (AWS controlled), a summary of buckets without a TLS-only policy, plain FTP (High) and old Transfer policies, 1024 bit DKIM |

Summary rows name a count, not each resource. The resources are in the file named in the Notes column.

## What the rules do not cover

Review these by hand. They need judgment or context the scan does not have.

- **Whether a public database is really reachable.** `rdsinstances` flags the public flag and `sg` flags open rules, but nothing joins the two. A public flag with a closed security group is low risk; both together with `rds.force_ssl` at 0 is the worst case.
- **Inner hops**: load balancer to target (target group protocol is not read), CloudFront origins using `match-viewer`, service to service inside the VPC.
- **Network Load Balancer TCP listeners** pass TLS through to your servers. They get no finding. The servers behind them need the handshake test.
- **Client VPN** (`inventory/12`): certificate and sign-in method.
- **Key hygiene**: `detail/iam-access-keys` per user, `inventory/44` secrets without rotation by name, `inventory/45` parameters stored as plain String that look like secrets by their names.
- **Encryption at rest**: `inventory/59`, `61`, bucket default encryption in `detail/s3-bucket-settings`. This is AES and not a quantum concern by itself. The KMS key behind it shows up under kms.
- **Products for the make and model list**: `inventory/30` instance images, `detail/eks-cluster-details` versions, `inventory/50` and `51` engine versions, `inventory/32` runtimes.
- **Identity**: `inventory/75` Identity Center, `inventory/76` Cognito pools, `inventory/73` OIDC providers. The scan records that they exist and nothing about their signing keys.
- **Image and code signing**: `inventory/46` lists Signer profiles. No profiles and several repositories in `inventory/35` suggests images are unsigned, but only the pipeline can confirm it.
- **API Gateway HTTP APIs** (`inventory/25`): the default endpoint has no security policy setting. Use the handshake test.

## Handshake results

One row per host. Columns:

- `reachable`: `no` means the machine that ran the test could not connect. Private hosts always show this from CloudShell.
- `tls_version`, `cipher`, `key_exchange_this_client_got`: what one default handshake negotiated. The key exchange column depends on the client. An OpenSSL older than 3.5 never offers a hybrid group, so it shows a classical group even on a server that supports hybrids. Use the three group columns for the post-quantum answer.
- `tls_1_3`, `tls_1_2`, `tls_1_1`, `tls_1_0`: `yes`, `no`, or `not tested` when the client cannot offer that version.
- `SecP384r1MLKEM1024`, `X25519MLKEM768`, `SecP256r1MLKEM768`: whether the server completed a TLS 1.3 handshake when offered only that group.
- `post_quantum_status`: `PQ hybrid on` if any group was accepted, `Quantum-vulnerable` if all three were refused, `Unconfirmed` if they could not be tested or the host was unreachable.
- `meets_nsa_key_size`: `yes` only when SecP384r1MLKEM1024 was accepted.
- `certificate_key`, `certificate_signature`, `certificate_expires`, `certificate_issuer`, `handshake_signature`: the server certificate. Certificates stay classical even where key exchange is hybrid, so a `PQ hybrid on` host still has a quantum-vulnerable certificate.
- `post_quantum_tested_with`: the tool that made the offer. If it says "not tested", rerun on a machine with OpenSSL 3.5 or later, or a Node.js built with it.

Compare each host with its configuration finding. A listener on a `-PQ-` policy should show `PQ hybrid on`; if it does not, the test client could not offer the group, or something in front of the load balancer terminates TLS first.

The last three lines of `endpoints.txt` are AWS's own service endpoints. They show what AWS accepts on its side and are controlled by AWS.

## The bar

From NSA's December 2026 advisory (PP-26-4956, "Immediate Actions to Push Toward Post-Quantum"):

| Use | Target (CNSA 2.0) | Interim classical (CNSA 1.0) | Outside the bar |
|---|---|---|---|
| Symmetric | AES-256 | AES-256 | AES-128, 3DES |
| Hash | SHA-384 or SHA-512 | SHA-384 | SHA-1, MD5 |
| Key establishment | ML-KEM-1024 | ECDH P-384, DH 3072 or larger, RSA 3072 or larger | Curves other than P-384 or P-521, DH groups 22 to 24, anything under 3072 bits |
| Signatures | ML-DSA-87 | ECDSA P-384, RSA 3072 or larger | DSA, EdDSA (Ed25519), P-256, RSA 2048 |
| Firmware and software signing | LMS or XMSS | | |
| TLS hybrid groups (RFC 10024) | SecP384r1MLKEM1024 | | X25519MLKEM768 and SecP256r1MLKEM768 are post-quantum but below the target size |

The advisory's own flag list names DSA, elliptic curves other than P-384 or P-521, EdDSA, deprecated Diffie-Hellman groups such as IKE groups 22 to 24, and pairing-based cryptography. The other entries in the last column are simply outside CNSA 1.0. For roots of trust the advisory accepts an RSA 3072 or P-384 base, with RSA 2048 for legacy.

IKE Diffie-Hellman group numbers, since VPN findings use them: 2 is 1024 bit, 14 is 2048 bit, 15 to 18 are 3072 bit and larger, 19 is P-256, 20 is P-384, 21 is P-521, 22 to 24 are the deprecated groups.

The advisory's six actions, used in the "NSA action" column: 1 Inventory, 2 TLS 1.3, 3 CAs and roots of trust, 4 Certificates and signing, 5 Updates, 6 Triage and detection.

These lists are written for National Security Systems. For everyone else they are the bar to aim for. RSA 2048 and P-256 are normal on the public web today; flag them, but describe them as below NSA's bar, not as broken.

## AWS facts (as of December 3, 2026)

These go stale. Search before quoting any of them, and update this section when they change.

- **Application and Network Load Balancers**: post-quantum TLS policies exist, for example `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`, supporting X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024. The console default for a new listener is that policy; the CLI default is still `ELBSecurityPolicy-2016-08`. Policies with RFC9151 in the name follow CNSA 1.0. Connection logs record `tls_protocol`, `tls_cipher` and `tls_keyexchange`.
- **CloudFront**: hybrid key exchange to viewers by default. The connection to the origin is classical.
- **API Gateway REST APIs**: enhanced security policies exist, for example `SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09`. The default for a REST API is `TLS_1_0`.
- **AWS service endpoints** use hybrid key exchange when the client offers it. CloudTrail's `tlsDetails` records the key exchange for KMS, Secrets Manager, S3 and Payment Cryptography.
- **KMS**: ML-DSA and ML-KEM keys. **Private CA**: ML-DSA authorities. **IAM Roles Anywhere**: ML-DSA trust anchors.
- **Transfer Family**: ML-KEM key exchange for SSH in its newer security policies.
- **Site-to-Site VPN**: an ML-KEM additional key exchange option since November 19, 2026.
- **RDS and Aurora PostgreSQL 18 and later**: hybrid TLS through the `ssl_groups` parameter, whose default is `prime256v1:X25519`. It does not apply through RDS Proxy. Server certificate authorities: `rds-ca-rsa2048-g1` (the default), `rds-ca-rsa4096-g1`, `rds-ca-ecc384-g1`.
- **Route 53**: DNSSEC signs with ECDSA P-256.
- **Lambda runtimes**: nodejs18.x, nodejs20.x and python3.9 are no longer supported. nodejs22.x ends May 30, 2027 and python3.11 ends June 30, 2027. The lists in `lib/findings.jq` (`unsupported_runtimes`, `retiring_runtimes`) need updating as dates pass.
- **Kubernetes** 1.33 and later accept X25519MLKEM768 on the API server.

## Loading into a findings sheet

`first-pass-findings.csv` has the 18 columns of the checklist's Findings tab, in order: Priority, Resource, Post-quantum status, Current crypto, Action, NSA action, Platform, Service or product, Account subscription or site, Region, Controlled by, Owner, Target date, On NSA flag list, Long-lived data, Internet-facing, Mission critical or widely depended on, Notes.

- `summarize_results.py PATH --json` returns the rows as objects keyed by those names.
- Platform is AWS, the account column holds the account id and Region is filled in. Columns 12 to 17 are blank on purpose: owner, target date, long-lived data and mission criticality are the user's knowledge, so ask or leave them for the user. "On NSA flag list" can be filled from the Current crypto column using the table above.
- Add one row per handshake host: Resource is the hostname, status from `post_quantum_status`, Current crypto as "TLS version, groups accepted, certificate key", NSA action "2 TLS 1.3", Controlled by AWS for AWS's own endpoints and You for everything behind your load balancers, distributions and custom domains.
- Where a summary row covers many resources, decide with the user whether the sheet should hold the summary or one row per resource.
- Before writing over cells that already hold content, say which cells and wait for a yes.
