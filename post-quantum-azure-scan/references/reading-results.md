# Reading scan results

Contents: what comes back · triage order · errors · first-pass rules · what the rules do not cover · handshake results · the bar · Azure facts (dated) · the checklist workbook and other findings sheets

## What comes back

A folder named `pq-azure-scan-results-YYYYMMDD-HHMMSS` and a zip of it.

| File | Holds |
|---|---|
| `manifest.json` | Scan version, start and finish, tenant, who ran it, scope, subscriptions, CLI version, count of each command run |
| `summary.txt` | The same in text, plus the row count of every result file |
| `errors.log` | One line per failed step: what failed, then Azure's message |
| `Post-Quantum-Readiness-Checklist.xlsx` | The readiness checklist with the findings on its Findings tab. Missing if the machine had no `python3` |
| `first-pass-findings.csv` | Ranked findings in 18 columns |
| `graph/NN-name.json` and `.csv` | One pair per Resource Graph query. The first line of `queries/NN-name.kql` says what it lists |
| `detail/*.json` and `.csv` | Key Vault keys, certificates and secret names, App Service config, PostgreSQL and MySQL parameters, DNSSEC, diagnostic settings, Entra app registrations and SAML applications |
| `endpoints.txt` | Hostnames found, for the handshake test |
| `tls-handshake-results.csv` | Present only if the handshake test was run |

## Triage order

1. `python3 -I scripts/summarize_results.py PATH` for the digest.
2. Scope: does the tenant and subscription count match what the user expected? A scan run by an account that sees two of nine subscriptions looks clean and is not.
3. Errors, because they say which parts of the picture are missing.
4. High findings, then Medium grouped by service.
5. Handshake results.
6. The raw files for what the rules do not cover (below).

Say what was not covered as plainly as what was found. An empty result file means "none found by an account with this access", not "none exist".

## Errors

| Kind | Typical message | What it means | What to do |
|---|---|---|---|
| permission | Forbidden, AuthorizationFailed | The account lacks a role on that resource | Name the role (Reader, Key Vault Reader, Security Reader) and the resource. Rerun after it is granted |
| network | firewall, public network access | The resource blocks where the scan ran | Common for Key Vault. Run from an allowed network or accept the gap and note it |
| throttled | 429, timed out | Azure pushed back | Rerun. Set `AZ_TIMEOUT` higher if a large tenant times out |
| missing | NotFound, unrecognized arguments | The item is gone, or the CLI does not know the command | For a command, compare the CLI version in the manifest; the command may be newer than the CLI |
| query | BadRequest, InvalidQuery | Resource Graph rejected the query text | A bug in `queries/NAME.kql`. Fix it, run the tests, rerun |

`dns-dnssec` rows that say "not found or not readable" are normal for an unsigned zone and are not logged as errors.

A failed query writes an empty result file. Check `summary.txt`: `FAILED` next to a file means its zero rows carry no information.

## First-pass rules

Each rule reads one result file. They flag only settings whose meaning is unambiguous.

| Rule | Reads | Flags |
|---|---|---|
| storage | `graph/43` | Secure transfer off (High), no minimum TLS, anonymous blob access, SFTP enabled |
| mintls | `graph/58` | Any service whose minimum TLS is below 1.2 |
| redis, managedredis | `graph/55`, `graph/56` | Plain text port or protocol (High), retirement of Azure Cache for Redis |
| appsites, appconfig | `graph/31`, `detail/app-service-config` | HTTPS only off (High), minimum TLS below 1.2, plain FTP |
| containerapps | `graph/33` | Ingress that allows plain HTTP (High) |
| nsg | `graph/12` | Inbound from the internet. High for management and database ports or all ports, nothing for 80 and 443 only, Medium otherwise |
| keyvaults | `graph/40` | Purge protection off |
| kvkeys, kvcerts | `detail/key-vault-keys`, `detail/key-vault-certificates` | RSA under 3072 and curves other than P-384 or P-521 (Medium), the rest of the asymmetric keys (Low), expired certificates |
| vpn | `graph/13` | Weak algorithms (High), group 24 or below the interim bar (Medium), default policy (Medium, Unconfirmed) |
| frontdoor, fdcustom | `graph/24`, `graph/20` | Classic Front Door (High, retirement), custom domain minimum TLS |
| ade, acr, aks | `graph/38`, `graph/47`, `graph/35` | Azure Disk Encryption retirement, registry admin user, Docker Content Trust retirement, Kubernetes below 1.33 |
| appgw | `graph/25` | Old predefined TLS policy (Medium), no policy set (Low) |
| pgparams, myparams | `detail/postgresql-parameters`, `detail/mysql-parameters` | `require_secure_transport` off (High), md5 passwords, old `tls_version` |
| apim, aadds | `graph/30`, `graph/61` | Legacy protocols switched on |
| vmssh, sshkeys | `graph/36`, `graph/39` | SSH key types: Ed25519, P-256 and RSA 2048 (Medium), others (Low) |
| diag | `detail/diagnostic-settings` | Key vaults and gateways with no logs collected |
| entra, saml, defender | `detail/entra-*`, `graph/70` | One summary row each |

## What the rules do not cover

Review these by hand. They need judgment or context the scan does not have.

- **Exposure**: `graph/10` (public network access enabled, any service), `graph/11` (public IPs).
- **Inner hops**: `graph/22` Front Door routes with `forwardingProtocol` of HttpOnly or MatchRequest, `graph/23` origins without a certificate name check, `graph/26` Application Gateway backends on plain HTTP. Post-quantum at the edge does not cover these.
- **VPN gateways**: `graph/14` point-to-site protocols and authentication types. `graph/15` ExpressRoute, where MACsec has to be checked in the portal.
- **Key hygiene**: `graph/42` services that still allow key-based sign-in, `graph/43` storage shared keys and key age, `detail/key-vault-keys` rotation (the `rotation` field is null when no policy exists), `detail/key-vault-secrets` secrets with no expiry or years since update.
- **Encryption at rest**: `graph/44`, `graph/49`, `graph/57`, `graph/59`. This is AES and not a quantum concern by itself. The wrapping key in Key Vault is, and it shows up under kvkeys.
- **Products for the make and model list**: `graph/36` VM images, `graph/36b` Arc servers, `graph/35` AKS versions, `graph/52` and `graph/53` database versions, `detail/app-service-config` runtimes.
- **Identity**: the per-application rows in `detail/entra-app-registrations` (expired and long-lived credentials) and `detail/entra-saml-applications` (signing certificate expiry).
- **Data stores and AI services**: `graph/50`, `graph/51`, `graph/54`, `graph/60`.
- **Defender**: `graph/70` row by row. Most rows repeat a finding; some are new.

## Handshake results

One row per host. Columns:

- `reachable`: `no` means the machine that ran the test could not connect. Private hosts always show this from Cloud Shell.
- `tls_version`, `cipher`, `key_exchange_this_client_got`: what one default handshake negotiated. The key exchange column depends on the client. An OpenSSL older than 3.5 never offers a hybrid group, so it shows a classical group even on a server that supports hybrids. Use the three group columns for the post-quantum answer.
- `tls_1_3`, `tls_1_2`, `tls_1_1`, `tls_1_0`: `yes`, `no`, or `not tested` when the client cannot offer that version.
- `SecP384r1MLKEM1024`, `X25519MLKEM768`, `SecP256r1MLKEM768`: whether the server completed a TLS 1.3 handshake when offered only that group.
- `post_quantum_status`: `PQ hybrid on` if any group was accepted, `Quantum-vulnerable` if all three were refused, `Unconfirmed` if they could not be tested or the host was unreachable.
- `meets_nsa_key_size`: `yes` only when SecP384r1MLKEM1024 was accepted.
- `certificate_key`, `certificate_signature`, `certificate_expires`, `certificate_issuer`, `handshake_signature`: the server certificate. Certificates stay classical even where key exchange is hybrid, so a `PQ hybrid on` host still has a quantum-vulnerable certificate.
- `post_quantum_tested_with`: the tool that made the offer. If it says "not tested", the test has to be rerun on a machine with OpenSSL 3.5 or later, or a Node.js built with it.

Hostnames on Microsoft's shared front ends (`*.azurewebsites.net`, `*.blob.core.windows.net`, `*.vault.azure.net`, `*.azurefd.net`, `*.azure-api.net`) are controlled by Microsoft: the customer cannot turn a group on, only record and track. Custom domains on Front Door and Application Gateway are the customer's to configure.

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

The advisory's six actions, used in the "NSA action" column: 1 Inventory, 2 TLS 1.3, 3 CAs and roots of trust, 4 Certificates and signing, 5 Updates, 6 Triage and detection.

These lists are written for National Security Systems. For everyone else they are the bar to aim for. RSA 2048 and P-256 are normal on the public web today; flag them, but describe them as below NSA's bar, not as broken.

## Azure facts (as of December 3, 2026)

These go stale. Search before quoting any of them, and update this section when they change.

- **Front Door Standard and Premium**: hybrid key exchange to clients is on by default (X25519MLKEM768 and SecP256r1MLKEM768; a Custom policy can select SecP384r1MLKEM1024). It covers client to edge only. Classic Front Door retires March 31, 2027.
- **App Service and Functions**: X25519MLKEM768 has been rolling out since November 9, 2026, with no setting to control it.
- **Application Gateway, Container Apps, API Management, Storage, SQL, VPN Gateway**: no post-quantum statement was found.
- **Key Vault and Managed HSM**: no generally available post-quantum key types. ML-DSA was in a preview API.
- **AKS**: Kubernetes 1.33 and later accept X25519MLKEM768 on the API server.
- **Azure DNS**: DNSSEC signs with ECDSA P-256.
- **Windows Server 2025**: hybrid TLS arrived with the July 14, 2026 update, off by default. AD CS on it can issue ML-DSA certificates.
- **Retirements**: Azure Cache for Redis on September 30, 2028 (Enterprise tiers March 31, 2027), Azure Disk Encryption on September 15, 2028, Docker Content Trust in Container Registry on March 31, 2028.

## The checklist workbook and other findings sheets

`Post-Quantum-Readiness-Checklist.xlsx` in the results folder already holds everything below: `lib/make-workbook.py` puts the scan rows and one row per handshake host on its Findings tab, sorted High, Medium, Low, and writes the counts into row 6 of the Checklist tab. Use this section when checking that file, or when the user keeps the checklist as a live sheet and wants the rows there.

`first-pass-findings.csv` has the 18 columns of the checklist's Findings tab, in order: Priority, Resource, Post-quantum status, Current crypto, Action, NSA action, Platform, Service or product, Account, subscription or site, Region, Controlled by, Owner, Target date, On NSA flag list, Long-lived data, Internet-facing, Mission critical or widely depended on, Notes.

- `summarize_results.py PATH --json` returns the rows as objects keyed by those names.
- Columns 12 to 17 are blank on purpose. Owner, target date, long-lived data and mission criticality are the user's knowledge, so ask or leave them for the user. "On NSA flag list" can be filled from the Current crypto column using the table above.
- One row per handshake host: Resource is the hostname, status from `post_quantum_status`, Current crypto gives the TLS versions, the hybrid groups accepted and the certificate key, NSA action is "2 TLS 1.3". Controlled by is Provider for Microsoft's shared front ends and You for custom domains. Priority is High when TLS 1.0 or 1.1 still answers, Medium when no hybrid group is accepted or none could be tested, and Low when a hybrid group is on or the host could not be reached.
- The dropdown values are fixed: Priority (High, Medium, Low), the eight status words, the six NSA actions, Platform (AWS, Azure, On-premises, SaaS, Endpoint, Other cloud), Controlled by (You, Provider, Vendor).
- Add rows for what the hand review turns up.
- Before writing over cells that already hold content, say which cells and wait for a yes.
