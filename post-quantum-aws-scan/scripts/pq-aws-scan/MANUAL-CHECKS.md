# Checks the scan cannot do

The scan reads AWS configuration and tests public hostnames. Everything below sits outside that view. The numbers are the six actions in the NSA advisory. Record answers in the Findings, Products and Mitigation plan tabs of `Post-Quantum-Readiness-Checklist.xlsx`. Use the copy in the results folder, which already holds the scan's findings.

## Action 1: inventory

| Check | Where to look | What to record |
|---|---|---|
| Owner and roadmap | Leadership and the security program | Who is accountable for the migration, who is on the working group, the budget, and a roadmap with dates |
| Other accounts | AWS Organizations | The scan covers one account. List every account and run it in each |
| Product list | EC2 images, container images, appliances from AWS Marketplace, on-premises devices | Make, model, version or patch level, owner, which algorithms it uses |
| Long-lived data | Every system in the results | Whether it holds data that must stay confidential for ten years or more. That data is exposed to "collect now, decrypt later" |
| Importance | Every system in the results | Whether it is mission critical, faces the internet, or is widely depended on |
| The other end of each VPN tunnel | The on-premises firewall or VPN device | IKE version, encryption, integrity and Diffie-Hellman group actually negotiated. Flag groups 22 to 24, any group under 3072 bits, and group 19 |
| Direct Connect | Each connection without MACsec | What encrypts the traffic on that link: TLS, a VPN over the link, or nothing |
| SSH | EC2 instances and network devices | Host key types and key exchange algorithms. `sshd -T \| grep -i -E 'kex\|hostkey'` shows both on Linux. The scan sees key pair types only |
| Remote access and support tools | Session Manager, EC2 Instance Connect endpoints, WorkSpaces, AppStream, remote desktop gateways, remote support agents, vendor access | Protocol, TLS version and certificate, sign-in method, whether sessions are logged. The scan reads none of these. The checklist has the commands |
| Sign-in | IAM Identity Center and its identity source, or the SAML provider | Token signing certificate key type, size and expiry, and the multi-factor methods in use |
| Secrets outside Secrets Manager | Task definitions, Lambda environment variables, pipelines, configuration files | Where long-lived keys and passwords are kept and who rotates them. The scan deliberately does not read these |
| Backups, snapshots and archives | AWS Backup vaults, EBS and RDS snapshots, backup software, offsite copies | Encryption, who holds the key, how long copies are kept, whether vaults are locked. The scan does not read AWS Backup or snapshots. The checklist has the commands |
| Email, file and chat suites | Microsoft 365, Google Workspace and similar, and WorkMail if used | Labels or policies that encrypt and who holds the keys, external sharing, each provider's post-quantum dates |
| File exchanges with partners | Transfer Family AS2 connectors and agreements, B2B Data Interchange, EDI and file transfer products, bank and payroll links | Protocol, certificates and keys on both sides, encryption and signing algorithms, the partner's contact and how much notice a change needs. The scan reads Transfer Family servers only |
| Cryptography in your own code | Source repositories | Libraries and algorithms the code calls directly, and any hard-coded key sizes or curves |

## Action 2: TLS 1.3

| Check | Where to look | What to record |
|---|---|---|
| Servers you run | EC2 instances, containers, anything behind a Network Load Balancer TCP listener | TLS versions and key exchange groups enabled. Run `tls-handshake-test.sh` from inside the network against the internal hostnames |
| Hosts the scan does not list | Lambda function URLs, Amplify branch domains, Cognito sign-in domains, AppSync, IoT endpoints | Add them to `endpoints.txt` and run the handshake test |
| Backend hops | CloudFront to origin, load balancer to target, service to service | Post-quantum key exchange at the edge covers client to edge only. Record what each inner hop uses |
| Outbound connections | AWS SDK and CLI versions, application runtimes, TLS libraries | AWS service endpoints accept a hybrid group when the client offers one, so the client version decides. Record SDK, .NET, Java and OpenSSL versions |
| Database clients | Drivers and connection strings | Whether the client requires encryption and verifies the server certificate, and the driver version |
| Email in transit | DNS records, SES configuration sets and receipt rules, the mail provider | MTA-STS and TLS reporting records, whether TLS is required, and what a handshake to each MX host negotiates. The scan reads SES identities for DKIM only. The checklist has the commands |

## Action 3: certificate authorities and roots of trust

| Check | Where to look | What to record |
|---|---|---|
| Certificate authorities outside AWS | On-premises or third-party authorities that issue for workloads here | Root and issuing key algorithm and size, hash, expiry |
| Public certificate providers | Each provider you buy from, besides ACM | Their date for post-quantum certificates, and whether RSA 3072 or P-384 is available now |
| Hardware roots of trust | CloudHSM, Nitro attestation, device firmware | Firmware version and the signature algorithm used for firmware updates |

## Action 4: certificates and signing

| Check | Where to look | What to record |
|---|---|---|
| Certificates outside ACM | Files on instances, containers, appliances, IoT devices | Key type, size, signature algorithm, issuer, expiry, owner |
| Trust stores and pinned certificates | Applications that ship their own certificate bundle or pin a key, RDS certificate bundles in client images | What is pinned and how it gets updated |
| Code and image signing | Build pipelines, AWS Signer, container registries | Who signs, with what key type, and where the key is held. The scan lists Signer profiles but cannot tell whether images are verified |
| Email signing | DNS and mail flow | DKIM for mail not sent through SES, and S/MIME certificates. TLS for mail in transit is under action 2 |
| DNS signing | Registrar and any DNS host other than Route 53 | DNSSEC algorithm. Route 53 signs with ECDSA P-256, which AWS controls |

## Action 5: updates

| Check | Where to look | What to record |
|---|---|---|
| Operating systems and images | EC2 images, container base images, EKS node images | Current version and whether a post-quantum update exists |
| Managed engines | RDS, ElastiCache, OpenSearch, MSK, EKS versions from the results | The upgrade path to a version with post-quantum TLS, where AWS offers one |
| Laptops, phones and browsers | Device management | Operating system and browser versions. Current Edge, Chrome and Firefox offer a hybrid group by default |
| Vendors and software services | Each vendor in the product list | The date asked, their answer, and their post-quantum date |

## Action 6: triage and detection

| Check | Where to look | What to record |
|---|---|---|
| Systems that cannot be upgraded | Everything flagged above with no path | Product, affected algorithm, importance, interim measure, isolation, and the path forward |
| Isolation | VPC design | Whether each such system is segmented and reached only through an endpoint that can be upgraded |
| Live detection for AWS API calls | CloudTrail events | The `tlsDetails` field shows the TLS version, cipher and, for several services, the key exchange each caller negotiated. Query it for callers still on classical key exchange |
| Live detection for your endpoints | Load balancer connection logs, CloudFront logs | Whether the TLS version, cipher and key exchange of real connections are logged, and who reviews them |
| Repeat | Calendar | Rerun the scan every quarter and after large changes, and compare the first-pass findings |
