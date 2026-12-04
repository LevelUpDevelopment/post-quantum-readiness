# Checks the scan cannot do

The scan reads Azure's control plane and tests public hostnames. Everything below sits outside that view. The numbers are the six actions in the NSA advisory. Record answers in the Findings, Products and Mitigation plan tabs of `Post-Quantum-Readiness-Checklist.xlsx`. Use the copy in the results folder, which already holds the scan's findings. Its Checklist tab lists the same ground check by check.

## Action 1: inventory

| Check | Where to look | What to record |
|---|---|---|
| Owner and roadmap | Leadership and the security program | Who is accountable for the migration, who is on the working group, the budget, and a roadmap with dates |
| Product list | Firewalls, VPN appliances, switches, wireless controllers, hardware security modules, servers | Make, model, version or patch level, owner, which algorithms it uses |
| Long-lived data | Every system in the results | Whether it holds data that must stay confidential for ten years or more. That data is exposed to "collect now, decrypt later" |
| Importance | Every system in the results | Whether it is mission critical, faces the internet, or is widely depended on |
| The other end of each VPN tunnel | The on-premises firewall or VPN device | IKE version, encryption, integrity and Diffie-Hellman group actually negotiated. Flag groups 22 to 24, any group under 3072 bits, and ECP256 |
| Wi-Fi | Wireless controller | WPA2 or WPA3, the sign-in method, and the key type of the RADIUS server certificate |
| SSH | Servers and network devices | Host key types and key exchange algorithms. `sshd -T \| grep -i -E 'kex\|hostkey'` shows both on Linux |
| Remote access and support tools | Bastion, Azure Virtual Desktop, remote desktop gateways, remote support agents, vendor access, out-of-band management | Protocol, TLS version and certificate, sign-in method, whether sessions are logged. The scan counts Bastion hosts and host pools by type but reads no settings for them |
| Sign-in methods | Entra admin center, Authentication methods | Certificate-based sign-in and the authorities it trusts, passkeys, smart cards, Windows Hello for Business |
| Federated sign-in | Entra domains, AD FS if present | Token signing certificate key type, size and expiry |
| On-premises Active Directory | Domain controllers | Kerberos encryption types still allowed (RC4), LDAPS certificates, NTLM use |
| Secrets outside Key Vault | Pipelines, scripts, configuration files, password managers | Where long-lived keys and passwords are kept and who rotates them |
| Backups outside Azure | Backup software, tapes, offsite copies, backups of SaaS data | Encryption algorithm, who holds the key, how long copies are kept, whether they are locked against deletion. The scan lists Recovery Services and Backup vaults |
| Email, file and chat suites | Microsoft 365, Google Workspace and similar | Labels that encrypt and who holds the Rights Management key (`Get-AipServiceKeys`), external sharing, each provider's post-quantum dates |
| File exchanges with partners | Logic Apps integration accounts, EDI and file transfer products, bank and payroll links | Protocol, certificates and keys on both sides, encryption and signing algorithms, the partner's contact and how much notice a change needs |
| Cryptography in your own code | Source repositories | Libraries and algorithms the code calls directly, and any hard-coded key sizes or curves |

## Action 2: TLS 1.3

| Check | Where to look | What to record |
|---|---|---|
| Servers you run | Virtual machines and on-premises web servers | TLS versions and key exchange groups enabled. Run `tls-handshake-test.sh` from inside the network against the internal hostnames |
| Windows Server 2025 | Each server | Hybrid post-quantum TLS arrived with the July 14, 2026 update and is off by default. Record whether it is on |
| Backend hops | Front Door to origin, Application Gateway to backend, service to service | Post-quantum key exchange at the edge covers client to edge only. Record what each inner hop uses |
| Outbound connections | Application runtimes and TLS libraries | Version of .NET, Java, OpenSSL and similar. A client has to offer a hybrid group for one to be used |
| Database clients | Drivers and connection strings | Whether encryption is required by the client, and the driver version |
| Email in transit | DNS records and Exchange Online connectors | MTA-STS and TLS reporting records, whether TLS is required with partners, and what a handshake to each MX host negotiates. The Checklist tab has the commands |

## Action 3: certificate authorities and roots of trust

| Check | Where to look | What to record |
|---|---|---|
| Certificate authorities you run | AD CS or other internal authority | Root and issuing key algorithm and size, hash, expiry. AD CS on Windows Server 2025 can issue ML-DSA certificates |
| Public certificate providers | Each provider you buy from | Their date for post-quantum certificates, and whether RSA 3072 or P-384 is available now |
| Hardware roots of trust | TPM, Secure Boot, hardware security modules | Firmware version and the signature algorithm used for firmware updates |

## Action 4: certificates and signing

| Check | Where to look | What to record |
|---|---|---|
| Certificates outside Key Vault | Servers, appliances, load balancers, device management | Key type, size, signature algorithm, issuer, expiry, owner |
| Trust stores and pinned certificates | Applications that ship their own certificate bundle or pin a key | What is pinned and how it gets updated |
| Code signing | Build pipelines, scripts, installers, drivers | Who signs, with what key type, and where the key is held |
| Email signing | DNS and mail gateway | DKIM key size and S/MIME certificates. TLS for mail in transit is under action 2 |
| DNS signing | Registrar and any DNS host other than Azure | DNSSEC algorithm. Azure DNS signs with ECDSA P-256, which Microsoft controls |

## Action 5: updates

| Check | Where to look | What to record |
|---|---|---|
| Operating systems and firmware | Servers, network devices, endpoints | Current version and whether a post-quantum update exists |
| Laptops, phones and browsers | Device management | Operating system and browser versions. Current Edge, Chrome and Firefox offer a hybrid group by default |
| Vendors and software services | Each vendor in the product list | The date asked, their answer, and their post-quantum date |
| Plant and control systems | Operational technology owners | Protocols and cryptography in use. These usually cannot be upgraded, so they move to action 6 |

## Action 6: triage and detection

| Check | Where to look | What to record |
|---|---|---|
| Systems that cannot be upgraded | Everything flagged above with no path | Product, affected algorithm, importance, interim measure, isolation, and the path forward |
| Isolation | Network design | Whether each such system is segmented and reached only through a gateway that can be upgraded |
| Live detection | Application Gateway and Front Door access logs, firewall logs, network sensors | Whether the TLS version and cipher of real connections are logged, and who reviews them |
| Repeat | Calendar | Rerun the scan every quarter and after large changes, and compare the first-pass findings |
