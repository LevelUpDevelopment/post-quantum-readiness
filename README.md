# Post-quantum readiness toolkit

Read-only tools for the first step of a post-quantum migration: finding where your systems use cryptography and how it is configured.

| What | Where | What it does |
|---|---|---|
| AWS scan | [`post-quantum-aws-scan/`](post-quantum-aws-scan/) | Inventories TLS policies, certificates, KMS keys, VPN tunnels, data stores and identity settings across every enabled region of one AWS account, ranks first-pass findings, and fills in the readiness checklist from what it finds |
| Azure scan | [`post-quantum-azure-scan/`](post-quantum-azure-scan/) | The same for an Azure tenant, through 60 Resource Graph queries plus Key Vault and Entra reads, and fills in the readiness checklist from what it finds |
| TLS handshake test | `tls-handshake-test.sh` in each scan package | Connects to each public hostname and records the TLS versions it accepts, whether it takes the hybrid ML-KEM groups (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) and its certificate |
| Readiness checklist | [`Post-Quantum-Readiness-Checklist.xlsx`](post-quantum-azure-scan/scripts/pq-azure-scan/Post-Quantum-Readiness-Checklist.xlsx) | 55 checks grouped by the six actions in NSA advisory PP-26-4956 (December 2026), with read-only commands for AWS and Azure and pointers for on-premises systems, SaaS and endpoints. Beyond cloud settings it covers who owns the migration, remote access and support tools, backups, email, collaboration suites and file exchanges with partners. Findings, Products and Mitigation plan tabs hold the results |

## Status

Early. Both scans pass their regression tests against mock cloud CLIs and local TLS servers, and the AWS scan has run once against a live account (17 regions, all 53 checks, no errors). The Azure scan has not run against a live tenant yet. Expect a few steps to fail on a first real run. Each step is isolated and logged to `errors.log`, so the scan carries on, and that log is what we need to fix them. Issues with `errors.log` lines (resource names removed) are very welcome.

## Safety

- **The scans only read, and the code enforces it.** Every cloud call goes through one function that refuses any command not on an allowlist of describe, list and get operations. A second list refuses anything that would return a secret value, a parameter value or stored data, even if someone adds it to the first.
- **Secrets nobody asked for are dropped.** Some AWS replies carry VPN pre-shared keys, environment variables or origin headers. The scan keeps named fields only, so those values never reach disk.
- **Results are still a map of your environment.** They hold resource names, hostnames, secret names and user names (never values). Share them the way you would share a network diagram. The `.gitignore` here keeps result folders and zips out of commits.

## Quick start

### AWS, in CloudShell

Build the hand-off zip, upload it to CloudShell (Actions, Upload file), then run the scan and the handshake test:

```
bash post-quantum-aws-scan/scripts/build-package.sh .
```

```
unzip pq-aws-scan.zip && cd pq-aws-scan
bash scan.sh
bash tls-handshake-test.sh pq-aws-scan-results-STAMP/endpoints.txt
```

Use a role with the `SecurityAudit` managed policy rather than root. The scan prints the exact handshake command as its last line. CloudShell can also `git clone` this repository instead of taking an upload. The results folder holds a filled copy of the checklist workbook. Full steps: [`pq-aws-scan/README.md`](post-quantum-aws-scan/scripts/pq-aws-scan/README.md).

### Azure, in Cloud Shell (Bash)

```
bash post-quantum-azure-scan/scripts/build-package.sh .
```

```
unzip pq-azure-scan.zip && cd pq-azure-scan
bash scan.sh
bash tls-handshake-test.sh pq-azure-scan-results-STAMP/endpoints.txt
```

You need Reader on the subscriptions, Key Vault Reader on vaults that use role-based access, and Security Reader if you want Defender for Cloud recommendations included. The results folder holds a filled copy of the checklist workbook. Full steps: [`pq-azure-scan/README.md`](post-quantum-azure-scan/scripts/pq-azure-scan/README.md).

### Handshake test on any list of hosts

```
printf 'www.example.com\napi.example.com\n' > hosts.txt
bash post-quantum-aws-scan/scripts/pq-aws-scan/tls-handshake-test.sh hosts.txt
```

The post-quantum columns need OpenSSL 3.5 or later, or a Node.js built with it (`node -p process.versions.openssl`). Without either, the test still records everything else and marks those columns "not tested".

### Reading the results

```
python3 -I post-quantum-aws-scan/scripts/summarize_results.py pq-aws-scan-results-STAMP.zip
python3 -I post-quantum-azure-scan/scripts/summarize_results.py pq-azure-scan-results-STAMP.zip
```

Each results folder holds `Post-Quantum-Readiness-Checklist.xlsx` with its findings on the Findings tab. To put an AWS run and an Azure run in one workbook:

```
python3 -I post-quantum-aws-scan/scripts/pq-aws-scan/lib/make-workbook.py --results pq-aws-scan-results-STAMP --results pq-azure-scan-results-STAMP --out Post-Quantum-Readiness-Checklist.xlsx
```

`references/reading-results.md` in each folder explains the triage order, what the rules cover and miss, and the algorithm targets. `MANUAL-CHECKS.md` in each package lists what a script cannot see.

## Using it with Claude or Codex

Each scan folder is also an Agent Skill. Add the folder (or the `.skill` file that `build-package.sh` puts in the package) as a custom skill in Claude, then ask things like "run the AWS crypto scan" or hand it a results zip to review. The Azure folder also carries `agents/openai.yaml` and an `AGENTS.md` for Codex. The agent runs the same allowlisted scan and confirms the account or tenant with you before it starts.

## Tests

```
bash post-quantum-aws-scan/scripts/run-tests.sh
bash post-quantum-azure-scan/scripts/run-tests.sh
```

They need bash, jq, python3, zip and unzip, and a Node.js built with OpenSSL 3.5 for the post-quantum handshake cases. Both suites work on copies, so they never touch your files.

## Contributing

Issues and pull requests are welcome. Checks and queries must stay read-only, and any new command has to go on the allowlist with a mock reply in the tests. "Changing the scan" in each `SKILL.md` has the details. Run both test suites before you open a pull request.

## Disclaimer

Not affiliated with or endorsed by the NSA, AWS or Microsoft. These tools report configuration; they do not certify compliance with any standard. Dated facts about cloud services in the references and rule texts will age, so check them before relying on them.

## License

[MIT](LICENSE), copyright 2026 Level Up Development LLC.
