# Post-quantum readiness scan for AWS

On December 2, 2026 the NSA advised organizations to start moving to post-quantum cryptography now. Its first action is an inventory of where cryptography is used. This package does that inventory for one AWS account. It reads the settings that show where TLS, certificates, keys and VPN tunnels are in use and how they are configured, region by region, then tests your public hostnames from the outside.

It takes about half an hour, most of it waiting for the scan. The output is one zip file to send back to the person who gave you this package. Inside it is `Post-Quantum-Readiness-Checklist.xlsx`, the readiness checklist with everything the scan found already on its Findings tab.

## Read this first

This package is tested against a simulated AWS CLI and local test servers. It has also run once against a live account, on December 4, 2026: 17 regions from CloudShell, all 53 checks, no errors, 18 minutes. One account uses only some services, so a check may still fail in yours the first time it meets real data. A failed step is written to `errors.log` and the scan carries on, so please send the zip back even if errors are listed. They show what to fix.

## What it does and does not do

It only reads. Every AWS call goes through one function in `scan.sh` that refuses any command not on this list:

| Area | Commands |
|---|---|
| Scope | `sts get-caller-identity`, `iam list-account-aliases`, `ec2 describe-regions` |
| Network | `ec2 describe-security-groups`, `describe-vpn-connections`, `describe-client-vpn-endpoints`; `directconnect describe-connections` |
| Load balancers and edge | `elbv2 describe-load-balancers`, `describe-listeners`; `elb describe-load-balancers`; `cloudfront list-distributions`; `apigateway get-rest-apis`, `get-domain-names`; `apigatewayv2 get-apis`, `get-domain-names`; `apprunner list-services`; `elasticbeanstalk describe-environments`; `amplify list-apps` |
| Compute | `ec2 describe-instances`, `describe-key-pairs`; `lambda list-functions`; `ecs list-clusters`; `eks list-clusters`, `describe-cluster`; `ecr describe-repositories` |
| Keys, certificates, secrets | `kms list-keys`, `list-aliases`, `describe-key`, `get-key-rotation-status`; `acm list-certificates`, `describe-certificate`; `acm-pca list-certificate-authorities`; `secretsmanager list-secrets`; `ssm describe-parameters`; `signer list-signing-profiles`; `rolesanywhere list-trust-anchors` |
| Data stores | `rds describe-db-instances`, `describe-db-clusters`, `describe-db-proxies`, `describe-db-parameters`, `describe-db-cluster-parameters`; `elasticache describe-replication-groups`, `describe-cache-clusters`; `memorydb describe-clusters`; `opensearch list-domain-names`, `describe-domain`; `kafka list-clusters-v2`; `redshift describe-clusters`; `ec2 describe-volumes`, `get-ebs-encryption-by-default`; `efs describe-file-systems`; `dynamodb list-tables` |
| Identity | `iam get-account-summary`, `list-users`, `list-access-keys`, `list-saml-providers`, `list-open-id-connect-providers`, `list-server-certificates`; `sso-admin list-instances`; `cognito-idp list-user-pools` |
| DNS, storage, audit, transfer, mail | `route53 list-hosted-zones`, `get-dnssec`; `s3api list-buckets`, `get-bucket-encryption`, `get-bucket-policy`; `cloudtrail describe-trails`; `transfer list-servers`, `describe-server`; `sesv2 list-email-identities`, `get-email-identity` |

It has no command that fetches a secret value, a parameter value, a private key, or anything stored in a bucket or database. A second list in the script refuses those commands even if someone adds them to the first.

**Four of these calls return sensitive fields nobody asked for**, and AWS has no version that leaves them out:

- `ec2 describe-vpn-connections` returns tunnel pre-shared keys
- `lambda list-functions` returns environment variables
- `cloudfront list-distributions` returns custom origin headers
- `amplify list-apps` returns environment variables

The scan pipes every reply straight into a filter that keeps named fields only. Those values are dropped in memory and are never written to disk or shown. Bucket policies are reduced to two answers (does the policy refuse requests without TLS, and what minimum TLS version does it set) and the policy text is not kept. Access key ids are not kept, only their status and age.

The last step builds the checklist workbook with `lib/make-workbook.py`. That script reads only the files in the results folder and connects to nothing.

It does record resource names, hostnames, the names of secrets and parameters, IAM user names and your sign-in identity. The results are a map of your environment, so share the zip the way you would share a network diagram.

## What you need

- **AWS CloudShell.** It comes with the AWS CLI and the other tools the scripts use. Each script checks for what it needs when it starts and says so if something is missing.
- **A role that can read configuration.** The AWS managed policy `SecurityAudit` is the closest fit. `ReadOnlyAccess` also works but is broader than needed, because it can read stored data. Anything the role cannot read is logged as an error and skipped.
- **Not the root user.** The scan runs as root, but a read-only role is the safer way to do it.

The scan covers one account per run, across every region enabled for that account. In an organization, run it once in each account.

## Steps

1. Open CloudShell from the AWS console.
2. Choose **Actions**, then **Upload file**, and pick `pq-aws-scan.zip`.
3. Run the scan:

   ```
   unzip pq-aws-scan.zip
   cd pq-aws-scan
   bash scan.sh
   ```

   It shows the account, the sign-in identity and the regions, then asks before it starts.

4. Run the handshake test. The scan prints the exact command as its last line. It looks like this:

   ```
   bash tls-handshake-test.sh pq-aws-scan-results-20261203-170017/endpoints.txt
   ```

   Open `endpoints.txt` first if you want to remove a host or add one the scan could not see.

5. Choose **Actions**, then **Download file**, and enter the path of the zip the script printed. Send that file back.
6. Unzip it on your computer and open `Post-Quantum-Readiness-Checklist.xlsx`. The Findings tab holds what the scan and the handshake test found.
7. Work through `MANUAL-CHECKS.md` for the things a script cannot see, and record the answers in the same workbook.

**Timing.** Expect about 20 minutes in CloudShell for an account with the usual 17 regions. Regions are scanned six at a time, a group takes about seven minutes, and the scan names each group as it starts. Accounts with hundreds of keys, certificates or buckets take longer, because each one is a separate read. To shorten a run, scan only the regions you use, for example `bash scan.sh --regions "us-east-1 us-east-2"`. CloudShell ends a session after about 20 minutes without keyboard or pointer activity, so press a key in the window every few minutes while the scan runs.

## What comes back

| File | What it holds |
|---|---|
| `Post-Quantum-Readiness-Checklist.xlsx` | The readiness checklist as an Excel workbook, with the findings filled in. See below |
| `summary.txt` | Row counts for every check, and every AWS command that was run |
| `errors.log` | Each step that failed, with its region and AWS's message |
| `notes.log` | Services that are not offered or not turned on in a region. Expected, not errors |
| `first-pass-findings.csv` | Settings that are clearly wrong or clearly quantum-vulnerable, ranked High, Medium, Low |
| `inventory/` | One JSON and one CSV file per check, with every region's rows together |
| `detail/` | Load balancer listeners, certificate and key details, database TLS settings, bucket settings, access key ages and similar |
| `endpoints.txt` | The hostnames the scan found |
| `tls-handshake-results.csv` | What each hostname negotiated, from the handshake test |
| `manifest.json` | When it ran, who ran it, which account and regions |

## The checklist workbook

`Post-Quantum-Readiness-Checklist.xlsx` is the Post-Quantum Readiness Checklist. A blank copy sits in this package so you can read it before you run anything. The scan writes a filled copy into the results folder, and the handshake test adds its rows to that copy. Run the handshake test before you start typing in the workbook, because the test rebuilds the copy in the results folder.

It is a standard Excel file. It was checked against the Excel file format and opened in LibreOffice, but not yet in Excel itself, so please say so if Excel reports a problem when it opens.

| Tab | What it holds |
|---|---|
| Checklist | The 55 checks, grouped by the six actions in the NSA advisory, with what to record and the target for each. The columns give the commands for AWS, for Azure and for everything else. Set Done to Yes as you close each one. Row 6 says what the scan filled in |
| Algorithms | NSA's approved lists, and what to flag when you find it |
| Findings | One row per finding from the scan and one per hostname from the handshake test, sorted High, Medium, Low |
| Products | Empty. The make and model list from `MANUAL-CHECKS.md` goes here |
| Mitigation plan | Empty. Systems that cannot be upgraded yet go here |

On the Findings tab, Owner, Target date and the four yes or no columns are left blank for you. Notes names the results file each row came from. `first-pass-findings.csv` holds the same scan rows as plain text.

The scan covers one AWS account. Most checks also have an Azure part and an "everything else" part, so the scan does not set any check to Done.

If the scan says the workbook was not written, the machine has no `python3`. Everything else still comes back, and the workbook can be built later from the results folder:

```
python3 lib/make-workbook.py --results pq-aws-scan-results-20261203-170017
```

The same script reads results from the Azure scan too. To put an AWS run and an Azure run in one workbook, name both folders and say where to write it:

```
python3 lib/make-workbook.py --results pq-aws-scan-results-STAMP --results pq-azure-scan-results-STAMP --out Post-Quantum-Readiness-Checklist.xlsx
```

## How to read the results

**Status words**

| Status | Meaning |
|---|---|
| PQ hybrid on | The endpoint is set to accept a hybrid post-quantum key exchange |
| Quantum-vulnerable | Uses RSA, elliptic curve or Diffie-Hellman, which a large quantum computer would break |
| Quantum-safe (symmetric) | AES-256 style encryption, which is not the concern here |
| Not encrypted | Plain text is accepted |
| Not enforced | Encryption is available but an older or weaker option is still allowed |
| Not enabled | A protective setting is off |
| Unconfirmed | Could not be determined from here |
| Expired or unused | Should be removed |

**The bar the findings use.** NSA's target is ML-KEM-1024 for key exchange and ML-DSA-87 for signatures. Of the hybrid TLS groups, only SecP384r1MLKEM1024 reaches that size. X25519MLKEM768, the one most services offer, is post-quantum but smaller. Until post-quantum options exist, NSA's classical bar is AES-256, SHA-384, P-384 and RSA 3072 or larger. That makes RSA 2048, P-256, Ed25519 and Diffie-Hellman groups 22 to 24 worth flagging even though they are common today.

Those lists are written for National Security Systems. Here they are the bar to aim for. Where an AWS service cannot reach it, record that and track the service.

**On AWS, several fixes are a setting change.** When this package was written, AWS offered post-quantum options for load balancer TLS policies, API Gateway security policies, CloudFront viewer connections (on by default), RDS PostgreSQL 18 and later, Site-to-Site VPN, KMS keys, Private CA and Transfer Family. The findings name the setting where one exists. Check the current AWS documentation before changing production.

**First-pass findings are a starting point.** The rules only cover settings whose meaning is unambiguous. The full review happens when the results come back.

## The post-quantum part of the handshake test

Offering a hybrid group takes OpenSSL 3.5 or later, or a Node.js built with it. The script checks for both and says which one it used. If it finds neither, the post-quantum columns say "not tested" and everything else is still tested.

In that case, copy `tls-handshake-test.sh`, the `lib` folder and `endpoints.txt` to any machine with OpenSSL 3.5 or later and run it there. For a quick check of one site, open it in Edge or Chrome, open the developer tools and look at the Security panel (Privacy and security in newer versions), which names the key exchange group.

Hosts that are only reachable inside your network show as not reachable. Run the test again from inside the network with a list of internal hostnames.

## Optional: let Claude do it

If this package came with `post-quantum-aws-scan.skill`, that file is a skill for Claude built from these same scripts. It is optional, and everything above works without it.

If your organization allows custom skills and you add it, Claude can run the scan from a shell where the AWS CLI is signed in, or walk you through it in CloudShell. It can also read the results with you, sort the errors into what needs a permission and what is a bug in the scan, and test a single hostname for post-quantum TLS.

It runs the same read-only scan described above, limited to the same list of commands, and it asks you to confirm the account before it starts.

## Options

```
bash scan.sh --regions "us-east-1 us-east-2"   scan only these regions
bash scan.sh --skip-s3                         leave out the per-bucket encryption and TLS policy read
bash scan.sh --skip-iam                        leave out the per-user access key ages
bash scan.sh --yes                             do not ask before starting
MAX_ITEMS=2000 bash scan.sh                    read more than 500 items of one kind per region in detail
PARALLEL=3 bash scan.sh                        scan fewer regions at once if AWS throttles
```

## What is in the package

| Path | Purpose |
|---|---|
| `scan.sh` | The read-only scan |
| `tls-handshake-test.sh` | The outside-in TLS test |
| `checks/` | One file per check: a description, the AWS command, and the fields it keeps |
| `lib/findings.jq` | The rules behind `first-pass-findings.csv` |
| `lib/csv.jq`, `lib/pq-probe.js` | CSV conversion and the Node.js key exchange probe |
| `lib/make-workbook.py`, `lib/checklist-template.json` | Builds the checklist workbook. The template is the text of the checklist |
| `Post-Quantum-Readiness-Checklist.xlsx` | A blank copy of the checklist |
| `MANUAL-CHECKS.md` | What to check by hand |
| `post-quantum-aws-scan.skill` | Optional skill for Claude, when included |
