# Post-quantum readiness scan for Azure

On December 2, 2026 the NSA advised organizations to start moving to post-quantum cryptography now. Its first action is an inventory of where cryptography is used. This package does that inventory for Azure. It reads the settings that show where TLS, certificates, keys and VPN tunnels are in use and how they are configured, then tests your public hostnames from the outside.

It takes about ten minutes of your time. The output is one zip file to send back to the person who gave you this package. Inside it is `Post-Quantum-Readiness-Checklist.xlsx`, the readiness checklist with everything the scan found already on its Findings tab.

## Read this first

This package was tested against a simulated Azure CLI and local test servers, not against a live tenant. The 60 inventory queries passed a Kusto syntax check, but none has run against real Azure data yet. Expect a few steps to fail on the first real run. A failed step is written to `errors.log` and the scan carries on, so please send the zip back even if errors are listed. They show what to fix.

## What it does and does not do

It only reads. Every Azure call goes through one function in `scan.sh` that refuses any command not on this list:

| Command | What it reads |
|---|---|
| `az account show`, `az account list`, `az version`, `az extension show` | Who is signed in, which subscriptions, tool versions |
| `az graph query` | Resource settings, through Azure Resource Graph (the 60 queries in `queries/`) |
| `az keyvault key list`, `key show`, `key rotation-policy show` | Key names, type, size and rotation. Public half only |
| `az keyvault certificate list`, `certificate show` | Certificate key type, size, issuer, expiry. Public certificate only |
| `az keyvault secret list` | Secret names and dates |
| `az webapp config show` | Minimum TLS version, FTP state and runtime of each web app |
| `az postgres flexible-server parameter list`, `az mysql flexible-server parameter list` | The TLS and password settings of each server |
| `az network dns dnssec-config show` | Whether a public DNS zone is signed |
| `az monitor diagnostic-settings list` | Whether logs are collected for key vaults and gateways |
| `az ad app list`, `az ad sp list` | Which credentials app registrations and SAML applications hold, and when they expire |

It never reads a secret value, a private key, a storage account key, an app setting or a connection string. There is no command in the script that can.

The last step builds the checklist workbook with `lib/make-workbook.py`. That script reads only the files in the results folder and connects to nothing.

It does record resource names, hostnames, the names of Key Vault secrets and your sign-in name. The results are a map of your environment, so share the zip the way you would share a network diagram.

## What you need

- **Azure Cloud Shell in Bash mode.** It comes with the Azure CLI and the other tools the scripts use. Each script checks for what it needs when it starts and says so if something is missing.
- **Reader** on the subscriptions to scan, or on the management group above them.
- **Key Vault Reader** on vaults that use Azure role-based access. For vaults on access policies you need list and get on keys and certificates, and list on secrets. Vaults you cannot read, or that block Cloud Shell with a firewall, are logged as errors and skipped.
- **Security Reader** if you want the Defender for Cloud recommendations included.
- Permission to read app registrations in Entra. Most member accounts have it.

The scan covers one tenant per run. If you have more than one, run it once in each.

## Steps

1. Open Cloud Shell from the Azure portal and choose **Bash**.
2. Choose **Manage files**, then **Upload**, and pick `pq-azure-scan.zip`.
3. Run the scan:

   ```
   unzip pq-azure-scan.zip
   cd pq-azure-scan
   bash scan.sh
   ```

   It shows the account, tenant and subscription count, then asks before it starts.

4. Run the handshake test. The scan prints the exact command as its last line. It looks like this:

   ```
   bash tls-handshake-test.sh pq-azure-scan-results-20261203-170017/endpoints.txt
   ```

   Open `endpoints.txt` first if you want to remove a host or add one the scan could not see.

5. Choose **Manage files**, then **Download**, and enter the path of the zip the script printed. Send that file back.
6. Unzip it on your computer and open `Post-Quantum-Readiness-Checklist.xlsx`. The Findings tab holds what the scan and the handshake test found.
7. Work through `MANUAL-CHECKS.md` for the things a script cannot see, and record the answers in the same workbook.

**Timing.** Expect roughly five minutes, plus a few seconds for every key, certificate and web app. Cloud Shell closes sessions it thinks are idle after about 20 minutes, so on a long run press a key in the window now and then. Download the zip before you close the window, because a Cloud Shell session without mounted storage does not keep files.

## What comes back

| File | What it holds |
|---|---|
| `Post-Quantum-Readiness-Checklist.xlsx` | The readiness checklist as an Excel workbook, with the findings filled in. See below |
| `summary.txt` | Row counts for every check, and every Azure command that was run |
| `errors.log` | Each step that failed, with Azure's message |
| `first-pass-findings.csv` | Settings that are clearly wrong or clearly quantum-vulnerable, ranked High, Medium, Low |
| `graph/` | One JSON and one CSV file per inventory query |
| `detail/` | Key Vault keys, certificates and secret names, web app settings, database settings, DNS signing, log collection, Entra applications |
| `endpoints.txt` | The hostnames the scan found |
| `tls-handshake-results.csv` | What each hostname negotiated, from the handshake test |
| `manifest.json` | When it ran, who ran it, which tenant and subscriptions |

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

The scan covers Azure. Most checks also have an AWS part and an "everything else" part, so the scan does not set any check to Done.

If the scan says the workbook was not written, the machine has no `python3`. Everything else still comes back, and the workbook can be built later from the results folder:

```
python3 lib/make-workbook.py --results pq-azure-scan-results-20261203-170017
```

The same script reads results from the AWS scan too. To put an Azure run and an AWS run in one workbook, name both folders and say where to write it:

```
python3 lib/make-workbook.py --results pq-azure-scan-results-STAMP --results pq-aws-scan-results-STAMP --out Post-Quantum-Readiness-Checklist.xlsx
```

## How to read the results

**Status words**

| Status | Meaning |
|---|---|
| PQ hybrid on | The endpoint accepted a hybrid post-quantum key exchange |
| Quantum-vulnerable | Uses RSA, elliptic curve or Diffie-Hellman, which a large quantum computer would break |
| Quantum-safe (symmetric) | AES-256 style encryption, which is not the concern here |
| Not encrypted | Plain text is accepted |
| Not enforced | Encryption is available but an older or weaker option is still allowed |
| Not enabled | A protective setting is off |
| Unconfirmed | Could not be determined from here |
| Expired or unused | Should be removed |

**The bar the findings use.** NSA's target is ML-KEM-1024 for key exchange and ML-DSA-87 for signatures. Of the hybrid TLS groups, only SecP384r1MLKEM1024 reaches that size. X25519MLKEM768, the one most services offer, is post-quantum but smaller. Until post-quantum options exist, NSA's classical bar is AES-256, SHA-384, P-384 and RSA 3072 or larger. That makes RSA 2048, P-256, Ed25519 and Diffie-Hellman groups 22 to 24 worth flagging even though they are common today.

Those lists are written for National Security Systems. Here they are the bar to aim for. Where an Azure service cannot reach it, record that and track the service.

**First-pass findings are a starting point.** The rules only cover settings whose meaning is unambiguous. The full review happens when the results come back.

## The post-quantum part of the handshake test

Offering a hybrid group takes OpenSSL 3.5 or later, or a Node.js built with it. The script checks for both and says which one it used. If it finds neither, the post-quantum columns say "not tested" and everything else is still tested.

In that case, copy `tls-handshake-test.sh`, the `lib` folder and `endpoints.txt` to any machine with OpenSSL 3.5 or later and run it there. For a quick check of one site, open it in Edge or Chrome, open the developer tools and look at the Security panel (Privacy and security in newer versions), which names the key exchange group.

Hosts that are only reachable inside your network show as not reachable. Run the test again from inside the network with a list of internal hostnames.

## Optional: let Claude or Codex do it

If this package came with `post-quantum-azure-scan.skill`, that file is a skill built from these same scripts. It follows the open Agent Skills format, so Claude and OpenAI Codex can both use it. It is optional, and everything above works without it.

With the skill, the agent can run the scan from a shell where the Azure CLI is signed in, or walk you through it in Cloud Shell. When the scan is done it gives you the filled checklist workbook. It can also read the results with you, sort the errors into what needs a role and what is a bug in the scan, and test a single hostname for post-quantum TLS.

It runs the same read-only scan described above, limited to the same list of commands, and it asks you to confirm the tenant before it starts.

**Claude.** Add `post-quantum-azure-scan.skill` as a custom skill, if your organization allows custom skills.

**Codex.** The file is a zip. Unpack it into your skills folder:

```
mkdir -p ~/.agents/skills
unzip post-quantum-azure-scan.skill -d ~/.agents/skills
```

Then call it with `$post-quantum-azure-scan`, or ask Codex to scan Azure for post-quantum readiness. If it is not listed under `/skills`, restart Codex. Older Codex versions read `~/.codex/skills` instead. Codex runs commands in a sandbox with the network off, so it will ask you to approve the scan commands, which need the network and the Azure CLI's sign-in.

**Without installing anything.** Start Codex, or another agent that reads `AGENTS.md`, in this folder. `AGENTS.md` gives it the same rules and the steps.

The skill has been checked against Codex's published rules for skills but not yet loaded in Codex itself. If Codex reports a problem with it at start-up, please pass the message on.

## Options

```
bash scan.sh --skip-entra              leave out the Entra application lists
bash scan.sh --skip-keyvault           leave out the per-vault key and certificate details
bash scan.sh --subscriptions "id1 id2" scan only these subscriptions
bash scan.sh --yes                     do not ask before starting
MAX_PER_VAULT=500 bash scan.sh         read more than 200 keys or certificates per vault
```

## What is in the package

| Path | Purpose |
|---|---|
| `scan.sh` | The read-only scan |
| `tls-handshake-test.sh` | The outside-in TLS test |
| `queries/` | The 60 Resource Graph queries, one per file, each with a one-line description |
| `lib/findings.jq` | The rules behind `first-pass-findings.csv` |
| `lib/csv.jq`, `lib/pq-probe.js` | CSV conversion and the Node.js key exchange probe |
| `lib/make-workbook.py`, `lib/checklist-template.json` | Builds the checklist workbook. The template is the text of the checklist |
| `Post-Quantum-Readiness-Checklist.xlsx` | A blank copy of the checklist |
| `MANUAL-CHECKS.md` | What to check by hand |
| `AGENTS.md` | The rules and steps for an AI agent started in this folder |
| `post-quantum-azure-scan.skill` | Optional skill for Claude or Codex, when included |
