# Preventing Duplicate CRM Records After an Uncertain n8n Execution

[Türkçe kullanım](KULLANIM.md) · [Read the Docker commands](run.sh) · [Offline checks](tests/test_lab.py)

A CRM insert commits. The bridge dies before n8n receives a response. Should the workflow submit the request again? In this lab you authorize two synthetic requests, watch the first response disappear and verify that repeating its operation key leaves the CRM unchanged.

## What this pre-release tests

**We have not yet verified that an independent developer can install this example without help using only these instructions.** The goal of P1.7-rc.1 is to make that first external trial possible. The two reference experiments ran on one Linux host with the required image already available. If a step blocks you, report the step and a sanitized description. Keep security concerns private as described in [SECURITY.md](SECURITY.md).

Hakan Demirci / Leonardo Tales Dev · [Apache-2.0](LICENSE) · [Third-party notices](THIRD_PARTY.md)

## Start from the source archive

Use only synthetic data. For installation or reproduction, use the two named release assets for `p1.7-rc.1`. The tag identifies the accepted source. This page on `main` includes later documentation. Never rebuild the release from `main` or use an automatic source download in place of the named archive. The [bundled changelog](CHANGELOG.md) records the earlier baseline. Read the [current security policy](SECURITY.md) before use.

Compare the full tagged source commit and archive SHA-256 in the release notes with a record from the maintainer obtained through a trusted channel outside GitHub. A matching checksum alone cannot establish who supplied the file. Once you have both files and a trusted digest, the first step needs neither Docker nor network access.

Use a local Linux account with nonzero UID and primary GID, Bash, GNU coreutils, GNU tar, gzip, Python 3.11+ with SQLite `deserialize`, mounted `/proc` and writable `/tmp`. Use a physical, writable directory that you own. Avoid inherited group IDs or setgid on the parent. Run directories must be owned by your UID and primary GID with mode `0700`. Spaces are fine. Avoid commas, double quotes, colons, backslashes and line breaks.

### 1. Check and unpack

Start in a fresh directory containing **lt-n8n-crm-p1.7-rc.1.tar.gz** and **lt-n8n-crm-p1.7-rc.1.tar.gz.sha256**. At the prompt paste the 64 lowercase hex characters obtained independently from a trusted maintainer. A checksum supplied next to the archive alone cannot authenticate its origin. Stop if you cannot establish trust. A previous extraction, mismatched digest or failed check stops this block.

```bash
(
  set -euo pipefail
  umask 077
  archive=lt-n8n-crm-p1.7-rc.1.tar.gz
  read -r -p 'SHA-256 > ' expected
  [[ "$expected" =~ ^[0-9a-f]{64}$ ]] || { echo 'Invalid SHA-256' >&2; exit 1; }
  [[ "$(cat -- "$archive.sha256")" == "$expected  $archive" ]] || { echo 'Checksum mismatch' >&2; exit 1; }
  printf '%s  %s\n' "$expected" "$archive" | sha256sum -c -
  mkdir -m 700 lt-n8n-crm-example
  tar --no-same-owner --no-same-permissions -xzf "$archive"
  cd lt-n8n-crm-example
  sha256sum -c --quiet SHA256SUMS
  python3 -I -S -B lab.py check
  python3 -I -S -B tests/test_lab.py
  python3 -I -S -B tests/test_cancel.py
  cat run.sh
  echo OFFLINE_OK
)
```

Wait for `OFFLINE_OK` after 10 package tests and 8 input tests. If it fails, keep the affected directory and start in a new one after investigating. On success, enter the example once in the same Bash terminal. Stay there for all remaining commands. If you already have a verified source tree, start inside its root and run the checks from `sha256sum -c --quiet SHA256SUMS` through `cat run.sh`.

```bash
cd lt-n8n-crm-example
```

### 2. Confirm the local image

Use a local Docker Engine with standard bind mounts, `/usr/bin/docker`, `/usr/bin/sudo`, `/run/docker.sock` and permission for the displayed commands. The host and operator account are trusted. Network filesystems, remapped IDs, rootless Docker, Docker Desktop and non-Linux hosts are untested.

Ask the operator of a trusted image store to provision `docker.io/n8nio/n8n:3.4.4` on that Engine using an approved source or an authenticated offline transfer. The archive excludes the image. Its tag alone is insufficient. The following **local image ID** was measured on the reference host. No registry manifest digest is supplied. Do not substitute this ID for a registry digest. If the exact image is unavailable, stop after the offline checks. Never loosen the pin.

The optional operator check below uses sudo once for a local image lookup and prints only the ID on success. It does not start a container. `lab.py check` and `preflight` check local files only. Require `IMAGE_OK` here or equivalent confirmation from your operator before continuing.

```bash
(
  set -euo pipefail
  umask 077
  image=sha256:239af82b5092901ccf086942e1312a535faf6e329053ba653dad310eba119d19
  cfg=$(mktemp -d /tmp/lt-image-check.XXXXXXXX)
  trap 'rmdir -- "$cfg"' EXIT
  actual=$(/usr/bin/sudo -k -- /usr/bin/docker --host=unix:///run/docker.sock \
    --config="$cfg" image inspect --format '{{.Id}}' "$image")
  [[ "$actual" == "$image" ]]
  printf 'IMAGE_OK %s\n' "$actual"
)
```

The image supplies Node 26.13.0 and n8n 3.4.4. The example includes Action Gateway 0.3.0-rc.1. The launcher never pulls, builds or installs. Host Node, npm, a running n8n server and external accounts are unnecessary.

### 3. Run the short recovery example

Use an interactive terminal. Keep this terminal open. Run the following block only after reviewing [run.sh](run.sh). The script runs as your normal user. Only the two Docker launches and two filtered container inspections use sudo. Each launch needs the same pinned image. Password prompts appear in your terminal.

```bash
(
  set -eu
  run=$(python3 -I -S -B lab.py prepare recovery)
  echo "$run"
  python3 -I -S -B lab.py preflight "$run"
  bash run.sh "$run"
)
```

Read each full card. For both profiles enter the complete phrase shown on that card, either `ONAY <code>` to approve or `RET <code>` to deny. Use one space followed by the exact eight characters, without angle brackets or extra spaces. A blank line, `IPTAL`, three mismatches or a timeout stops the run. Only approve if you agree with the request. Recovery needs two separate approvals for pilot-301 and pilot-302. A rejection here stops before any CRM insert. Decision and audit files can still be created. Each request expires 300 seconds after creation, including startup time.

| Execution | What to look for | CRM rows after the step |
|---|---|---:|
| 1 · pilot-301 | Expected error. SQLite commits the inquiry and proof together. The bridge loses its reply after the commit. | 1 |
| 2 · pilot-301 | Same key and input. The Gateway returns UNKNOWN with replay enabled. No new handler or write. Only review runs. | 1 |
| 3 · pilot-302 | A separate operation succeeds. Only this path reaches next. | 2 |

The first n8n CLI error is intentional and can be visible only in the run log. The driver starts a separate execution for the retry. Automatic retries are disabled. The outer command should succeed. Expected totals are **two proofs, two handler calls, two commits, one held unit, one settled unit, one review and one next**. There is no automatic reconciliation. To see the read-only operator result, examine `gateway/evidence/operator.html` inside the run.

### 4. Exercise the five additional cases

Prepare a new run in the same clean example tree. This takes at least five minutes because the approval lifetime is measured in real time. Only use the planned choices when you agree with the displayed synthetic data.

```bash
(
  set -eu
  run=$(python3 -I -S -B lab.py prepare evidence)
  echo "$run"
  python3 -I -S -B lab.py preflight "$run"
  bash run.sh "$run"
)
```

| Card order | Planned choice | Expected result |
|---|---|---|
| T11 | ONAY | First approval, last execution. The original request expires while the task is still valid. BLOCKED. |
| T02 | RET | Deny using the full coded phrase. Neither submission inserts a CRM row. |
| T05 | ONAY | Approve quantity 1 only. The later change to 9 gives CONFLICT. |
| T09-A | ONAY | The handler is interrupted before writing. Replay remains UNKNOWN. |
| T09-B | ONAY | Same four target values, including the input ID p14-t09a. Only B owns the proof. |
| T10-A | ONAY | Delivery inquiry for the shared synthetic customer. |
| T10-B | ONAY | A separate training inquiry for that customer. |

The T02 replay, initial T09-A interruption and both T10 replays occur inside the trusted process, outside the seven n8n executions. Seven n8n executions yield **three rows, three proofs, four handler entries, three commits, three next and four review**. One unit remains held for T09-A. The local approvals for T05 and T11 cannot authorize the changed or expired operation. An off-plan choice stops this suite. Completed effects remain.

## Verify an existing run

The launch script checks the result automatically. To repeat just the read-only review, use the ID printed earlier. The following prompt takes the literal ID, with no path prefix.

```bash
read -r -p 'Run ID: ' run
python3 -I -S -B lab.py verify "$run"
```

Check the run ID, counts above and the matching status, `RECOVERY_CHECKS_OK_PENDING_HUMAN_ATTESTATION_AND_REVIEW` or `EVIDENCE_CHECKS_OK_PENDING_HUMAN_ATTESTATION_AND_REVIEW`. Verification checks the two closure hashes, observed runtime, exact workflow definitions, CLI results, native state and audit chain, transaction trace, terminal decisions and physical database. The SQLite file is read into memory after checking for sidecars and visible writers. The verifier never opens the n8n profile. Human review still requires the operator's own account of the decisions.

## How the boundary works

The generated workflow sends the request ID to a local relay. The relay forwards it over a Unix socket to the trusted process. The n8n IF node requires the expected ID, EXECUTED, confirmation and matching evidence ID. A successful n8n execution can therefore end in review.

| Host path under `runs/<id>/` | Container | Access |
|---|---|---|
| trusted | Gateway /lab | read-only code |
| gateway | Gateway /trusted | CRM, state and evidence, writable |
| operator | Gateway /operator | read-only human decisions |
| ipc | Gateway /ipc | socket and release markers, writable |
| client | n8n /client-code | read-only code |
| n8n | n8n /client | private working area and evidence, writable |
| ipc | n8n /ipc | read-only directory, local socket calls allowed |
| gateway/data/pilot-crm.sqlite | n8n /trusted/data/pilot-crm.sqlite | one read-only file |

Both roles use separate network namespaces, read-only roots, temporary /tmp, the caller's UID and GID, no capabilities and no new privileges. No host ports, Docker socket, home directory or previous run are mounted. The CRM and proof table are readable. This lab tests write boundaries with synthetic data.

Start reading [the recovery workflow](recovery/client/workflow.mjs), [the transaction and proof check](recovery/trusted/source/app/bridge.mjs), [the extended fixtures](evidence/trusted/cases.json) and [the offline verifier](lab.py). Each profile includes the same Gateway package with its [license](recovery/trusted/source/app/gateway/LICENSE) and bundled notices. The original example code and documentation use [Apache-2.0](LICENSE). See [components and license scope](THIRD_PARTY.md), [contribution guide](CONTRIBUTING.md) and [release notes](CHANGELOG.md).

## Troubleshooting and repeatability

- A changed file, mismatched image, missing local dependency or incomplete run stops the checks. Restore a fresh package or arrange the pinned prerequisites independently. Keep the image pin and security flags intact.
- If a choice expires, the command stops or a terminal is closed, preserve that ID. Detached containers have bounded waits. Do not resume the same ID. Repeat the preparation block to get an isolated run with a fresh database, profile, decisions and keys scoped to that run.
- Look under `runs/<id>/` for `gateway.json`, `n8n.json`, `operator/submitted/`, `gateway/evidence/{boundary.json,measure.jsonl,finished.json}`, `gateway/data/` and `n8n/evidence/{client.json,ack.json}`. Check for `stopped.json` or `failed.json` on failure. Keep profiles, raw logs and secrets private. Share the clean source archive only.
- The machine output reports the experiment checks. It cannot prove a person's identity, protect against a malicious host, or guarantee production delivery semantics.
- Close other SQLite viewers before verification. A visible open handle or sidecar can prevent review. Preserve the run if verification fails. The early empty-target message precedes the actual n8n probes. Check the final counts of 4 and 8 direct denials and 7 and 9 rejected IPC calls, respectively.
- A Python task runner warning occurred in the reference image. These workflows use Manual Trigger, HTTP Request and IF nodes only. Host Python remains required for the lab tools. Investigate other errors separately.
