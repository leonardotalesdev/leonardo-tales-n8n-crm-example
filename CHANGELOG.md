# Release notes

## P1.7-rc.1 · Unreleased

This local candidate adds bilingual installation and image checks, explicit approval and denial syntax, license and component information, offline input tests, and a reproducible archive tool. The recovery and evidence profiles, Gateway distribution, CLI verifier, launcher, image ID and workflow definitions are unchanged from P1.6.

### Reference results from P1.6

On a single Linux host the operator made eight approvals and one denial. Two offline environments were prepared. Four containers ran in the manual experiment. Twelve direct write attempts and sixteen invalid IPC requests were rejected.

| Profile | n8n executions | Handler entries | CRM rows and matching proofs | Next | Review |
|---|---:|---:|---:|---:|---:|
| Recovery | 3 | 2 | 2 | 1 | 1 |
| Evidence | 7 | 4 | 3 | 3 | 4 |

The first recovery execution ended before routing. The repeat preserved UNKNOWN without another insert. In the extended case the second operation alone owned the proof for the shared target. Two operations across the two profiles remained unresolved. See the [guide](README.md) for the complete expected behavior.

These observations belong to the previous package. The current archive has its own checksum. A new manual run requires fresh IDs, fresh operator decisions and separate review. No test on an unrelated developer's computer, registry provisioning test, live customer integration or public release is claimed.
