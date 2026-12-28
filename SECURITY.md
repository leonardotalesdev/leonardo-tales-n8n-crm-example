# Security and private reporting

This synthetic lab assumes a trusted Linux host, local Docker daemon, archive source and operator account. Review [the launcher](run.sh) and [mount table](README.md#how-the-boundary-works) before use. Run the launcher as your own non-root account. Do not use real data or add credentials. Never grant the containers access to a Docker socket or an existing home directory.

The n8n side can read the demo CRM and proof table. The exercise measures write isolation, approval binding and replay behavior. It provides no confidentiality from that client, no independent authentication of the operator, no defense against a compromised host, and no general guarantee about external CRMs. An UNKNOWN result needs human review. Do not treat it as permission to submit a new write.

## Reporting a concern about P1.7-rc.1

Stop the experiment and keep the run private. This policy covers the P1.7-rc.1 example and its documentation. It updates the reporting instructions bundled in the original archive.

1. Open the `leonardotalesdev/leonardo-tales-n8n-crm-example` repository on GitHub. Under **Security and quality**, look for **Report a vulnerability** in the advisories area. Use the private form when available. [GitHub’s reporting guide](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately) describes the process.
2. If that option is missing, contact a maintainer through a previously verified private channel. If you have none, ask only how to reach a maintainer privately. Withhold all details until you have a verified route. Never describe a vulnerability in a public issue, discussion or pull request.
3. Include the version, affected step, expected and observed behavior, potential impact and a minimal synthetic reproduction. Never attach a working directory, terminal recording, credential, approval code, decision file, profile, raw log or database. Keep secrets out of private reports too.
