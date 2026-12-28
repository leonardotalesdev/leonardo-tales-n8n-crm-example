# Security and private reporting

This synthetic lab assumes a trusted Linux host, local Docker daemon, archive source and operator account. Review [the launcher](run.sh) and [mount table](README.md#how-the-boundary-works) before use. Run the launcher as your own non-root account. Do not use real data or add credentials. Never grant the containers access to a Docker socket or an existing home directory.

The n8n side can read the demo CRM and proof table. The exercise measures write isolation, approval binding and replay behavior. It provides no confidentiality from that client, no independent authentication of the operator, no defense against a compromised host, and no general guarantee about external CRMs. An UNKNOWN result needs human review. Do not treat it as permission to submit a new write.

## Reporting a concern

Stop the experiment and preserve the local run privately. Contact the maintainer who supplied this candidate through the same verified private channel. There is no dedicated public reporting endpoint for this local candidate. If you lack a private channel, request one without including sensitive details. Keep technical details out of public issues.

Include the candidate version, affected step, expected behavior, observed behavior and a minimal synthetic reproduction. Never attach a working directory, terminal recording, credential, approval code, decision file, profile, raw log or database. Do not send secrets even through a private channel. Only the clean source archive is intended for distribution after authorization.
