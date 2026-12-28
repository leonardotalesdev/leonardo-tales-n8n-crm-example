# Component inventory and license scope

The original example code, tests, packaging tools and documentation use the [Apache License, Version 2.0](LICENSE). The included Gateway distribution keeps its own license files. This candidate contains two byte-identical copies so each trusted role can load its own files without an installation step.

| Component | Origin and pin | Included material |
|---|---|---|
| LT n8n CRM example | P1.7-rc.1, local review version | Source, synthetic fixtures, guides and offline checks |
| @leonardo-tales/action-gateway | 0.3.0-rc.1, Apache-2.0, [package metadata](recovery/trusted/source/app/gateway/package.json) | [Recovery license](recovery/trusted/source/app/gateway/LICENSE), [recovery license text](recovery/trusted/source/app/gateway/LICENSES/Apache-2.0.txt), [evidence license](evidence/trusted/source/app/gateway/LICENSE), [evidence license text](evidence/trusted/source/app/gateway/LICENSES/Apache-2.0.txt) |
| n8n runtime | docker.io/n8nio/n8n:3.4.4, Node 26.13.0 in the reference image | External prerequisite, no image, layers or runtime binaries bundled |
| Linux host | Bash, GNU coreutils, tar, gzip, Python 3.11+ with SQLite. Docker Engine, CLI and sudo for manual runs | Supplied separately |

The [internal checksums](SHA256SUMS) cover both copies, including their compiled JavaScript, type declarations, examples and documentation. The measured Gateway package.json digest is `5922c143f43ac34e8fb46527a56b08447fee7f355f86314ec1b28369c9f8026d`. The [runtime pin](recovery/client/pin.json) records the target image ID and n8n file hashes. No registry digest or upstream release signature is asserted.

The example license covers no rights to the external image, its software or third-party marks. Obtain those components separately under their own applicable terms. The Gateway's nested README describes that component's development workflow. Use the [top-level guide](README.md) for this example.
