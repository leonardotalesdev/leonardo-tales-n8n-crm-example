# Contributing to the example

Start from a verified source archive. Follow [the English guide](README.md) or [the Turkish guide](KULLANIM.md) and keep your working copy separate from recordings and prior runs. Use synthetic inputs only. Describe the smallest change, expected behavior, tests performed and any untested conditions. Send security concerns through [private reporting](SECURITY.md).

## Reproduce the unchanged archive

Run inside a pristine extraction **before** preparing any run. Use a new sibling directory. The tool needs only the Python standard library. It refuses changed files, extra paths, used trees and existing output directories.

```bash
python3 -I -S -B tools/repack.py ../reproduced &&
  (cd ../reproduced && sha256sum -c lt-n8n-crm-p1.7-rc.1.tar.gz.sha256)
```

Compare the printed digest with the independently trusted value. The tool fixes member order, owner, modes, timestamps and compression settings. Byte equality is checked using CPython 3.12.3 and zlib 1.3 on the reference Linux host. A different compression library can change compressed bytes. A fresh digest alone cannot establish source authenticity.

## Propose changes

Keep the two guides in sync. Avoid edits to the bundled Gateway and avoid weakening runtime checks. For an intentional source change, review the exact file list and changes before creating a new manifest in a separate candidate. The reproduction command deliberately cannot bless changed content. Include the results of the offline package tests and cancellation tests. Report real Docker results separately from simulated inputs. Never include a runs directory, image, local evidence or credentials in a change.
