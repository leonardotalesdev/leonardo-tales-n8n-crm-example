"""Reproduce this candidate from a pristine verified source directory."""
import gzip
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import re
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = "lt-n8n-crm-p1.7-rc.1.tar.gz"
PREFIX = "lt-n8n-crm-example/"


def checked_files():
    index = ROOT / "SHA256SUMS"
    if index.is_symlink() or not index.is_file() or index.stat().st_nlink != 1:
        raise ValueError("Expected a regular source manifest")
    allowed = {"SHA256SUMS"}
    for line in index.read_text(encoding="utf-8").splitlines():
        digest, name = line.split("  ", 1)
        if not re.fullmatch("[0-9a-f]{64}", digest) or name in allowed:
            raise ValueError("Invalid source manifest")
        allowed.add(name)
    parents = {p.as_posix() for name in allowed for p in Path(name).parents if p != Path(".")}
    files = {}
    directories = set()
    for path in ROOT.rglob("*"):
        name = path.relative_to(ROOT).as_posix()
        if path.is_symlink() or not re.fullmatch(r"[-a-zA-Z0-9_./]+", name):
            raise ValueError("Unexpected path in source tree")
        if name.split("/")[0] in {"runs", ".git"} or name not in allowed | parents:
            raise ValueError("Expected a fresh source tree without extra paths")
        if path.is_dir():
            directories.add(name)
            continue
        if not path.is_file() or path.stat().st_nlink != 1:
            raise ValueError("Expected private regular files")
        files[name] = path.read_bytes()

    if directories != parents or set(files) != allowed:
        raise ValueError("Use an unused extraction with no extra directories")
    expected = "".join(
        f"{sha256(files[n]).hexdigest()}  {n}\n"
        for n in sorted(files) if n != "SHA256SUMS"
    ).encode()
    if files.get("SHA256SUMS") != expected:
        raise ValueError("Unexpected, missing or modified files")
    return files


def archive_bytes(files):
    buffer = BytesIO()
    with gzip.GzipFile(filename="", fileobj=buffer, mode="wb", mtime=0, compresslevel=9) as compressed:
        with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for name in sorted(files):
                data = files[name]
                entry = tarfile.TarInfo(PREFIX + name)
                entry.size = len(data)
                entry.mode = 0o600
                entry.mtime = entry.uid = entry.gid = 0
                entry.uname = entry.gname = ""
                archive.addfile(entry, BytesIO(data))
    return buffer.getvalue()


def main():
    if len(sys.argv) != 2:
        sys.exit("Usage: python3 -I -S -B tools/repack.py NEW_OUTPUT_DIRECTORY")
    output = Path(sys.argv[1]).resolve()
    if output.is_relative_to(ROOT):
        sys.exit("Output must be outside the source tree")
    files = checked_files()
    payload = archive_bytes(files)
    line = f"{sha256(payload).hexdigest()}  {ARCHIVE}\n"
    output.mkdir(mode=0o700)
    for name, data in [(ARCHIVE, payload), (ARCHIVE + ".sha256", line.encode())]:
        with (output / name).open("xb") as f:
            f.write(data)
    print(line, end="")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError) as error:
        sys.exit(f"Stopped. {error}")
