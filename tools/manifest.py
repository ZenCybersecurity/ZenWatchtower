"""Check the tracked working tree or refresh SHA256SUMS after staging edits."""

import argparse
import hashlib
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "SHA256SUMS"


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="replace SHA256SUMS")
    args = parser.parse_args()
    paths = sorted(set(git("ls-files", "-z").decode("utf-8").split("\0")) - {"", "SHA256SUMS"})
    if not paths or "README.md" not in paths:
        sys.exit("Run from a complete ZenWatchtower checkout.")
    if args.write and git("diff", "--name-only", "--", ".", ":(exclude)SHA256SUMS"):
        sys.exit("Stage reviewed edits and deletions before updating the manifest.")
    lines = []
    for name in paths:
        path = ROOT / name
        if path.is_symlink() or not path.is_file() or any(c in name for c in "\r\n\\"):
            sys.exit(f"Missing file or unsupported path: {name!r}")
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        lines.append(f"{digest}  {name}\n")
    expected = "".join(lines).encode()
    if args.write:
        MANIFEST.write_bytes(expected)
        print(f"Wrote {len(paths)} checksums. Review and stage SHA256SUMS.")
    elif not MANIFEST.is_file() or MANIFEST.read_bytes() != expected:
        sys.exit("Checksum or tracked file list mismatch. Review the working tree.")
    else:
        print(f"Verified {len(paths)} tracked files against SHA256SUMS.")


if __name__ == "__main__":
    main()
