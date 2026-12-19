import argparse
import logging
import os
from pathlib import Path
import re


# Provider-specific patterns adapted from odomojuli/regextokens.
PATTERNS = {
    "Google API key": r"\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])",
    "GitHub token": r"\bghp_[0-9A-Za-z]{36}\b",
    "GitLab token": r"\bglpat-[0-9A-Za-z_-]{20}(?![0-9A-Za-z_-])",
    "JWT": r"\bey[A-Za-z0-9_-]{10,}\.ey[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
    "Private key": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----",

    # Generic patterns for quoted or unquoted hardcoded credentials.
    "Password": r"""(?i)\b(?:password|passwd|pwd)\b["']?\s*[:=]\s*(?:"([^"\n]+)"|'([^'\n]+)'|([^\s,;'"(){}\[\]]+))""",
    "API key": r"""(?i)\bapi[_-]?key\b["']?\s*[:=]\s*(?:"([^"\n]+)"|'([^'\n]+)'|([^\s,;'"(){}\[\]]+))""",
    "Token": r"""(?i)\b(?:access[_-]?token|auth[_-]?token|token)\b["']?\s*[:=]\s*(?:"([^"\n]+)"|'([^'\n]+)'|([^\s,;'"(){}\[\]]+))"""
}

PATTERNS = {name: re.compile(pattern) for name, pattern in PATTERNS.items()}
SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules"}


def scan_file(path):
    findings = []

    with path.open("rb") as file:
        if b"\x00" in file.read(4096):
            logging.info("Skipping binary file: %s", path)
            return findings

    try:
        with path.open("r", encoding="utf-8-sig") as file:
            for line_number, line in enumerate(file, start=1):
                matches = []

                for name, pattern in PATTERNS.items():
                    for match in pattern.finditer(line):
                        # Generic patterns capture only the assigned value.
                        if match.lastindex:
                            value = match.group(match.lastindex)
                            start, end = match.span(match.lastindex)

                            # Avoid common variable references, not literal secrets.
                            if value.startswith(("$", "os.environ", "os.getenv", "None")):
                                continue
                        else:
                            value = match.group()
                            start, end = match.span()

                        # Prefer specific matches over overlapping generic matches.
                        if any(start < finish and end > begin
                               for begin, finish in matches):
                            continue

                        matches.append((start, end))
                        findings.append((path, line_number, name, value))

    except UnicodeDecodeError:
        logging.info("Skipping non-UTF-8 file: %s", path)
        return []

    return findings


def get_files(path, on_error):
    if path.is_file():
        yield path
    else:
        for root, dirs, files in os.walk(path, onerror=on_error):
            dirs[:] = sorted(d for d in dirs
                             if d not in SKIP_DIRS
                             and not (Path(root) / d).is_symlink())

            for name in sorted(files):
                file = Path(root) / name
                if not file.is_symlink() and file.is_file():
                    yield file


def main():
    parser = argparse.ArgumentParser(
        description="Scan local files for possible hardcoded secrets."
    )
    parser.add_argument("path", type=Path, help="File or directory to scan")
    parser.add_argument("--show-secrets", action="store_true",
                        help="Display full matched strings (use only in private)")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

    if not args.path.is_file() and not args.path.is_dir():
        parser.error("Path does not exist or is not a regular file/directory.")

    errors = []

    def report_error(error):
        errors.append(error)
        logging.error("%s", error)

    logging.info("Scanning: %s", args.path)

    total = 0
    files = 0

    for path in get_files(args.path, report_error):
        files += 1
        try:
            for filename, line, name, value in scan_file(path):
                total += 1
                displayed = value if args.show_secrets else "[REDACTED]"
                if name == "Private key":
                    displayed = value  # Header only; not the private key body.
                print(f"{filename}:{line} | {name} | {displayed!r}")
        except OSError as error:
            report_error(error)

    print(f"\nScan complete: {files} file(s) checked, {total} finding(s).")

    if errors:
        return 2
    return 1 if total else 0


if __name__ == "__main__":
    raise SystemExit(main())
