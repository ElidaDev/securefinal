# Secret Scanner

A Python command-line tool that identifies possible hardcoded secrets in local source code and configuration files. It requires Python 3.8 or newer and uses only the standard library.

## Usage

Open a terminal in the project folder.

```bash
python scanner.py --help
python scanner.py examples/demo.txt --show-secrets
python scanner.py examples --show-secrets
python scanner.py examples/clean.txt
```

On systems where Python is named `python3`, use that command instead.

The tool accepts one file or a directory. A directory is scanned recursively, excluding common dependency and Git metadata directories. Files are scanned as UTF-8 text; binary and non-UTF-8 files are skipped.

Each finding displays the filename, line number, secret category and matched value. By default, actual secret values are redacted because reports may themselves expose credentials. The `--show-secrets` option displays exact matches for a private review or this demonstration using fictional data. The private-key rule reports only the header.

## Detection logic

The application uses `argparse` to read the command-line arguments, `os.walk` to locate files, `re` to match patterns line by line, and `logging` to report scan activity, skipped files and errors. Specific token patterns are checked first to avoid duplicate overlapping generic findings.

| Pattern | Detection logic |
| --- | --- |
| Google API key | Starts with AIza, followed by 35 token characters |
| GitHub classic personal access token | Starts with ghp_, followed by 36 alphanumeric characters |
| GitLab personal access token | Starts with glpat-, followed by 20 token characters |
| JSON Web Token (JWT) | Three dot-separated token segments; first two begin with ey |
| Private key | Recognizes a PEM private-key opening header |
| Password | Looks for password, passwd or pwd assignments |
| Generic API key | Looks for api_key or similar assignments |
| Generic token | Looks for token, access_token or auth_token assignments |

The first five patterns are adapted from [regextokens](https://github.com/odomojuli/regextokens), the assignment's reference (MIT licensed). The remaining three are generic assignment patterns.

## Exit codes

- 0: No potential secrets found.
- 1: One or more potential secrets found.
- 2: Invalid path or a file/directory access error.

## Limitations

Regular expressions identify possible secrets based on their format, not whether they are active or valid. False positives and missed secrets are possible, including secrets split across multiple lines. Only scan files you are authorized to inspect. Never publish actual secrets or reports containing them.

The files in `examples/` contain fictional data for testing, not working credentials.
