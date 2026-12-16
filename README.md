# nginx-failed-login-parser

[![CI](https://github.com/iamumarmushtaq/nginx-failed-login-parser/actions/workflows/ci.yml/badge.svg)](https://github.com/iamumarmushtaq/nginx-failed-login-parser/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/iamumarmushtaq/nginx-failed-login-parser/badge)](https://scorecard.dev/viewer/?uri=github.com/iamumarmushtaq/nginx-failed-login-parser) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Find failed logins and brute-force bursts in local Nginx access logs.**

Reads Nginx access logs in the default combined format (plain or `.gz`) and pulls out failed logins: every 401 and 403, plus refused or rate-limited POSTs to login-looking paths like `/login`, `/wp-login.php` and `/api/auth`. It ranks the noisiest source IPs and most targeted paths, and flags any IP that fails too many times inside a short window, which is what a password-guessing script looks like.

## Run

No install and no third-party packages. Python 3.10 or newer:

```bash
python3 nginx_failed_login_parser.py examples/access.log
```

More ways to use it:

```bash
python3 nginx_failed_login_parser.py /var/log/nginx/access.log
python3 nginx_failed_login_parser.py access.log access.log.1 access.log.2.gz
python3 nginx_failed_login_parser.py access.log --threshold 10 --window 120
zcat access.log.*.gz | python3 nginx_failed_login_parser.py - --json
```

Or install it as a command with `pip install git+https://github.com/iamumarmushtaq/nginx-failed-login-parser` and run `nginx-failed-login-parser`.

## Sample output

```console
$ python3 nginx_failed_login_parser.py examples/access.log
Parsed 57/58 lines, 21 failed logins
Status codes: 401 x15, 403 x5, 429 x1

Top source IPs
     15  203.0.113.77
      4  203.0.113.5
      1  192.0.2.10
      1  198.51.100.23

Most targeted paths
     14  /wp-login.php
      4  /api/auth/token
      1  /xmlrpc.php
      1  /admin/settings
      1  /login

Bursts (5+ failures within 60s)
  ! 203.0.113.77: 14 failures from 2026-12-14T09:02:00+00:00 (15 total)
```

## What counts as a failed login

- Any response with status 401 or 403
- A POST to a path containing `login`, `signin`, `logon`, `auth`, `session`, `wp-login.php`, `xmlrpc.php` or `/admin` that got 400 or 429
- A burst is `--threshold` failures (default 5) from one IP within `--window` seconds (default 60), found with a sliding window

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | No bursts found |
| `1` | At least one IP crossed the burst threshold |
| `2` | A log file could not be read |

## Scope

Reads log files you already have. It sends nothing over the network. The sample log uses reserved documentation IP ranges (RFC 5737).

## Tests

```bash
python3 -m unittest discover -s tests -v
```

CI runs the tests on Python 3.10 to 3.13, and an OpenSSF Scorecard workflow checks the repo's supply-chain hygiene every week.

## License

[MIT](LICENSE) © 2026 Umar Mushtaq
