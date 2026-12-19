# WP Integrity Scanner

Read-only integrity and malware triage for WordPress sites. Point it at a WordPress folder and in a few seconds you get a clear list of what changed, what looks malicious and what to fix, as console output, JSON or a clean HTML report you can hand to the site owner.

No dependencies. Pure Python 3.10+. It never modifies, moves or deletes a file.

![HTML report](docs/report-preview.png)

## What it checks

| Check | What it finds |
|---|---|
| **Core integrity** | Compares every WordPress core file with the official MD5 checksums from `api.wordpress.org`. Flags modified, missing and unexpected files inside `wp-admin/`, `wp-includes/` and the site root. |
| **Malware heuristics** | `eval(base64_decode(...))`, code execution from `$_GET/$_POST`, known web shell markers, `preg_replace /e`, layered decoding chains, long base64 or hex blobs, injected JavaScript loaders. |
| **Risky locations** | PHP inside `wp-content/uploads/`, PHP hidden in image or icon files, hidden PHP files, double extensions like `image.php.jpg`. |
| **Recent changes** | With `--recent 7`, lists PHP files modified in the last week, handy right after a hack. |
| **wp-config hygiene** | Debug mode on, default security keys, default `wp_` prefix, dashboard file editor enabled, world-writable or world-readable config. |

## Install

```bash
git clone https://github.com/ilknur-brktii/wp-integrity-scanner.git
cd wp-integrity-scanner
pip install .
```

Or run it without installing:

```bash
python -m wp_integrity_scanner /var/www/html
```

## Usage

```bash
# Full scan with an HTML report for the client
wp-integrity-scan /var/www/html --html report.html

# Only show high and critical findings, and PHP files changed in the last 3 days
wp-integrity-scan /var/www/html --min-severity high --recent 3

# Non-English install
wp-integrity-scan /var/www/html --locale tr_TR

# Offline server: download checksums elsewhere, then pass the file
curl "https://api.wordpress.org/core/checksums/1.0/?version=6.7.1&locale=en_US" -o checksums.json
wp-integrity-scan /var/www/html --checksums checksums.json

# Machine-readable output for monitoring
wp-integrity-scan /var/www/html --json result.json
```

Example output:

```
WP Integrity Scanner
  Root:      /var/www/html
  Version:   6.7.1
  Checksums: api.wordpress.org
  Files:     3121

[core-integrity]
  HIGH     Core file modified  wp-includes/functions.php
           MD5 3f1c... does not match official 9ab2...
[malware-heuristic]
  CRITICAL eval of decoded payload  wp-content/plugins/seo-helper.php:2
           @eval(base64_decode('ZWNobyAiaGFja2VkIjs='));
[suspicious-file]
  HIGH     Executable PHP in uploads folder  wp-content/uploads/2026/cache.php

Summary  critical: 1  high: 2  medium: 0  low: 1  info: 1
```

### Exit codes

| Code | Meaning |
|---|---|
| `0` | No critical or high findings |
| `1` | Critical or high findings, needs attention |
| `2` | Invalid path or not a WordPress root |

This makes it easy to run from cron and get alerted only when something is wrong:

```bash
0 3 * * * wp-integrity-scan /var/www/html --min-severity high --json /tmp/wpis.json || mail -s "WordPress alert" you@example.com < /tmp/wpis.json
```

## How to read the results

- **Core file modified** in `wp-admin` or `wp-includes` is almost never legitimate. Reinstall core from a fresh download of the same version.
- **Malware heuristics** are signals, not proof. Some plugins use `base64_decode` or `shell_exec` for valid reasons. Open the file and check the context.
- `wp-content` is not compared with checksums because themes, plugins and uploads change legitimately. Compare plugins with fresh copies from wordpress.org if in doubt.

## Responsible use

Run this only on sites you own or have written permission to audit. The scanner works on local files and does not send anything about your site anywhere. The only network request is downloading the public checksum list from `api.wordpress.org`, which you can avoid with `--checksums`.

## Development

```bash
pip install -e ".[dev]"
pytest
```

## Need help with a hacked site?

I clean and harden compromised WordPress sites. Reach out on [Fiverr](https://www.fiverr.com/lknurbereket).

## License

MIT
