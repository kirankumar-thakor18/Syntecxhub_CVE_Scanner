# Syntecxhub_CVE_Scanner

Lightweight TCP service banner grabber and CVE triage CLI built with Python standard library (zero external dependencies) for the **Syntecxhub** Cybersecurity Virtual Internship (Task 4 - Project 1).

## Features
- TCP port/range scanning with timeout and exception handling (`src/banner_grabber.py`)
- Banner parsing for common services (OpenSSH, Apache, NGINX, vsftpd, ProFTPD)
- Offline CVE signature matching (`data/known_cves.json`) + optional NVD API v2.0 lookup (`src/cve_lookup.py`)
- Terminal, JSON, and Markdown triage reports (`src/reporter.py`)
- Explicit `--authorized` safety check (`src/scanner.py`)

## Run Tests
```bash
python -m unittest discover -s test -v
```
