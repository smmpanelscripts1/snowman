# Snowman

<img width="975" height="509" alt="image" src="https://github.com/user-attachments/assets/8a2a74d9-3b2b-4750-864b-dac47a01e1e5" />


Snowman is a web technology fingerprint scanner. It inspects a target and extracts the stack: language, server, CMS, frameworks, JavaScript libraries, plugins, themes, headers, cookies, TLS, DNS, and version hints.

Use it only on systems you own or have written permission to test.

## Run

```powershell
cd C:\Users\PC\Desktop\PRM_SNOWMAN
python snowman.py -target http://127.0.0.1:8080 -thread 32
```

Install dependencies once:

```powershell
python -m pip install -r requirements.txt
```

If you start it with no arguments, it opens the interactive console:

```powershell
python snowman.py
snowman> scan -t http://127.0.0.1:8080 -th 32
snowman> help
snowman> exit
```

Unknown words stay in the console as commands. They are not treated as scan targets.

## Local lab

```powershell
node lab/server.js
```

In another terminal:

```powershell
python snowman.py -t http://127.0.0.1:8080 -th 32
```

## Usage

```text
python snowman.py -target http://127.0.0.1:8080 -thread 32
python snowman.py -t https://example.com -j
python snowman.py -t http://127.0.0.1:8080 -d -o report.json
python snowman.py -l targets.txt -o batch.json
python snowman.py --diff old.json new.json
```

| Flag | Short | Meaning |
| --- | --- | --- |
| `-target`, `--target` | `-t` | Target URL |
| `-thread`, `--thread` | `-th` | Worker thread count |
| `--list` | `-l` | Scan every URL in a text file |
| `--json` | `-j` | JSON output |
| `--output` | `-o` | Write the report to a file |
| `--findings` | | Print the findings list |
| `--deep` | `-d` | Also request fingerprint probe paths |
| `--insecure` | `-k` | Accept invalid TLS certificates |
| `--timeout` | `-to` | Request timeout in seconds |
| `--max-scripts` | `-ms` | Number of JS files to download |
| `--max-pages` | | Same-origin pages to crawl |
| `--no-crawl` | | Scan only the first page |
| `--diff OLD NEW` | | Compare two saved reports |
| `--no-banner` | `-nb` | Hide the banner |
| `--no-color` | `-nc` | Disable colors |

## What it extracts

- HTTP status, headers, and cookies
- HTML meta tags, generator, comments, `lang`, and title
- Script / CSS inventory and version hints
- WordPress plugin and theme paths, including `readme.txt` and theme `style.css` versions
- Same-origin crawl of linked pages
- `robots.txt`, favicon hash, TLS, DNS
- Matches against ~7700 technology fingerprints, with versions, CPE, and observed/implied source
- A findings list with CVE-ready rows for later API use

## Fingerprint data

Technology signatures under `fingerprints/` come from [enthec/webappanalyzer](https://github.com/enthec/webappanalyzer) (GPL-3.0).
