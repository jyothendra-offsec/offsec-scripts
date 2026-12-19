<p align="center">
  <img src="assets/banner.png" alt="offsec-scripts" width="100%">
</p>

<p align="center">
  <a href="https://github.com/jyothendra-offsec/offsec-scripts/actions/workflows/ci.yml"><img src="https://github.com/jyothendra-offsec/offsec-scripts/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/python-3.8%2B-3776AB.svg" alt="Python 3.8+">
  <img src="https://img.shields.io/badge/dependencies-none-success.svg" alt="No dependencies">
  <img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT">
</p>

# offsec-scripts

Five small, sharp tools an offensive-security engineer reaches for on recon and
early exploitation — a port scanner, a subdomain enumerator, an HTTP content
scanner, a hash identifier, and a reverse-shell generator. One `offsec` command,
one shared core, **zero third-party dependencies** (standard library only), so it
drops onto any box with Python 3 and just runs.

```bash
offsec portscan 10.0.0.5 -p top
offsec subenum example.com -w subdomains.txt
offsec dirscan https://target.com -w paths.txt -x php,txt --mc 200,403
offsec hashid 5f4dcc3b5aa765d61d8327deb882cf99
offsec revshell -i 10.10.14.3 -p 443 -s bash -l
```

> ⚠️ These tools send real traffic and generate payloads. Use them only against
> systems you are **explicitly authorized** to test.

---

## The tools

| Tool | What it does | Highlights |
|------|--------------|------------|
| **portscan** | Threaded TCP connect scan | banner grab, service names, `top`/list/ranges |
| **subenum** | DNS subdomain brute force | concurrent, **wildcard-DNS detection & filtering** |
| **dirscan** | HTTP content discovery | extensions, status match/hide, size hide, custom headers |
| **hashid** | Identify hash types | format + length + charset, structured formats first |
| **revshell** | Reverse-shell one-liners | 12 shells, base64/url encoders, matching listener |

Every tool is also importable (`from offsec import portscan`) so you can script
it or drop it into another project.

---

## Install

```bash
git clone https://github.com/jyothendra-offsec/offsec-scripts
cd offsec-scripts

python3 -m offsec --help      # run in place, no install
./offsec.py portscan ...      # or via the launcher
pip install -e .              # or install the `offsec` command
```

---

## Usage

### portscan
```bash
offsec portscan scanme.nmap.org              # top ports, with banners
offsec portscan 10.0.0.5 -p 1-1024 -t 500    # full range, 500 threads
offsec portscan 10.0.0.5 -p 22,80,443 --no-banner
```

### subenum
```bash
offsec subenum example.com -w examples/wordlists/subdomains-small.txt -t 100
```
Detects wildcard DNS first and filters those IPs so you don't drown in false
positives.

### dirscan
```bash
offsec dirscan https://target.com -w examples/wordlists/common-paths.txt \
    -x php,bak,txt --mc 200,301,403 --insecure
offsec dirscan https://target.com -w paths.txt --hs 0 -H "Cookie: session=abc"
```
`--mc` shows only those status codes; `--hc` hides codes (default `404`); `--hs`
hides responses of a given byte size; `-H` adds headers; `--insecure` skips TLS
verification (for self-signed targets).

### hashid
```bash
offsec hashid 5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8
offsec hashid -f hashes.txt
cat hashes.txt | offsec hashid
```

### revshell
```bash
offsec revshell --list                       # all shell types
offsec revshell -i 10.10.14.3 -p 443 -s bash -l       # + matching listener
offsec revshell -i 10.10.14.3 -p 9001 -s python3 -e b64
offsec revshell -i 10.10.14.3 -p 443 -s powershell -e powershell-b64
```

---

## Repository layout

```
offsec-scripts/
├── offsec/
│   ├── cli.py        # `offsec <tool>` dispatcher
│   ├── core.py       # colours, thread pool, wordlist loader, HTTP client
│   ├── portscan.py   subenum.py   dirscan.py   hashid.py   revshell.py
├── examples/wordlists/
├── tests/            # 20 unit + end-to-end tests (stdlib unittest)
└── pyproject.toml
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

The suite is hermetic — it binds local sockets and spins up an in-process HTTP
server, so no external hosts are touched. CI runs it on Python 3.10–3.13.

## Design notes

- **Stdlib only.** `socket`, `urllib`, `concurrent.futures`, `ssl`, `re`. Nothing
  to `pip install` on a target or jump box.
- **Importable + testable.** Logic is separated from the CLI in every tool, which
  is why the test suite can exercise it directly without shelling out.
- **Safe defaults.** TLS is verified unless you pass `--insecure`; payloads carry
  an honest User-Agent; nothing scans or sprays without you pointing it somewhere.

## License

[MIT](LICENSE) © jyothendra-offsec
