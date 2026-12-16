![Python for Cybersecurity Researchers](python-banner.svg)

# Python for Cybersecurity Researchers

**Advanced research notes — automation, network research, web testing, forensics, malware triage, detection and tool building**

**Author:** Md Esrafil Hossen | Synvora IT  
**Last updated:** 16 December 2026

> Python is the language I reach for when a security task stops being a one-off command and starts needing repeatability. These notes collect the patterns that matter in research work: how to collect data cleanly, parse messy output, talk to networks and APIs, test a hypothesis in a lab, and turn the result into evidence somebody else can check. Everything here is for systems you own or have written permission to test. Keep targets inside your lab or your agreed scope, keep request rates sane, and record what you did.

---

## Table of Contents

1. [Why Python, and where it stops helping](#1-why-python-and-where-it-stops-helping)
2. [Lab setup that does not break later](#2-lab-setup-that-does-not-break-later)
3. [Core Python for security data](#3-core-python-for-security-data)
4. [Files, paths, encoding and hashing](#4-files-paths-encoding-and-hashing)
5. [Command-line tools people can actually use](#5-command-line-tools-people-can-actually-use)
6. [HTTP with requests](#6-http-with-requests)
7. [Working with APIs without getting blocked by your own script](#7-working-with-apis-without-getting-blocked-by-your-own-script)
8. [DNS research](#8-dns-research)
9. [Sockets: TCP, UDP and banner grabbing](#9-sockets-tcp-udp-and-banner-grabbing)
10. [Port scanning logic and its limits](#10-port-scanning-logic-and-its-limits)
11. [Scapy and packet-level research](#11-scapy-and-packet-level-research)
12. [Running other tools from Python](#12-running-other-tools-from-python)
13. [Parsing tool output properly](#13-parsing-tool-output-properly)
14. [Web reconnaissance with a crawler you control](#14-web-reconnaissance-with-a-crawler-you-control)
15. [Testing authentication and access control in a lab app](#15-testing-authentication-and-access-control-in-a-lab-app)
16. [Fuzzing basics and crash triage](#16-fuzzing-basics-and-crash-triage)
17. [Encoding, tokens and JWT structure](#17-encoding-tokens-and-jwt-structure)
18. [Cryptography you should use, and cryptography you should not write](#18-cryptography-you-should-use-and-cryptography-you-should-not-write)
19. [Passwords and hashes in a research lab](#19-passwords-and-hashes-in-a-research-lab)
20. [Log analysis with the standard library](#20-log-analysis-with-the-standard-library)
21. [File forensics and metadata](#21-file-forensics-and-metadata)
22. [Static malware triage support](#22-static-malware-triage-support)
23. [PCAP and network traffic analysis](#23-pcap-and-network-traffic-analysis)
24. [OSINT automation with public sources](#24-osint-automation-with-public-sources)
25. [Vulnerability data: CVE, KEV and prioritisation](#25-vulnerability-data-cve-kev-and-prioritisation)
26. [Gluing Nmap, Burp Suite, Wireshark and Metasploit workflows](#26-gluing-nmap-burp-suite-wireshark-and-metasploit-workflows)
27. [Concurrency without melting the target or your laptop](#27-concurrency-without-melting-the-target-or-your-laptop)
28. [Storing findings in SQLite](#28-storing-findings-in-sqlite)
29. [Reporting and evidence](#29-reporting-and-evidence)
30. [Testing your own security tools](#30-testing-your-own-security-tools)
31. [Packaging and sharing a tool](#31-packaging-and-sharing-a-tool)
32. [Writing Python that is not itself the vulnerability](#32-writing-python-that-is-not-itself-the-vulnerability)
33. [Defensive scripting and detection](#33-defensive-scripting-and-detection)
34. [Incident-response triage, read-only first](#34-incident-response-triage-read-only-first)
35. [Cloud and API security research](#35-cloud-and-api-security-research)
36. [Directory and LDAP research in a lab](#36-directory-and-ldap-research-in-a-lab)
37. [Reverse-engineering support](#37-reverse-engineering-support)
38. [Exploit-development research in a local lab](#38-exploit-development-research-in-a-local-lab)
39. [Research method: notes that hold up later](#39-research-method-notes-that-hold-up-later)
40. [Projects to build, in order](#40-projects-to-build-in-order)
41. [Library cheat sheet](#41-library-cheat-sheet)
42. [References](#42-references)

---

## 1. Why Python, and where it stops helping

Python earns its place in security work for boring reasons, and boring is good. It reads like the notes you would write anyway, it has a library for almost every protocol and file format you will meet, and it glues other tools together without a compile step. When I need to ask "what changed between yesterday's scan and today's", "which of these 4,000 log lines are actually interesting" or "does this lab app behave differently for user A and user B", a short Python script usually answers it faster than clicking.

Where it helps most:

- **Automation** — repeating a check the same way every time, with the same scope and the same output format.
- **Parsing** — Nmap XML, JSON APIs, web logs, PCAP files, CSV exports and all the other formats tools leave behind.
- **Prototyping** — testing an idea against a lab target in an afternoon before deciding whether it deserves a bigger tool.
- **Research support** — collecting, sorting and comparing data so the interesting 1% is visible.

Where it stops helping: raw speed, kernel-level work, and anything where timing is measured in microseconds. If a job needs millions of packets per second, that is C, Rust or Go territory, or an existing tool like masscan or tshark that Python should call rather than replace. Knowing that line saves weeks. Python is the control room, not always the engine.

One habit matters more than any library: write scripts as if you will rerun them in three months with no memory of today. Clear names, a `--help` that explains itself, output saved to a file, and a note about what scope the script was run against. Future you is a different researcher.

---

## 2. Lab setup that does not break later

Most Python pain in security work is not code. It is five tools fighting over one system Python. Keep every project in its own virtual environment and half of that pain disappears.

```bash
python3 --version
mkdir -p ~/research/python-lab && cd ~/research/python-lab
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
```

Rules I keep:

1. **One venv per project.** A Scapy experiment and a web crawler do not need the same dependency set.
2. **Pin what worked.** `pip freeze > requirements.txt` after a successful run, not before. A note that says "worked with requests 2.32" is worth more than a guess.
3. **Record versions with results.** When a script produces evidence, save `python --version` and the package list next to the output.
4. **Separate lab network from home network.** Use host-only or an isolated virtual network for targets like Metasploitable, DVWA or a deliberately vulnerable VM. Your script should never be able to wander onto a network you did not mean to touch.
5. **Keep secrets out of code.** API keys go in environment variables, never in a script you might push to GitHub.

```python
import os
api_key = os.environ.get("NVD_API_KEY")
if not api_key:
    raise SystemExit("Set NVD_API_KEY first")
```

On Kali, prefer the system tools for system jobs and your venv for your code. Installing random packages into the system Python with `sudo pip` is how a working box becomes a broken box.

---

## 3. Core Python for security data

Security data is mostly lists of hosts, sets of ports, dictionaries of findings and strings that need cleaning. Get comfortable with those four and most scripts write themselves.

```python
hosts = ["10.10.10.5", "10.10.10.6", "10.10.10.5"]
unique_hosts = sorted(set(hosts))          # deduplicate, then sort for stable output
open_ports = {22, 80, 443}
finding = {"host": "10.10.10.5", "port": 443, "service": "https", "risk": "info"}
```

Patterns that come up again and again:

- **Counter** for "what appears most often" — top source IPs, top user agents, top 404 paths.
- **defaultdict** for grouping — findings per host, requests per session, files per hash.
- **Sorting with a key** — by risk, by time, by count, so reports read in a useful order.
- **Comprehensions with a condition** — filtering is half of analysis.

```python
from collections import Counter, defaultdict

status_counts = Counter([200, 200, 404, 403, 200, 500])
print(status_counts.most_common(3))        # [(200, 3), (404, 1), (403, 1)]

by_host = defaultdict(list)
for item in [{"host": "a", "port": 22}, {"host": "a", "port": 80}, {"host": "b", "port": 443}]:
    by_host[item["host"]].append(item["port"])
```

Use `dataclasses` when a finding stops being a loose dictionary. Typed fields catch typos early, and a report generator can trust the shape of the data.

```python
from dataclasses import dataclass, field

@dataclass
class Finding:
    host: str
    port: int
    title: str
    evidence: str = ""
    tags: list = field(default_factory=list)
```

String cleaning is unglamorous and constant: `.strip()`, `.lower()`, splitting on the right separator, and decoding bytes with an explicit encoding instead of hoping. `data.decode("utf-8", errors="replace")` keeps a script alive on one bad byte in a log file.

---

## 4. Files, paths, encoding and hashing

Use `pathlib` instead of string paths. It behaves the same on Linux and Windows and makes "give me every `.log` file under this folder" a one-liner.

```python
from pathlib import Path

root = Path("evidence")
for path in sorted(root.rglob("*.log")):
    print(path, path.stat().st_size)
```

Hashing is the first forensic habit: hash before you touch, hash after you copy, and write the hash down with the filename and time.

```python
import hashlib
from pathlib import Path

def sha256_of(path, chunk=1024 * 1024):
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for block in iter(lambda: handle.read(chunk), b""):
            digest.update(block)
    return digest.hexdigest()
```

Reading in chunks matters. A 4 GB disk image should not be loaded into RAM to hash it. The same chunked pattern works for copying, scanning and uploading.

Encoding mistakes cause quiet bugs. Decide early whether you are holding `bytes` (network, files, hashes) or `str` (text you will print or search), and convert at the boundary. Base64, hex and URL encoding are covered in section 17 — they are transport formats, not protection.

---

## 5. Command-line tools people can actually use

A research script becomes a tool when somebody else can run it without reading the source. `argparse` gives you that for free, including `--help`.

```python
import argparse, logging, sys

def main():
    parser = argparse.ArgumentParser(description="Check lab hosts for open TCP ports")
    parser.add_argument("targets", nargs="+", help="Hosts inside your lab scope")
    parser.add_argument("--ports", default="22,80,443", help="Comma-separated ports")
    parser.add_argument("--timeout", type=float, default=1.0)
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    ports = [int(p) for p in args.ports.split(",") if p.strip()]
    logging.info("Checking %s host(s), ports %s", len(args.targets), ports)
    return 0

if __name__ == "__main__":
    sys.exit(main())
```

Details that separate a tool from a snippet:

- **Exit codes mean something.** `0` success, non-zero failure, so Bash pipelines and CI can react.
- **Logs go to stderr, results to stdout or a file.** Then `tool.py > results.json` stays clean.
- **Validate input at the door.** A port outside 1–65535 or a target outside the agreed scope should fail loudly before any packet leaves.
- **Dry-run flag** for anything that changes state. Print what would happen first.

---

## 6. HTTP with requests

Most web research in Python goes through `requests` or `httpx`. The library is easy; the discipline around it is the skill. Every request needs a timeout, TLS verification stays on unless you are deliberately testing a lab certificate, and a session keeps cookies and headers consistent.

```python
import requests

session = requests.Session()
session.headers.update({"User-Agent": "lab-research/1.0 (own systems only)"})

try:
    response = session.get("https://lab.example.local/", timeout=(3, 10))
    print(response.status_code, response.headers.get("Server"))
    print(response.text[:500])
except requests.RequestException as error:
    print("Request failed:", error)
```

Things to check in every web script:

- **Timeouts** — connect and read separately, as above. A script with no timeout will hang on the one host that never answers.
- **Redirects** — `allow_redirects=False` when you want to see the 301/302 itself, which is often where login and access-control behaviour hides.
- **Status codes are data.** A 403, a 401 and a soft-404 page that returns 200 all tell different stories. Record the body length and a hash of the body too; small differences expose different templates.
- **Rate.** A small delay between requests keeps a lab server alive and keeps your results honest. Hammering your own test box until it falls over proves nothing about the application.

`httpx` is worth learning when you need HTTP/2 or async requests. The concepts transfer directly.

---
## 7. Working with APIs without getting blocked by your own script

APIs reward polite, predictable clients. Read the provider's terms and rate limits first, cache what does not change, and treat a `429` as an instruction, not a challenge.

```python
import time, requests

def get_json(session, url, params=None):
    for attempt in range(4):
        response = session.get(url, params=params, timeout=(3, 15))
        if response.status_code == 429:
            wait = int(response.headers.get("Retry-After", 2 ** attempt))
            time.sleep(min(wait, 60))
            continue
        response.raise_for_status()
        return response.json()
    raise RuntimeError("Rate limited after retries")
```

Pagination is where scripts quietly lose data. Follow the API's own next-page link or cursor instead of guessing page numbers, and stop when the API says there is no next page. Save the raw JSON before you transform it — when your parsing logic turns out to be wrong, raw data lets you fix the parser without re-hitting the API.

Keys and tokens: environment variables or a local file outside the repo, never committed. If a key leaks into Git history, rotate it; deleting the line later does not un-leak it.

---

## 8. DNS research

DNS is research gold: subdomains, mail records, TXT records that reveal verification services, and history that shows how infrastructure moved. Start with the standard library for simple lookups and `dnspython` when you need record types.

```python
import socket
print(socket.gethostbyname("lab.example.local"))

# pip install dnspython
import dns.resolver
for record_type in ("A", "AAAA", "MX", "TXT", "NS"):
    try:
        answers = dns.resolver.resolve("example.com", record_type)
        print(record_type, [str(r) for r in answers])
    except Exception as error:
        print(record_type, "no answer:", error)
```

Research habits:

- Compare answers from more than one resolver when results look odd; split-horizon DNS and CDN answers differ by location.
- A wildcard record makes every subdomain "exist". Test a random nonsense name first so you know what a false positive looks like.
- Record TTLs and timestamps. DNS answers are a snapshot, not a permanent fact.
- Only enumerate names for domains you own or are authorised to assess. A wordlist against somebody else's domain is still probing their infrastructure.

---

## 9. Sockets: TCP, UDP and banner grabbing

Sockets are the floor everything else stands on. Writing one connect check by hand teaches you more about timeouts and error handling than any wrapper.

```python
import socket

def check_tcp(host, port, timeout=1.0):
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            try:
                banner = sock.recv(1024)
            except socket.timeout:
                banner = b""
            return True, banner.decode("utf-8", errors="replace").strip()
    except OSError:
        return False, ""

for port in (22, 80, 443):
    open_, banner = check_tcp("10.10.10.5", port)
    print(port, "open" if open_ else "closed/filtered", banner[:80])
```

Notes from practice:

- TCP "closed" and "filtered" look different: a refusal comes back fast, a filtered port usually times out. Do not report both as the same thing.
- UDP has no handshake. No reply can mean open, filtered, or a service that only answers a correctly shaped request. Report UDP results with that uncertainty attached.
- Banners can lie and often do. Treat a banner as a hint to verify, not proof of a version.
- Close sockets with `with`. A scanner that leaks file descriptors dies at a few hundred hosts and the error looks like a network problem.

---

## 10. Port scanning logic and its limits

A connect scan in Python is fine for a lab, a small subnet you own, or verifying a firewall change. It is the wrong tool for scanning the internet, and it is not a replacement for Nmap's service detection, OS fingerprinting or NSE scripts.

```python
from concurrent.futures import ThreadPoolExecutor

def scan(host, ports):
    with ThreadPoolExecutor(max_workers=50) as pool:
        results = pool.map(lambda p: (p, check_tcp(host, p)[0]), ports)
    return [port for port, is_open in results if is_open]
```

Keep three limits in the code, not just in your head: a target list that comes from your scope document, a worker count that will not exhaust your own machine, and a timeout that matches the network. Scan results also need context — time, source address, and whether a firewall sits in between. A port that is open from your lab VLAN may be closed from everywhere else, and both facts matter.

When the question gets bigger than a lab check, run Nmap and parse its XML (section 13). Writing your own scanner is for learning and for small, specific checks.

---

## 11. Scapy and packet-level research

Scapy lets you build, send, sniff and dissect packets from Python. It is the fastest way to learn what a protocol actually looks like on the wire, because you construct every field yourself.

```python
# pip install scapy   (packet sending/sniffing usually needs root or CAP_NET_RAW)
from scapy.all import IP, TCP, sr1, conf
conf.verb = 0

packet = IP(dst="10.10.10.5") / TCP(dport=443, flags="S")
reply = sr1(packet, timeout=2)
if reply and reply.haslayer(TCP):
    print("Flags:", reply[TCP].flags)   # SA = SYN-ACK, RA = RST-ACK
```

Use Scapy to understand, then use a mature tool to scale. Research ideas that work well in a lab: comparing how different operating systems answer the same probe, watching TTL and window-size differences, replaying a captured handshake against a test server, and checking whether your own IDS rules fire on the traffic you think they cover.

Two warnings. First, raw packets need privilege, so run only the part that needs it with elevated rights, not your whole workflow. Second, crafted packets against anything outside your lab can look exactly like an attack, because on the wire they are indistinguishable from one. Scope first, packets second.

---

## 12. Running other tools from Python

Half of security automation is calling a good tool and handling its output well. `subprocess` is the safe way to do that — argument list, no shell, captured output, timeout.

```python
import subprocess

result = subprocess.run(
    ["nmap", "-sV", "-oX", "scan.xml", "10.10.10.5"],
    capture_output=True, text=True, timeout=300,
)
print("exit", result.returncode)
if result.returncode != 0:
    print(result.stderr[-1000:])
```

Rules that keep this safe:

- **Never `shell=True` with input you did not write.** If a hostname or filename can contain `; rm ...`, you have built a command-injection bug into your own tool.
- **Pass a timeout.** External tools hang. Your script should not hang with them.
- **Check the exit code and stderr** before trusting the output file. An empty XML file from a failed scan looks like "no open ports" if you do not check.
- **Quote nothing yourself.** The argument list handles it; manual quoting is where bugs breed.

---

## 13. Parsing tool output properly

Scraping terminal text with regex works until the tool changes a space. Prefer structured output every time: Nmap `-oX` or `-oJ`, tshark `-T json`, tools that emit CSV or JSON. Parse the structure, keep the raw file as evidence.

```python
import xml.etree.ElementTree as ET

tree = ET.parse("scan.xml")
for host in tree.getroot().findall("host"):
    address = host.find("address").get("addr")
    for port in host.findall("ports/port"):
        state = port.find("state").get("state")
        service = port.find("service")
        name = service.get("name") if service is not None else "?"
        print(address, port.get("portid"), state, name)
```

Regex still has a place for logs and one-off text, but anchor it, test it against real samples, and expect the weird line that does not match. A parser that silently drops 5% of lines produces confident, wrong reports. Count lines in, count records out, and log the difference.

---
## 14. Web reconnaissance with a crawler you control

A small crawler against your own lab app teaches you the site's real shape: which pages exist, which forms post where, which parameters repeat. Build it politely — same host only, depth limit, delay, and a record of every URL visited.

```python
from collections import deque
from urllib.parse import urljoin, urlparse
import requests
from bs4 import BeautifulSoup   # pip install beautifulsoup4

def crawl(start, max_pages=100):
    seen, queue = set(), deque([start])
    host = urlparse(start).netloc
    session = requests.Session()
    while queue and len(seen) < max_pages:
        url = queue.popleft()
        if url in seen:
            continue
        seen.add(url)
        try:
            page = session.get(url, timeout=(3, 10))
        except requests.RequestException:
            continue
        if "text/html" not in page.headers.get("Content-Type", ""):
            continue
        soup = BeautifulSoup(page.text, "html.parser")
        for link in soup.find_all("a", href=True):
            nxt = urljoin(url, link["href"]).split("#")[0]
            if urlparse(nxt).netloc == host and nxt not in seen:
                queue.append(nxt)
    return sorted(seen)
```

Collect more than URLs: response codes, page titles, form actions and input names, script sources, and interesting headers. That inventory is what you test from. Check `robots.txt` and `sitemap.xml` on your own sites too — they often list paths nobody links to anymore, which is exactly where old admin pages survive.

Do not point a crawler at a site you do not own or have permission to assess, and never let it follow logout or delete links. A crawler that clicks everything is a small denial-of-service with good intentions.

---

## 15. Testing authentication and access control in a lab app

The most valuable web tests are often comparisons: same request, two users, different result expected. Python makes that comparison repeatable against a lab app such as DVWA, Juice Shop or your own test build.

```python
import requests

def login(base, username, password):
    session = requests.Session()
    session.post(base + "/login", data={"username": username, "password": password}, timeout=10)
    return session

# Two lab accounts you created yourself
user_a = login("http://lab.local", "alice", "alice-lab-password")
user_b = login("http://lab.local", "bob", "bob-lab-password")

url = "http://lab.local/account/1001"   # an object belonging to alice
print("alice:", user_a.get(url, timeout=10).status_code)
print("bob:  ", user_b.get(url, timeout=10).status_code)   # expect 403/404, not 200
```

Test the boring controls properly: session cookies should be `HttpOnly`, `Secure` on HTTPS and `SameSite` set with intent; logout should kill the session server-side, not just clear the cookie; password reset tokens should expire and work once; login errors should not reveal which half was wrong. Record request and response pairs as evidence, with passwords and tokens redacted before anything is shared.

Rate-limit and lockout behaviour belongs in the test plan too — checked gently, with your own accounts, at a pace agreed in scope. Locking out real users to prove a point is not research.

---

## 16. Fuzzing basics and crash triage

Fuzzing is structured curiosity: feed a program inputs it did not expect and watch how it fails. Python is good at generating and mutating inputs, driving a lab target, and sorting the results.

```python
import random, subprocess

def mutate(data, rng):
    data = bytearray(data)
    for _ in range(rng.randint(1, 8)):
        if data:
            data[rng.randrange(len(data))] = rng.randrange(256)
    return bytes(data)

rng = random.Random(1234)          # fixed seed = reproducible run
seed = open("seed.bin", "rb").read()
for i in range(200):
    case = mutate(seed, rng)
    open("case.bin", "wb").write(case)
    run = subprocess.run(["./lab-parser", "case.bin"], capture_output=True, timeout=5)
    if run.returncode not in (0, 1):
        open(f"crash-{i}.bin", "wb").write(case)
        print(i, "exit", run.returncode)
```

What makes fuzzing research rather than noise: a fixed seed so a crash can be reproduced, saved crashing inputs, deduplication by exit signal or stack trace, and minimisation — shrinking the input until only the triggering bytes remain. For serious work use a real fuzzer such as AFL++ or libFuzzer with coverage feedback, and use Python around it for corpus preparation and triage. Only fuzz software you own or are authorised to test, in a VM you can throw away.

---

## 17. Encoding, tokens and JWT structure

Encoding is not encryption. Base64, hex and URL encoding change how data looks, not who can read it. Half of token research is remembering that.

```python
import base64, json

def b64url_decode(segment):
    segment += "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment)

# Structure of a JWT from your own lab login — header.payload.signature
token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.signature"
header, payload, _signature = token.split(".")
print(json.loads(b64url_decode(header)))
print(json.loads(b64url_decode(payload)))
```

Reading a token you were issued is normal debugging. The checks that matter are server-side: signature verified with the right key and algorithm, expiry enforced, audience and issuer checked, and no trust in claims the client can edit. In a lab, test those controls by changing one thing at a time and watching whether the server notices. Never test token tampering against a service you do not own.

Also keep the everyday codecs straight:

```python
import base64, binascii
from urllib.parse import quote, unquote

base64.b64encode(b"lab").decode()     # 'bGFi'
binascii.hexlify(b"lab").decode()     # '6c6162'
quote("a b&c")                        # 'a%20b%26c'
unquote("a%20b")                      # 'a b'
```

---

## 18. Cryptography you should use, and cryptography you should not write

Do not invent cryptography. Use reviewed libraries, use the boring construction, and spend your research time on how keys are generated, stored and rotated — that is where real systems fail.

For encrypting data at rest in your own tools, an authenticated construction such as Fernet (AES-CBC with HMAC) or AES-GCM from the `cryptography` library is the sane default:

```python
# pip install cryptography
from cryptography.fernet import Fernet

key = Fernet.generate_key()          # store this like a password, outside the repo
cipher = Fernet(key)
token = cipher.encrypt(b"lab finding notes")
print(cipher.decrypt(token))
```

For randomness that protects anything, use `secrets`, never `random`:

```python
import secrets, string
password = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(20))
token = secrets.token_urlsafe(32)
```

For storing passwords, use a password hashing function — Argon2id or bcrypt — with its default cost, and let the library handle salting. Plain SHA-256 of a password is a fast hash doing a slow job badly.

Research questions worth asking of any system: where do keys live, who can read them, what happens on rotation, is TLS verified everywhere including internal calls, and does any error message leak which check failed. Those answers matter more than the algorithm name in the brochure.

---

## 19. Passwords and hashes in a research lab

Password research belongs in a lab with hashes you generated yourself. The useful skills are measurement and policy testing: how long does a given hash type resist a small wordlist, and does your own system enforce length and screening against known-breached passwords.

```python
import hashlib, time

# Hashes you created for the lab — never somebody else's credential dump
candidate = "correct horse battery staple"
start = time.time()
for _ in range(100_000):
    hashlib.sha256(candidate.encode()).hexdigest()
print("sha256 x100k:", round(time.time() - start, 3), "seconds")
```

That speed is exactly why fast hashes are wrong for password storage (section 18). Tools like hashcat and John the Ripper, run against your own lab hashes, make the same point with real numbers you can put in a report to justify Argon2id and longer passphrases.

Identify a hash format cautiously. Length and character set suggest a family; they do not prove it. Confirm against the system that produced it before drawing conclusions.

---

## 20. Log analysis with the standard library

Logs are where Python pays rent every week. You do not need a big platform to answer "who failed to log in 400 times last night" — you need a parser, a counter and honest timestamps.

```python
import re
from collections import Counter
from pathlib import Path

pattern = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+)")
failed = Counter()
for line in Path("auth.log").read_text(errors="replace").splitlines():
    match = pattern.search(line)
    if match:
        user, ip = match.groups()
        failed[(ip, user)] += 1

for (ip, user), count in failed.most_common(10):
    print(count, ip, user)
```

Habits that keep log work trustworthy:

- Parse the timestamp and timezone properly. Correlating two systems with different clocks is how innocent servers get blamed.
- Count first, read second. Aggregates show you where to look; raw lines confirm what happened.
- Keep the original log untouched and work on a copy, with a hash of the original recorded.
- Web logs: group by status, path and user agent. A scanner's footprint — many 404s, odd user agent, requests for files that never existed — stands out fast in a counter.

`pandas` helps when logs get large or you need joins and time windows. Learn the standard library first so you know what the dataframe is doing for you.

---
## 21. File forensics and metadata

First questions for any unknown file: what is it really, where did it come from, has it changed. Extensions lie; magic bytes and structure are harder to fake.

```python
from pathlib import Path
import hashlib, time

def inventory(folder):
    rows = []
    for path in sorted(Path(folder).rglob("*")):
        if path.is_file():
            stat = path.stat()
            rows.append({
                "path": str(path),
                "size": stat.st_size,
                "modified": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(stat.st_mtime)),
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "magic": path.read_bytes()[:8].hex(),
            })
    return rows
```

For a folder of small files that is fine; for large files use the chunked hashing from section 4 instead of `read_bytes()`.

Useful checks: EXIF data in images (camera, time, sometimes GPS — handle location data as sensitive), document metadata (author, template, revision history), archive listings before extraction, and embedded strings. `strings`-style extraction in Python is a few lines with a regex over bytes, and it is often where URLs, paths and error messages surface.

```python
import re
def strings(data, minimum=6):
    return [s.decode() for s in re.findall(rb"[ -~]{%d,}" % minimum, data)]
```

Work on copies, keep originals read-only where you can, and write down every transformation. Forensics is mostly chain of custody with some parsing attached.

---

## 22. Static malware triage support

Static triage means learning about a suspicious file without running it: hashes, strings, imports, sections, embedded URLs, and how it compares with known samples. Python coordinates that work well. It does not make running unknown code safe — dynamic analysis belongs in an isolated VM with no route to anything you care about.

```python
# pip install pefile
import pefile

pe = pefile.PE("sample.exe")          # a sample you obtained for research, handled offline
print("Machine:", hex(pe.FILE_HEADER.Machine))
print("Sections:", [s.Name.decode(errors="replace").strip("\x00") for s in pe.sections])
if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        print(entry.dll.decode(errors="replace"), len(entry.imports), "imports")
```

A triage script can compute hashes, extract strings, pull indicators (domains, IPs, file paths, registry keys) with regex, check YARA rules through `yara-python`, and produce a one-page summary for the next analyst. Treat every indicator as a lead, not a verdict: a domain in a string table may be a decoy, a library default, or long dead.

Share samples and indicators through the channels your organisation or community uses, with hashes so others can verify they have the same file. Never upload a client's or employer's files to a public scanner without permission — the upload itself is a disclosure.

---

## 23. PCAP and network traffic analysis

Wireshark is for looking; Python is for counting, extracting and comparing across many captures. Scapy reads PCAPs directly, and tshark through `subprocess` handles very large files faster.

```python
from collections import Counter
from scapy.all import rdpcap, IP, TCP, UDP, DNS

packets = rdpcap("lab-capture.pcap")
talkers = Counter()
ports = Counter()
dns_names = Counter()
for packet in packets:
    if packet.haslayer(IP):
        talkers[packet[IP].src] += 1
    if packet.haslayer(TCP):
        ports[packet[TCP].dport] += 1
    if packet.haslayer(DNS) and packet[DNS].qd is not None:
        dns_names[packet[DNS].qd.qname.decode(errors="replace")] += 1

print("Top sources:", talkers.most_common(5))
print("Top TCP ports:", ports.most_common(5))
print("DNS names:", dns_names.most_common(10))
```

Research patterns: baseline a quiet lab network, then introduce one change and diff the counters; extract every DNS query and look for long, high-entropy subdomains that suggest tunnelling in your own test traffic; follow one TCP stream end to end to understand a protocol before writing a parser for it. Zeek logs, when you have them, are already structured — parse `conn.log` and `dns.log` with the `csv` module using tab as the delimiter and skip the `#` header lines.

Capture only traffic you are authorised to capture. A PCAP from a shared network contains other people's data, and storing it carelessly creates a new problem while you study an old one.

---

## 24. OSINT automation with public sources

OSINT automation is mostly disciplined bookkeeping over public data: certificate transparency logs, DNS history, public code search, breach-notification services you are entitled to query, and the target organisation's own published material — within your authorised scope.

```python
import requests

# Certificate transparency for a domain you own or are authorised to assess
response = requests.get(
    "https://crt.sh/", params={"q": "%.example.com", "output": "json"}, timeout=20,
)
names = set()
if response.ok:
    for row in response.json():
        for name in row.get("name_value", "").splitlines():
            names.add(name.strip().lower())
print(sorted(names))
```

Rules that keep OSINT honest: respect each source's terms and rate limits, cache results with dates because public data changes, separate what a source *says* from what you *infer*, and never collect personal data you do not need for the authorised task. A subdomain in a certificate log proves a certificate was issued; it does not prove the host is alive, owned by the same team, or in scope.

---

## 25. Vulnerability data: CVE, KEV and prioritisation

A scanner list of 800 findings is not a plan. Python helps join vulnerability data with context: is it known to be exploited (CISA KEV), how likely is exploitation (EPSS), is the asset internet-facing, and do you actually run the affected version.

```python
import requests

# Public KEV catalogue — check membership before arguing about severity scores
kev = requests.get(
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    timeout=30,
).json()
known_exploited = {v["cveID"] for v in kev.get("vulnerabilities", [])}

my_cves = ["CVE-2021-44228", "CVE-2024-0000"]   # from your own inventory
for cve in my_cves:
    print(cve, "KEV" if cve in known_exploited else "not in KEV")
```

Verify before you escalate: confirm the product and version on the asset, read the vendor advisory, and check whether a compensating control already covers it. CVSS describes severity in the abstract; your environment decides risk. Keep the join reproducible — save the feed snapshot and date with your analysis so the same inputs give the same answer next week.

---

## 26. Gluing Nmap, Burp Suite, Wireshark and Metasploit workflows

The tools in my other notes each do one job well. Python is the layer between them:

- **Nmap → Python → report.** Parse XML, diff against last week's scan, flag new ports and changed services.
- **Burp Suite → Python.** Export issues or proxy history, deduplicate by URL and parameter, and turn a session into a test checklist. Burp extensions can also be written in Python (Jython) for custom checks inside the tool.
- **Wireshark/tshark → Python.** Extract fields as JSON or CSV, count and correlate, then go back to Wireshark to inspect the packets that matter.
- **Metasploit → Python.** In a lab, the RPC interface and resource scripts automate repeatable setup — starting a handler, running the same module against your own test VM, saving output. Automation here is about consistent lab practice, not about pointing modules at anything outside scope.

The pattern is always the same: structured output from the tool, Python for comparison and bookkeeping, human judgement for what it means. If your glue script starts reimplementing the tool, stop and call the tool properly instead.

---

## 27. Concurrency without melting the target or your laptop

Threads suit network waits, processes suit CPU work, and `asyncio` suits many simultaneous connections with one thread. Most research scripts need threads and a limit.

```python
from concurrent.futures import ThreadPoolExecutor, as_completed

def check(host):
    return host, check_tcp(host, 443, timeout=2)[0]

with ThreadPoolExecutor(max_workers=20) as pool:
    futures = [pool.submit(check, h) for h in ["10.10.10.5", "10.10.10.6"]]
    for future in as_completed(futures):
        print(future.result())
```

Add a rate limit when the other end is a real service: a simple delay per worker or a token bucket keeps you inside agreed limits and keeps results meaningful. A target that starts dropping connections under your load gives you timeouts that look like closed ports. Slow down and the data gets better — that trade is almost always worth it.

For CPU-heavy parsing or hashing across many files, `multiprocessing` uses more cores. Measure first; most scripts are waiting on network or disk, not on Python.

---

## 28. Storing findings in SQLite

Flat files are fine until you ask the second question. SQLite is in the standard library, needs no server, and turns findings into something you can query across runs.

```python
import sqlite3
from datetime import datetime, timezone

conn = sqlite3.connect("findings.db")
conn.execute("""CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY,
    seen_at TEXT, host TEXT, port INTEGER, title TEXT, evidence TEXT,
    UNIQUE(host, port, title)
)""")
conn.execute(
    "INSERT OR IGNORE INTO findings VALUES (NULL, ?, ?, ?, ?, ?)",
    (datetime.now(timezone.utc).isoformat(), "10.10.10.5", 443, "TLS service", "banner saved"),
)
conn.commit()
for row in conn.execute("SELECT host, port, title FROM findings ORDER BY host, port"):
    print(row)
```

The `UNIQUE` constraint plus `INSERT OR IGNORE` gives you deduplication for free across repeated scans. Parameterised queries (`?` placeholders) are non-negotiable — string-formatting SQL is how a findings database becomes an injection demo. Back up the database file with your evidence; it is small and it is the memory of the project.

---
## 29. Reporting and evidence

A finding nobody can reproduce is an opinion. Every result your script produces should carry: target, time with timezone, tool and version, exact command or script version, raw output saved, and your interpretation kept separate from the raw facts.

Generate the report from the data instead of copying numbers by hand:

```python
import json
from pathlib import Path

findings = [{"host": "10.10.10.5", "port": 443, "title": "TLS service"}]
Path("findings.json").write_text(json.dumps(findings, indent=2))

lines = ["# Lab findings", ""]
for f in findings:
    lines.append(f"- {f['host']}:{f['port']} — {f['title']}")
Path("report.md").write_text("\n".join(lines) + "\n")
```

Redact before sharing: passwords, tokens, session cookies, personal data and internal addresses that the audience does not need. Screenshots get the same treatment. Keep an unredacted original in your evidence folder and share the cleaned copy — and note that you did, so nobody wonders why the two differ.

---

## 30. Testing your own security tools

A scanner with a bug reports a safe network that is not safe. Small tests with known answers keep tools honest.

```python
# test_parse.py — run with: python -m pytest -q
from parse import parse_status_line

def test_ok_line():
    assert parse_status_line('10.0.0.1 - - "GET / HTTP/1.1" 200 1234')["status"] == 200

def test_garbage_line_returns_none():
    assert parse_status_line("not a log line") is None
```

Keep sample inputs in the repo: a small PCAP you captured from your lab, a trimmed Nmap XML, ten log lines including the weird ones. Mock network calls in tests (`unittest.mock`) so the suite runs offline and fast. When you fix a parser bug, add the input that exposed it as a test before you close the issue — that is how a tool gets more trustworthy over time instead of just longer.

---

## 31. Packaging and sharing a tool

When a script earns users, package it properly: a `pyproject.toml`, an entry point, pinned dependencies, and a README that states scope and safety limits up front.

```toml
[build-system]
requires = ["setuptools>=68"]
build-backend = "setuptools.build_meta"

[project]
name = "lab-checker"
version = "0.1.0"
description = "Checks hosts inside your own lab scope"
requires-python = ">=3.10"
dependencies = ["requests>=2.32"]

[project.scripts]
lab-checker = "lab_checker.cli:main"
```

`pipx` is the clean way for others to install a Python command-line tool without polluting their system. Tag releases in Git so a report can cite the exact version that produced it. A licence file matters if you want others to reuse the code — pick one deliberately instead of leaving it ambiguous.

---

## 32. Writing Python that is not itself the vulnerability

Security tools handle hostile input by design: banners, log lines, filenames and API responses all come from systems you do not control. Treat them that way.

- **No `eval`/`exec` on outside data.** Ever. Parse it as data.
- **No `pickle` from untrusted sources.** Unpickling is code execution. Use JSON.
- **`yaml.safe_load`, not `yaml.load`.** Same reason.
- **Parameterised SQL** (section 28) and argument-list subprocess calls (section 12).
- **Path handling:** when a filename comes from a server or archive, resolve it and confirm it stays inside your output folder before writing. Zip entries with `../` are an old trick that still works on careless extractors.
- **XML parsers:** disable external entities for untrusted XML, or use a defused parser, so a crafted file cannot read your disk through XXE.
- **Secrets:** environment variables, restrictive file permissions, and a `.gitignore` that covers `.env`, keys and evidence folders.

```python
from pathlib import Path

def safe_output_path(folder, name):
    base = Path(folder).resolve()
    target = (base / name).resolve()
    if base not in target.parents and target != base:
        raise ValueError("Path escapes the output folder")
    return target
```

Run a quick self-check before publishing a tool: search the code for `shell=True`, `eval`, `pickle`, hard-coded passwords and `verify=False`. Each hit needs a written reason or a fix.

---

## 33. Defensive scripting and detection

The same skills build defences. A small script that watches authentication logs and alerts on a threshold catches password spraying against your own servers long before a weekly review does.

```python
import time
from collections import Counter, deque

window = deque()          # (timestamp, source_ip) of recent failures
THRESHOLD, WINDOW_SECONDS = 20, 300

def record_failure(ip):
    now = time.time()
    window.append((now, ip))
    while window and window[0][0] < now - WINDOW_SECONDS:
        window.popleft()
    counts = Counter(item_ip for _, item_ip in window)
    if counts[ip] >= THRESHOLD:
        print(f"ALERT {ip}: {counts[ip]} failures in {WINDOW_SECONDS}s")
```

Other defensive builds that teach a lot: a file-integrity checker hashing a web root on a schedule, a TLS certificate expiry watcher for your own domains, a honeypot listener on an unused lab address that logs who knocks, and a script that turns your detection ideas into Sigma-style rules with test log lines. Detection content needs testing as much as offensive tooling: feed it the attack traffic from your lab and confirm it fires, then feed it a normal day and confirm it stays quiet.

---

## 34. Incident-response triage, read-only first

When something looks wrong, the first script should collect, not clean. Read-only triage preserves evidence and gives you a timeline to think with.

Collect, with timestamps and hashes: running processes and their command lines, listening ports and owning processes, logged-in users and recent logins, recently modified files in key locations, scheduled tasks or cron entries, and copies of relevant logs. In Python, `psutil` covers processes and connections cross-platform:

```python
# pip install psutil
import psutil

for proc in psutil.process_iter(["pid", "name", "username"]):
    print(proc.info)

for conn in psutil.net_connections(kind="inet"):
    if conn.status == psutil.CONN_LISTEN:
        print("LISTEN", conn.laddr, "pid", conn.pid)
```

Write output to external or clearly separate storage, note the system clock and timezone, and avoid running tools from the suspect disk where you can. Triage answers "what do we know" — containment and cleanup come after, with a plan, because every change destroys some evidence.

---

## 35. Cloud and API security research

Cloud research is API research with bigger consequences. Use read-only credentials, your own account or a lab tenant, and inventory before you test anything.

```python
# pip install boto3 — run against your own AWS account with a read-only profile
import boto3

s3 = boto3.client("s3")
for bucket in s3.list_buckets().get("Buckets", []):
    print(bucket["Name"], bucket["CreationDate"])
```

Questions a script can answer across an account: which storage is public, which security groups allow the world, which keys are old and unused, which resources have no owner tag, and whether logging is actually on. Each answer needs the account ID, region and time attached. Never test cloud controls with credentials that can change production, and treat any key you find in code or logs as compromised — report it through the owner's channel, do not try it.

---

## 36. Directory and LDAP research in a lab

Directory services reward careful enumeration inside a lab domain you built: users, groups, service accounts and the permissions that connect them. `ldap3` is the usual Python library.

```python
# pip install ldap3 — lab domain controller only
from ldap3 import Server, Connection, ALL

server = Server("dc.lab.local", get_info=ALL)
conn = Connection(server, user="LAB\\researcher", password="lab-password", auto_bind=True)
conn.search("DC=lab,DC=local", "(objectClass=user)", attributes=["sAMAccountName", "memberOf"])
for entry in conn.entries:
    print(entry.sAMAccountName, entry.memberOf)
```

The research value is in the graph: which accounts can reset which passwords, where stale service accounts hold broad rights, and whether your detection sees the enumeration. Build the lab, break the lab, fix the lab. Production directories are not a playground, and directory queries are logged by defenders who are right to ask questions.

---
## 37. Reverse-engineering support

Python sits comfortably next to a disassembler. Ghidra scripts can be written in Python, radare2 is scriptable through `r2pipe`, and simple questions — which functions reference this string, which imports look unusual, how do two versions of a binary differ — are quick to answer with a script over the tool's output.

```python
# pip install r2pipe — against a lab binary you own
import r2pipe

r2 = r2pipe.open("./lab-binary")
r2.cmd("aaa")                       # analyse
print(r2.cmd("afl"))               # list functions
print(r2.cmd("iz"))                # strings in data sections
r2.quit()
```

Keep notes per binary: hash, source, architecture, protections (`checksec` output), and what you have confirmed versus guessed. Reverse engineering produces hypotheses at speed; labelling them honestly is what makes the notes useful a month later.

---

## 38. Exploit-development research in a local lab

Exploit development is a research discipline when it stays on binaries and systems built for it: crackmes, CTF challenges, intentionally vulnerable lab programs, and your own code with mitigations toggled to learn what each one does.

`pwntools` is the standard Python toolkit for that work:

```python
# pip install pwntools — local lab binary only
from pwn import *

elf = ELF("./lab-binary")
print("Arch:", elf.arch, "PIE:", elf.pie, "NX:", elf.nx, "Canary:", elf.canary)

pattern = cyclic(200)
print("Offset example:", cyclic_find(pattern[100:104]))
```

Learn the mitigations as you go — stack canaries, NX, ASLR, PIE, RELRO — and write down which one stopped each attempt and why. That record is the real product of the exercise. A working exploit for a lab binary proves understanding; the notes explaining the protections prove research. Nothing in this section belongs anywhere near a system you do not own or have explicit permission to test.

---

## 39. Research method: notes that hold up later

Tools change; method does not. The pattern behind every section above:

1. **Question first.** "Does the lab app enforce object ownership?" beats "run all the tools".
2. **Scope in writing.** Targets, techniques, rate limits and stop conditions, before the first packet.
3. **One change at a time.** If three variables move, you learned nothing you can defend.
4. **Save raw data.** Parsers improve; unrecorded traffic does not come back.
5. **Record versions and time.** Python, libraries, tool versions, timezone.
6. **Separate fact from inference** in the notes themselves, not just in your head.
7. **Reproduce before reporting.** Run it again from a clean state. If it only worked once, say so.
8. **Clean up.** Remove test accounts, files and rules you created, and note that you did.

Version-control your scripts and notes together. A Git history of a research project — question, script, raw output, conclusion — is the closest thing to a lab notebook our field has, and it makes your work checkable by the next person, who is usually you.

---

## 40. Projects to build, in order

Reading notes builds vocabulary. Building things builds judgement. This order works well:

1. **Log counter** — parse `auth.log` and web logs; top IPs, users, status codes (section 20).
2. **Hash inventory** — walk a folder, hash everything, diff two runs (sections 4, 21).
3. **Lab port checker** — sockets, threads, clean CLI, scope validation (sections 5, 9, 10).
4. **Nmap XML differ** — compare two scans, report new and vanished services (section 13).
5. **Header checker** — fetch your own sites, grade security headers, track changes over time (section 6).
6. **PCAP summariser** — top talkers, DNS names, protocol mix from a lab capture (section 23).
7. **Two-user access test** — automated IDOR-style comparison against a lab app you run (section 15).
8. **KEV checker** — join your software inventory with the KEV catalogue (section 25).
9. **File triage tool** — hashes, strings, magic bytes, metadata, one-page summary (sections 21, 22).
10. **Detection script** — log watcher with a threshold, tested with your own lab traffic (section 33).

Finish each one to the standard of section 29: README, scope note, sample output, tests. Ten finished small tools teach more than one abandoned framework.

---

## 41. Library cheat sheet

| Job | Library | Note |
| --- | --- | --- |
| HTTP client | `requests`, `httpx` | Timeouts always; httpx for async/HTTP2 |
| HTML parsing | `beautifulsoup4`, `lxml` | Prefer structured APIs when they exist |
| DNS | `dnspython` | Record types beyond A/AAAA |
| Packets | `scapy` | Needs privilege for raw traffic |
| PCAP at scale | tshark via `subprocess` | Parse JSON/CSV fields |
| Crypto | `cryptography` | Fernet / AES-GCM, never hand-rolled |
| Password hashing | `argon2-cffi`, `bcrypt` | Slow by design |
| PE files | `pefile` | Static triage only |
| YARA | `yara-python` | Rule matching over files/bytes |
| Processes | `psutil` | Triage and monitoring |
| LDAP | `ldap3` | Lab directory work |
| Cloud | `boto3` and provider SDKs | Read-only profiles for research |
| Data | `pandas` | After the standard library makes sense |
| CLI | `argparse` (stdlib), `typer` | `--help` is documentation |
| Tests | `pytest` | Sample inputs in the repo |
| Exploit-dev lab | `pwntools` | Local binaries and CTFs only |

Install into a venv, pin versions, and read a library's documentation before trusting a blog snippet — including this one. Check examples against the current docs; APIs move.

---

## 42. References

Official documentation first, always:

- Python documentation — https://docs.python.org/3/
- `requests` — https://requests.readthedocs.io/
- `httpx` — https://www.python-httpx.org/
- Scapy — https://scapy.readthedocs.io/
- dnspython — https://dnspython.readthedocs.io/
- `cryptography` — https://cryptography.io/
- Beautiful Soup — https://www.crummy.com/software/BeautifulSoup/bs4/doc/
- pwntools — https://docs.pwntools.com/
- OWASP Testing Guide — https://owasp.org/www-project-web-security-testing-guide/
- CISA Known Exploited Vulnerabilities catalogue — https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- NVD — https://nvd.nist.gov/

---

*Notes by Md Esrafil Hossen | Synvora IT. Written for lab work and authorised testing only. If you spot an error, open an issue — corrections make the notes better.*
