# Nmap — Advanced Notes

How I actually use Nmap in a penetration test: not just "scan and see open ports", but evasion, tuning, scripting and reading the results properly. Only scan networks and hosts you own or have written permission to test.

## 1. Method first — the order that matters

```
Passive recon (whois, DNS, Shodan, theHarvester)
  → Host discovery:  nmap -sn 192.168.1.0/24
  → Port scan:       nmap -sS -T4 --top-ports 1000 <target>
  → Service enum:    nmap -sV --version-all <target>
  → Script scan:     nmap -sC --script vuln <target>
  → Manual verify:   check every finding by hand before reporting it
```

One scan proves nothing. A port reported `filtered` can be open behind a firewall, and `closed` can hide a service that only answers the right probe. Always re-scan with different options before you conclude anything.

## 2. Essentials (short)

```bash
nmap -sS 192.168.1.1            # SYN scan (needs root)
nmap -sT 192.168.1.1            # TCP connect scan (no root needed)
nmap -sU --top-ports 100 192.168.1.1   # UDP scan (slow — top ports only)
nmap -sV --version-all 192.168.1.1    # full version detection
nmap -O --osscan-guess 192.168.1.1    # OS detection, guess when unsure
nmap -p- 192.168.1.1            # all 65535 ports
nmap -iL targets.txt            # scan a list of targets from a file
```

## 3. Firewall / IDS evasion — the advanced part

Firewalls and IDS/IPS watch for obvious scans. These options change the scan's fingerprint:

```bash
nmap -f 192.168.1.1             # fragment packets (8-byte fragments)
nmap --mtu 16 192.168.1.1       # custom fragment size (must be a multiple of 8)
nmap -D RND:10 192.168.1.1      # 10 random decoy IPs — hides the real source
nmap -D 192.168.1.5,192.168.1.6,ME 192.168.1.1  # chosen decoys, ME = your real IP
nmap -S 192.168.1.100 -e eth0 192.168.1.1  # spoof source IP (you won't see replies)
nmap -g 53 192.168.1.1          # source port 53 (DNS) — firewalls often allow it
nmap --data-length 25 192.168.1.1  # append 25 random bytes — avoids size-based detection
nmap --scan-delay 2s 192.168.1.1   # wait 2s between probes — slow but quiet
nmap --max-retries 1 --host-timeout 30s 192.168.1.1  # give up fast on dead hosts
```

My rules for evasion:
- Decoys only help if the decoys are real, live hosts on the same network — dead decoys are easy to filter out.
- `-S` (spoofing) blinds you: replies go to the spoofed IP, not to you. Useful for testing whether a firewall logs the scan, not for getting results.
- Fragmentation defeats simple packet filters, but modern IDS reassembles fragments. Combine `-f` with `--scan-delay`, never rely on one trick.
- If everything comes back `filtered`, the firewall is doing stateful inspection — switch to `-sA` (ACK scan) to map its ruleset instead of hammering SYN packets.

```bash
nmap -sA 192.168.1.1            # ACK scan: unfiltered = no stateful firewall rule
nmap -sW 192.168.1.1            # Window scan: like ACK, also hints at open/closed
nmap -sI zombie 192.168.1.1     # Idle scan: fully anonymous, needs an idle "zombie" host
```

## 4. Timing and performance tuning

```bash
nmap --min-rate 100 --max-rate 300 192.168.1.0/24  # control packets per second
nmap --min-parallelism 10 --max-parallelism 50 192.168.1.1  # parallel probes
nmap --host-timeout 5m 192.168.1.0/24   # skip a host after 5 minutes
nmap -T4 --top-ports 100 192.168.1.0/24 # fast sweep: top 100 ports first, then go deep
```

Tuning logic: on a local lab network go fast (`-T4`, high rate). On a remote target over the internet go slow — high rates get you rate-limited or blocked, and a blocked scan tells you nothing.

## 5. Version and OS detection, done properly

```bash
nmap -sV --version-intensity 9 192.168.1.1   # most aggressive service probes
nmap -sV --version-trace 192.168.1.1         # see exactly what Nmap sends and gets
nmap -O --max-os-tries 1 192.168.1.1         # one OS guess attempt (faster, less accurate)
nmap --osscan-limit 192.168.1.1              # only OS-detect hosts with an open + closed port
```

Why this matters: a version string like `Apache 2.4.49` is not a vulnerability by itself — it is a lead. Match it against known CVEs, then verify by hand. Version detection lies when a service is behind a reverse proxy or a honeypot.

## 6. NSE scripting — and writing your own script

Built-in script groups: `vuln`, `exploit`, `auth`, `brute`, `discovery`, `dos`, `malware`, `safe`.

```bash
nmap --script vuln 192.168.1.1
nmap --script "http-*" --script-args http.useragent="Mozilla" 192.168.1.1
nmap --script ssl-enum-ciphers -p 443 192.168.1.1
nmap --script smb-vuln-ms17-010 -p 445 192.168.1.1   # EternalBlue check
```

My own banner-grab script — save as `banner-grab.nse` in `/usr/share/nmap/scripts/`, then run `nmap --script-updatedb`:

```lua
description = [[Grabs the banner of a TCP service and reports it.]]
author = "Esrafil"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "safe"}

portrule = function(host, port)
  return port.protocol == "tcp" and port.state == "open"
end

action = function(host, port)
  local socket = nmap.new_socket()
  socket:set_timeout(5000)
  local status, err = socket:connect(host, port)
  if not status then return nil end
  local status, data = socket:receive()
  socket:close()
  if status and data then
    return ("Banner: " .. data)
  end
  return "No banner received"
end
```

Run it: `nmap --script banner-grab -p 22,80,443 192.168.1.1`

## 7. Reading output like a tester — parsing results

```bash
nmap -oG scan.txt 192.168.1.0/24        # grepable output
grep "Up$" scan.txt | awk '{print $2}'  # list live hosts only
grep "Ports:" scan.txt | grep -o "[0-9]*/open" | sort -u  # unique open ports
nmap -oX scan.xml 192.168.1.1           # XML output for tools (searchsploit, Metasploit import)
```

Workflow after a scan: open ports → service versions → CVE search (`searchsploit apache 2.4.49`) → manual verification → report. A finding goes in the report only after I have verified it myself — a scanner's guess is not a finding.

## 8. What the states really mean

- **open** — a service answered. Now find out what it is.
- **closed** — reachable, nothing listening. Still useful: it tells you the host is up and the firewall lets probes through.
- **filtered** — a firewall dropped the probe. The port may be open behind it — try `-sA`, `-f`, or a different source port.
- **unfiltered** (ACK scan) — reachable, but the scan type can't tell open from closed. It maps the firewall, not the services.
