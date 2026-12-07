# Nmap Field Notes — Evasion, Scripting, and Reading Results Like a Tester

I have been scanning networks with Nmap since my CEH days, and the biggest lesson I learned is simple: the scan is the easy part. Knowing what the output means, and knowing when the output is lying to you, is the actual skill. These are my working notes. Only scan networks and hosts you own or have written permission to test.

## How I run an engagement

When I get a target range for a test, I work in this order and I do not skip steps.

```
Passive recon first (whois, DNS records, Shodan, theHarvester)
  → Host discovery:  nmap -sn 192.168.1.0/24
  → Fast port sweep: nmap -sS -T4 --top-ports 1000 <target>
  → Deep scan on live hosts: nmap -sS -p- -sV --version-all <target>
  → Script scan:     nmap -sC --script vuln <target>
  → Manual check:    every finding verified by hand before it goes in the report
```

Why this order: a full port scan against a dead network wastes hours and lights up every IDS on the way. Find what is alive first, then spend your time on the live hosts. And the last step is the one that matters most. A scanner finding is a lead, not a result. I have seen Nmap report a service version that turned out to be a reverse proxy, and I have seen "filtered" ports that were wide open behind a firewall that only blocked my probe. If I cannot verify it myself, it does not go in the report.

## The essentials, kept short

```bash
nmap -sS 192.168.1.1            # SYN scan, needs root
nmap -sT 192.168.1.1            # TCP connect scan, no root needed
nmap -sU --top-ports 100 192.168.1.1   # UDP scan, slow, top ports only
nmap -sV --version-all 192.168.1.1    # full version detection
nmap -O --osscan-guess 192.168.1.1    # OS detection, guess when unsure
nmap -p- 192.168.1.1            # all 65535 ports
nmap -iL targets.txt            # scan a list of targets from a file
```

## Firewall and IDS evasion

This is where most people stop learning, and it is where the real work starts. A firewall or IDS watches for obvious scans, so you change the shape of your scan until it stops looking like one.

```bash
nmap -f 192.168.1.1             # fragment packets into 8-byte pieces
nmap --mtu 16 192.168.1.1       # custom fragment size, must be a multiple of 8
nmap -D RND:10 192.168.1.1      # 10 random decoy IPs, hides the real source
nmap -D 192.168.1.5,192.168.1.6,ME 192.168.1.1  # chosen decoys, ME is your real IP
nmap -S 192.168.1.100 -e eth0 192.168.1.1  # spoof the source IP
nmap -g 53 192.168.1.1          # source port 53, firewalls often allow DNS
nmap --data-length 25 192.168.1.1  # append 25 random bytes, avoids size based detection
nmap --scan-delay 2s 192.168.1.1   # wait 2 seconds between probes, slow but quiet
nmap --max-retries 1 --host-timeout 30s 192.168.1.1  # give up fast on dead hosts
```

What I learned using these:

Decoys only work if the decoy IPs are real, live hosts on the same network. Dead decoys get filtered out in seconds, and then your real IP is the only one left in the log. Spoofing with `-S` blinds you, because the replies go to the spoofed address, not to you. I use it to test whether a firewall is logging the scan, never to get results. Fragmentation beats simple packet filters, but any modern IDS reassembles fragments, so I combine `-f` with `--scan-delay` and never rely on a single trick.

When everything comes back `filtered`, stop hammering SYN packets. The firewall is doing stateful inspection, and more SYN packets will not change that. Map its ruleset instead:

```bash
nmap -sA 192.168.1.1            # ACK scan, unfiltered means no stateful rule blocks you
nmap -sW 192.168.1.1            # Window scan, like ACK, also hints at open or closed
nmap -sI zombie 192.168.1.1     # Idle scan, fully anonymous, needs an idle zombie host
```

My combined evasion recipe for a watched network: fragment the packets, add a few real decoys, slow the scan down, and scan the top 100 ports first. If that gets through, go deeper. If it does not, I change the source port to 53 or 80 and try again before I conclude the network is closed.

```bash
nmap -f -D RND:5 --scan-delay 1s --top-ports 100 -T2 192.168.1.1
```

## Timing and performance tuning

```bash
nmap --min-rate 100 --max-rate 300 192.168.1.0/24  # packets per second
nmap --min-parallelism 10 --max-parallelism 50 192.168.1.1  # parallel probes
nmap --host-timeout 5m 192.168.1.0/24   # skip a host after 5 minutes
nmap -T4 --top-ports 100 192.168.1.0/24 # fast sweep first, then go deep on live hosts
```

The rule I follow: fast in the lab, slow on a real target. In my own lab I run `-T4` with a high rate because nothing is watching. Against a client network over the internet I slow right down. A high packet rate gets you rate limited or blocked, and a blocked scan tells you nothing at all.

## Version and OS detection, done properly

```bash
nmap -sV --version-intensity 9 192.168.1.1   # most aggressive service probes
nmap -sV --version-trace 192.168.1.1         # watch exactly what Nmap sends and gets back
nmap -O --max-os-tries 1 192.168.1.1         # one OS guess, faster but less accurate
nmap --osscan-limit 192.168.1.1              # only OS detect hosts with an open and a closed port
```

A version string is a lead, not a vulnerability. `Apache 2.4.49` means I go and check the CVEs for 2.4.49, then I verify by hand whether the flaw is actually there. Version detection also lies. A service behind a reverse proxy reports the proxy version, and a honeypot reports whatever version its author chose. Trust the version after you verify it, not before.

## NSE scripting, and writing your own script

The built-in script groups I reach for: `vuln`, `exploit`, `auth`, `brute`, `discovery`, `dos`, `malware`, `safe`.

```bash
nmap --script vuln 192.168.1.1
nmap --script "http-*" --script-args http.useragent="Mozilla" 192.168.1.1
nmap --script ssl-enum-ciphers -p 443 192.168.1.1
nmap --script smb-vuln-ms17-010 -p 445 192.168.1.1   # EternalBlue check
nmap --script-help ssl-enum-ciphers   # read what a script does before you run it
nmap --script-trace 192.168.1.1       # debug a script, see the traffic it sends
```

Two things I do before running any script I have not used before: I read its help first, and I run it against my own lab host first. Scripts in the `brute` and `dos` groups can lock accounts and take services down. On a client test, that is the kind of mistake you only make once.

Here is a small script I wrote myself. It grabs the banner of a TCP service and reports it. Save it as `banner-grab.nse` in `/usr/share/nmap/scripts/`, then run `nmap --script-updatedb`:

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

Run it with: `nmap --script banner-grab -p 22,80,443 192.168.1.1`

## Reading output like a tester

```bash
nmap -oG scan.txt 192.168.1.0/24        # grepable output
grep "Up$" scan.txt | awk '{print $2}'  # live hosts only
grep "Ports:" scan.txt | grep -o "[0-9]*/open" | sort -u  # unique open ports
nmap -oX scan.xml 192.168.1.1           # XML output, for searchsploit and Metasploit import
```

My workflow after a scan runs like this: open ports, then service versions, then a CVE search for each version (`searchsploit apache 2.4.49`), then I verify each one by hand, then it goes in the report. Anything I could not verify stays out, no matter how interesting it looked.

## What the port states really mean

- **open**: a service answered. Now find out what it is and whether it is patched.
- **closed**: reachable, nothing listening. Still useful. It tells you the host is up and the firewall lets probes through.
- **filtered**: a firewall dropped the probe. The port may be open behind it, so try `-sA`, `-f`, or a different source port before you decide.
- **unfiltered** (ACK scan): reachable, but this scan type cannot tell open from closed. It maps the firewall, not the services.

## Things I got wrong early

- I used to scan everything at `-T5` and wondered why targets stopped responding. I was tripping rate limits, not finding vulnerabilities.
- I used to report version strings as findings. A version string is a hint. The finding is the verified flaw.
- I used to trust `filtered` as "closed". It is not closed, it is unknown, and unknown deserves a second look with different options.
