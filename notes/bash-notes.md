![Advanced Bash Cyber Security Notes — Md Esrafil Hossen](bash-banner.png)

# Advanced Bash Cyber Security Notes

By Md Esrafil Hossen — Cybersecurity Professional, Founder & CEO, Synvora IT

Bash is the first tool I reach for when a test produces logs faster than I can read them. A scanner gives me a list of open ports; Bash tells me who has been knocking on those ports for the last three days, at what hour, from which addresses, and whether the same address tried ten usernames or one username ten thousand times. These are my working notes, gathered from the official Bash manual, the GNU awk manual, and professional incident-response and log-analysis write-ups. Only analyse logs from systems you own or have written permission to test. Every example here uses lab addresses (192.168.1.0/24, 10.10.10.0/24) and a synthetic `auth.log` — replace them with your own lab data.

## How I use Bash in a test

When a test produces logs, I work in this order and I do not skip steps.

```
Collect first (copy the log, hash the copy, never work on the original)
  → Count:     how big is it, what time range, which services
  → Filter:    the exact lines that matter, nothing else
  → Aggregate: by IP, by user, by hour, by status code
  → Threshold: what counts as an attack, written down before I look
  → Correlate: the same IP in SSH, web and firewall logs
  → Report:    the finding, the exact command, the exact output
```

Why this order: a detector I tune after looking at the answer is not a detector, it is a description of one log file. I decide the threshold first — five failures in ten minutes, twenty 404s in a minute — then I run it and accept what it finds, including when it finds nothing. And I never edit the original log. I copy it, hash both copies, and work on the copy, because a log I changed is evidence I destroyed.

## 1. Writing scripts that do not betray you

Most Bash security scripts fail the same way: an unquoted variable splits a filename, a failed command is ignored, or a temporary file is left where another user can replace it. I start every script the same way.

```bash
#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# set -e: stop on the first failed command
# set -u: stop on an unset variable — a typo becomes an error, not an empty string
# set -o pipefail: a pipeline fails if any part of it fails, not just the last one
# IFS: word splitting only on newline and tab, so spaces in filenames survive
```

Quoting is not style, it is correctness. `"$file"` and `$file` are different programs when a filename contains a space, and an attacker who controls a filename controls the unquoted version.

```bash
# Wrong: splits on spaces, expands globs
for f in $(ls *.log); do grep Failed "$f"; done

# Right: the glob is the loop, the variable is quoted
for f in *.log; do
    [ -f "$f" ] || continue
    grep 'Failed password' "$f"
done
```

Temporary files belong in a private directory, created atomically, and removed on every exit path — including Ctrl-C.

```bash
workdir=$(mktemp -d /tmp/logtriage.XXXXXX)
trap 'rm -rf "$workdir"' EXIT INT TERM

# Inside the trap, "$workdir" is quoted and the directory was created
# by mktemp, so nobody else could have planted a symlink there first.
```

Reading input safely: `read` without `-r` eats backslashes, and a `while read` loop in a pipeline runs in a subshell, so variables set inside it vanish when the loop ends.

```bash
# Reads each line whole, backslashes intact, no subshell problem
while IFS= read -r line; do
    printf '%s\n' "$line"
done < /var/log/auth.log

# If I need a pipeline as input, use process substitution, not a pipe
while IFS= read -r ip; do
    echo "checking $ip"
done < <(awk '/Failed password/ {print $11}' /var/log/auth.log | sort -u)
```

Two more rules I never break in a test: never `eval` data that came from a log file, and never run a script I downloaded without reading it first. A log line is attacker-controlled input. The moment it reaches `eval`, `$(...)`, or an unquoted expansion, the log is running code on my machine.

```bash
# Dangerous: a username in the log becomes a command
eval "echo $username"

# Safe: data stays data
printf '%s\n' "$username"
```

## 2. Reading logs fast

Before I analyse anything, I learn the shape of the log: how many lines, what time range, which services appear.

```bash
# Size and range first
wc -l /var/log/auth.log
head -1 /var/log/auth.log
tail -1 /var/log/auth.log

# Which services and message types appear, and how often
awk '{print $5}' /var/log/auth.log | sort | uniq -c | sort -rn | head

# journalctl, when the system uses systemd — same questions, different tool
journalctl --since "2026-12-09 00:00" --until "2026-12-10 00:00" -u ssh --no-pager | wc -l
journalctl -u ssh --since "1 hour ago" --no-pager | grep -i failed
```

`grep` is a filter, not an analysis. I use it to cut the log down, then I use `awk` to count and group.

```bash
# All SSH failures, case-insensitive, with line numbers for the report
grep -in 'failed password' /var/log/auth.log

# Failures in the last hour only — the log timestamp is "Dec 10 05:12:44"
awk -v d="$(date '+%b %e')" '$0 ~ "^" d {print}' /var/log/auth.log | grep 'Failed password'

# Follow a live log during a test, showing only what matters
tail -F /var/log/auth.log | grep --line-buffered 'Failed password'
```

`--line-buffered` matters: without it, `grep` in a pipeline buffers its output and the "live" feed arrives minutes late. During a test, minutes late is useless.

`sort` and `uniq` are the cheapest aggregation I have, but `uniq` only counts adjacent duplicates — sort first, always.

```bash
# Top 10 source IPs for SSH failures
grep 'Failed password' /var/log/auth.log \
  | awk '{print $11}' \
  | sort | uniq -c | sort -rn | head -10

# Same, but counting distinct usernames per IP — a different question
grep 'Failed password' /var/log/auth.log \
  | awk '{print $11, $9}' \
  | sort -u | awk '{print $1}' | sort | uniq -c | sort -rn | head -10
```

## 3. awk: the log analyst's real tool

`awk` reads a line, splits it into fields, and lets me test and count. The whole skill is knowing which field is which. A typical `auth.log` line looks like this:

```
Dec 10 05:12:44 kali sshd[1234]: Failed password for invalid user admin from 192.168.1.50 port 51234 ssh2
```

Fields: `$1` month, `$2` day, `$3` time, `$5` service, `$9` username (or `$11` when "invalid user" is present — the field number shifts, which is the classic trap), `$11`/`$13` IP. I never trust a fixed field number for the username. I match the pattern instead.

```bash
# Failed SSH logins per IP — the IP always follows the word "from"
awk '/Failed password/ {for (i=1; i<=NF; i++) if ($i == "from") print $(i+1)}' \
  /var/log/auth.log | sort | uniq -c | sort -rn

# Failed logins per username — the user always follows "for" ("for root", "for invalid user admin")
awk '/Failed password/ {
  user = ""; ip = ""
  for (i=1; i<=NF; i++) {
    # "for invalid user admin" -> admin is three fields after "for";
    # "for root" -> root is one field after "for"
    if ($i == "for") user = ($(i+1) == "invalid") ? $(i+3) : $(i+1)
    if ($i == "from") ip = $(i+1)
  }
  print user, ip
}' /var/log/auth.log | sort | uniq -c | sort -rn | head -20

# Accepted logins, same extraction — who got in, from where, when
awk '/Accepted password|Accepted publickey/ {
  for (i=1; i<=NF; i++) {
    if ($i == "for") user = $(i+1)
    if ($i == "from") ip = $(i+1)
  }
  print $1, $2, $3, user, ip
}' /var/log/auth.log
```

Associative arrays turn `awk` into a full counter in one pass — no `sort | uniq` pipeline, and I can apply a threshold inside the same program.

```bash
# IPs with more than 10 failures — threshold applied inside awk
awk '/Failed password/ {
  for (i=1; i<=NF; i++) if ($i == "from") count[$(i+1)]++
}
END {
  for (ip in count)
    if (count[ip] > 10) print count[ip], ip
}' /var/log/auth.log | sort -rn

# Failures per hour — the hour is the first two characters of $3
awk '/Failed password/ {split($3, t, ":"); hour[$1" "$2" "t[1]]++}
END {for (h in hour) print hour[h], h}' /var/log/auth.log | sort -k2,2 -k3,3n

# Success after many failures from the same IP — the sequence that matters most
awk '/Failed password/ {for (i=1; i<=NF; i++) if ($i == "from") fail[$(i+1)]++}
     /Accepted/ {for (i=1; i<=NF; i++) if ($i == "from") {
       ip = $(i+1)
       if (fail[ip] > 5) print "SUCCESS AFTER", fail[ip], "FAILURES:", $0
     }}' /var/log/auth.log
```

That last pattern — a success that follows a burst of failures — is the one finding I always report first. A thousand failures with no success is noise. One success after fifty failures is a compromised account until proven otherwise.

Time windows need real time arithmetic, not string comparison. `awk`'s `mktime` converts a log timestamp into epoch seconds, and then a window is subtraction.

```bash
# Failures in a sliding 10-minute window, per IP
# Log year is not in the line, so I supply it: 2026 here, from the file's year
awk -v year=2026 '
/Failed password/ {
  for (i=1; i<=NF; i++) if ($i == "from") ip = $(i+1)
  split($3, t, ":")
  # mktime needs numeric months; map the name first
  m = index("JanFebMarAprMayJunJulAugSepOctNovDec", $1)
  month = int((m + 2) / 3)
  now = mktime(year" "month" "$2" "t[1]" "t[2]" "t[3])
  print now, ip
}' /var/log/auth.log | sort -n > /tmp/fail-times.txt
```

With epoch times in a file, the window check is a second pass: for each IP, count how many of its failures fall within 600 seconds of each other. I do that in the detector script in section 8, not in a one-liner — one-liners are for looking, scripts are for deciding.

## 4. sed: extraction and normalisation

`sed` edits a stream. I use it for three jobs: cutting a field out of a messy line, normalising a value so it can be counted, and masking data I must not put in a report.

```bash
# Extract every IPv4 address from any log, one per line
grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' /var/log/auth.log | sort -u

# Extract requested URLs from an Apache access log (field 7 is the path)
awk '{print $7}' /var/log/apache2/access.log | sort | uniq -c | sort -rn | head -20

# Normalise URLs before counting: /user/123 and /user/456 are the same probe
sed -E 's/[0-9]+/N/g' /var/log/apache2/access.log \
  | awk '{print $7}' | sort | uniq -c | sort -rn | head -20

# Mask the last octet of client IPs in a report copy — never publish real IPs
sed -E 's/([0-9]+\.[0-9]+\.[0-9]+)\.[0-9]+/\1.0/g' report.txt > report-masked.txt

# Delete the lines I have already triaged, keeping the rest
sed -i '/192\.168\.1\.50/d' triage-queue.txt
```

The `-E` flag is extended regex — no backslash soup. And `sed -i` edits in place, so I only ever run it on a copy, never on the original log.

## 5. Brute-force detection: what counts as an attack

A brute-force attack is not "many failures". It is many failures with a shape. I check four shapes before I call anything a brute force:

```bash
# Shape 1 — one IP, one user, many failures: a password guesser
awk '/Failed password/ {
  user = ""; ip = ""
  for (i=1; i<=NF; i++) {
    # "for invalid user admin" -> admin is three fields after "for";
    # "for root" -> root is one field after "for"
    if ($i == "for") user = ($(i+1) == "invalid") ? $(i+3) : $(i+1)
    if ($i == "from") ip = $(i+1)
  }
  key = ip " " user; count[key]++
}
END {for (k in count) if (count[k] > 20) print count[k], k}' /var/log/auth.log

# Shape 2 — one IP, many users, few failures each: password spraying
# The attacker tries one common password against many accounts
awk '/Failed password/ {
  user = ""; ip = ""
  for (i=1; i<=NF; i++) {
    # "for invalid user admin" -> admin is three fields after "for";
    # "for root" -> root is one field after "for"
    if ($i == "for") user = ($(i+1) == "invalid") ? $(i+3) : $(i+1)
    if ($i == "from") ip = $(i+1)
  }
  pair[ip, user] = 1; users[ip]++
}
END {
  for (ip in users) {
    # count distinct users per IP properly: users[] overcounts repeats,
    # so this is a first-pass filter — confirm with sort -u below
    if (users[ip] > 10) print ip, "tried", users[ip], "user attempts"
  }
}' /var/log/auth.log

# Shape 2, done correctly — distinct usernames per IP
grep 'Failed password' /var/log/auth.log \
  | awk '{u=""; ip=""; for (i=1; i<=NF; i++) {if ($i=="for") u=(($(i+1)=="invalid") ? $(i+3) : $(i+1)); if ($i=="from") ip=$(i+1)} print ip, u}' \
  | sort -u | awk '{print $1}' | sort | uniq -c | sort -rn | head
```

The second version is the honest one. The first version counts attempts, not distinct users, and an attacker trying `admin` fifty times is not spraying. I keep both in my notes because the wrong version is the mistake I actually made once, and the correction is the lesson: count the thing you claim to count.

```bash
# Shape 3 — many IPs, one user: a distributed attack, or a botnet
# No single IP crosses the threshold, but the user does
awk '/Failed password/ {
  user = ""; ip = ""
  for (i=1; i<=NF; i++) {
    # "for invalid user admin" -> admin is three fields after "for";
    # "for root" -> root is one field after "for"
    if ($i == "for") user = ($(i+1) == "invalid") ? $(i+3) : $(i+1)
    if ($i == "from") ip = $(i+1)
  }
  count[user]++; ips[user, ip] = 1
}
END {
  for (u in count)
    if (count[u] > 50) {
      n = 0; for (k in ips) {split(k, p, SUBSEP); if (p[1] == u) n++}
      print count[u], "failures for user", u, "from", n, "distinct IPs"
    }
}' /var/log/auth.log

# Shape 4 — slow and low: few failures per hour, for days
# Per-day counts per IP catch what per-hour thresholds miss
awk '/Failed password/ {
  for (i=1; i<=NF; i++) if ($i == "from") ip = $(i+1)
  count[$1" "$2" "ip]++
}
END {for (k in count) if (count[k] >= 3) print count[k], k}' /var/log/auth.log \
  | sort -rn | head -20
```

Thresholds are a policy decision, not a discovery. Mine, for a lab SSH server: 5 failures in 10 minutes from one IP is a block; 10 distinct users from one IP in an hour is a block; any success after 5 failures is an incident, not a block. I write the threshold in the script as a named variable at the top, so the next person can see it and argue with it.

False positives I check before blocking anything: a monitoring system that logs in every minute, a colleague with a stale key, a cron job with an expired password. I check by looking at what the "attacker" did when it succeeded — a monitor never opens a shell, a colleague's IP is in the asset list, a cron job fails at exactly the same minute every hour.

```bash
# Is the failure pattern regular? Same minute every hour = automation, not a person
awk '/Failed password/ {
  for (i=1; i<=NF; i++) if ($i == "from") ip = $(i+1)
  split($3, t, ":"); print ip, t[2]
}' /var/log/auth.log | sort | uniq -c | sort -rn | head
```

## 6. Web logs: the same questions, different fields

An Apache combined log line:

```
192.168.1.50 - - [10/Dec/2026:05:12:44 +0600] "GET /admin/login.php HTTP/1.1" 404 512 "-" "curl/8.0"
```

Fields: `$1` IP, `$4` time in brackets, `$6` method, `$7` path, `$9` status, `$12` user-agent in quotes. Quoted fields break naive field numbers, so I extract with a regex or with `awk -F'"'`.

```bash
# Top status codes — a flood of 404s is a scanner mapping the site
awk '{print $9}' /var/log/apache2/access.log | sort | uniq -c | sort -rn

# 404s by path — what the scanner was looking for
awk '$9 == 404 {print $7}' /var/log/apache2/access.log \
  | sort | uniq -c | sort -rn | head -20

# 404s by IP — who was scanning
awk '$9 == 404 {print $1}' /var/log/apache2/access.log \
  | sort | uniq -c | sort -rn | head -10

# Requests per IP overall, and how many were errors
awk '{total[$1]++; if ($9 >= 400) err[$1]++}
END {for (ip in total) if (err[ip] / total[ip] > 0.5 && total[ip] > 20) print ip, total[ip], "requests,", err[ip], "errors"}' \
  /var/log/apache2/access.log | sort -rn

# SQL injection probes in the URL — look for the patterns, then read the lines
grep -Ei "(union.+select|or\+1=1|' or |%27|%22|select.+from|drop\+table)" \
  /var/log/apache2/access.log | head -20

# Directory traversal probes
grep -E '(\.\./|%2e%2e|/etc/passwd|/proc/self)' /var/log/apache2/access.log | head -20

# User-agents — one agent doing all the requests is a script, not a browser
awk -F'"' '{print $6}' /var/log/apache2/access.log \
  | sort | uniq -c | sort -rn | head -10
```

A scanner is easy to spot once the URLs are normalised: `/wp-admin`, `/phpmyadmin`, `/.env`, `/config.php` on a site that runs none of those is not a user mistyping, it is a tool working through a wordlist. The response code tells me whether it found anything — 404 everywhere means it found nothing, 200 on `/backup.zip` means I have a real problem.

## 7. JSON logs with jq

Modern services log JSON, one object per line. `grep` on JSON is guessing; `jq` reads the structure.

```bash
# Failed logins from a JSON auth log: {"time": "...", "user": "...", "ip": "...", "result": "failed"}
jq -r 'select(.result == "failed") | .ip' /var/log/app/auth.jsonl \
  | sort | uniq -c | sort -rn | head -10

# Failures per user, per hour
jq -r 'select(.result == "failed") | [.time[0:13], .user] | @tsv' /var/log/app/auth.jsonl \
  | sort | uniq -c | sort -rn | head -20

# The same sliding-window question, in jq: group failures by IP and count
jq -s 'group_by(.ip) | map({ip: .[0].ip, failures: length}) | sort_by(-.failures) | .[0:10]' \
  /var/log/app/auth.jsonl

# Combine jq with Bash: jq extracts, Bash decides
jq -r 'select(.result == "failed") | .ip' /var/log/app/auth.jsonl \
  | sort | uniq -c | awk '$1 > 10 {print $2}' > blocklist.txt
```

`jq -s` slurps the whole file into memory — fine for a day of logs, wrong for a month. For large files I stream with `jq -c` and let `sort | uniq -c` do the counting, the same as with text logs.

## 8. A complete detector: auth.log to report and blocklist

This is the script I actually run in my lab. It reads an `auth.log`, applies the thresholds from section 5, and writes two files: a human report and a blocklist. It blocks nothing by itself — blocking is a separate, deliberate step in section 9's notes, because a detector that writes firewall rules on its own is a denial-of-service tool waiting for a false positive.

```bash
#!/usr/bin/env bash
# ssh-brute-detect.sh — detect SSH brute force in auth.log
# Usage: ./ssh-brute-detect.sh /var/log/auth.log [report-dir]
# Lab use only, on logs from systems you own or have permission to test.
set -euo pipefail

LOG="${1:?usage: $0 /path/to/auth.log [report-dir]}"
OUT="${2:-./ssh-report-$(date +%Y%m%d)}"
mkdir -p "$OUT"

# Thresholds — policy, written down where anyone can see them
FAIL_THRESHOLD=10        # failures from one IP to flag it
SPRAY_USERS=10           # distinct users from one IP to flag spraying
WINDOW_MINUTES=10        # window for the burst check (informational)
REPORT="$OUT/report.txt"
BLOCKLIST="$OUT/blocklist.txt"
: > "$REPORT"; : > "$BLOCKLIST"

{
  echo "SSH brute-force report — $(date '+%Y-%m-%d %H:%M %Z')"
  echo "Log: $LOG"
  echo "Thresholds: $FAIL_THRESHOLD failures/IP, $SPRAY_USERS distinct users/IP"
  echo
} >> "$REPORT"

# --- Pass 1: failures per IP, with distinct users per IP ---
awk '/Failed password/ {
  user = ""; ip = ""
  for (i=1; i<=NF; i++) {
    # "for invalid user admin" -> admin is three fields after "for";
    # "for root" -> root is one field after "for"
    if ($i == "for") user = ($(i+1) == "invalid") ? $(i+3) : $(i+1)
    if ($i == "from") ip = $(i+1)
  }
  fail[ip]++
  seen[ip, user] = 1
}
END {
  for (ip in fail) {
    n = 0
    for (k in seen) { split(k, p, SUBSEP); if (p[1] == ip) n++ }
    print fail[ip], n, ip
  }
}' "$LOG" | sort -rn > "$OUT/per-ip.txt"

# Flag IPs over either threshold
awk -v ft="$FAIL_THRESHOLD" -v su="$SPRAY_USERS" \
  '$1 > ft || $2 > su {print $3}' "$OUT/per-ip.txt" | sort -u > "$BLOCKLIST"

{
  echo "== Flagged IPs =="
  join -j 1 <(sort "$BLOCKLIST") <(sort -k3 "$OUT/per-ip.txt") 2>/dev/null || true
  echo
  echo "== Top 10 failure sources =="
  head -10 "$OUT/per-ip.txt"
  echo
  echo "== Success after 5+ failures (investigate first) =="
} >> "$REPORT"

awk '/Failed password/ {for (i=1; i<=NF; i++) if ($i == "from") fail[$(i+1)]++}
     /Accepted/ {for (i=1; i<=NF; i++) if ($i == "from") {
       ip = $(i+1)
       if (fail[ip] > 5) print "SUCCESS AFTER", fail[ip], "FAILURES:", $0
     }}' "$LOG" >> "$REPORT"

{
  echo
  echo "== Most-targeted usernames =="
} >> "$REPORT"

awk '/Failed password/ {
  user = ""
  for (i=1; i<=NF; i++)
    if ($i == "for") user = ($(i+1) == "invalid") ? $(i+3) : $(i+1)
  if (user != "") count[user]++
}
END {for (u in count) print count[u], u}' "$LOG" | sort -rn | head -10 >> "$REPORT"

echo "Report: $REPORT"
echo "Blocklist ($(wc -l < "$BLOCKLIST") IPs): $BLOCKLIST"
echo "Review the report before blocking anything."
```

What this script deliberately does not do: it does not call `iptables`, `ufw`, or `fail2ban-client`. The step from "flagged" to "blocked" needs a human who has checked for the monitoring host, the colleague, and the cron job. In my lab, blocking is a separate command I run after reading the report:

```bash
# Only after reading the report — one IP at a time, with a note of why
while IFS= read -r ip; do
    sudo ufw deny from "$ip" to any port 22 comment "SSH brute force $(date +%Y-%m-%d)"
done < ssh-report-20261210/blocklist.txt

# And the unblock, because every block needs a way back
sudo ufw delete deny from 192.168.1.50 to any port 22
```

On a real server I prefer fail2ban over a hand-rolled blocklist: it already handles the sliding window, the unblock timer, and the log rotation that breaks naive scripts. My detector is for triage and reporting; fail2ban is for enforcement.

```bash
# fail2ban: what is it actually doing right now
sudo fail2ban-client status sshd
sudo fail2ban-client get sshd banip --with-time
```

## 9. Speed: parallelism and timeouts

A detector that takes an hour to run on a day of logs is a detector I will stop running. Three techniques keep it fast: do the counting in one `awk` pass instead of five pipelines, split big files before processing them, and never let one slow host block the whole scan.

```bash
# Split a 10 GB log by day first, then analyse only the day that matters
awk '{print > ("/tmp/by-day/auth-" $1 "-" $2 ".log")}' /var/log/auth.log

# Or split by size for parallel processing
split -l 1000000 /var/log/auth.log /tmp/chunk-

# Count failures in each chunk in parallel, then add the counts up
ls /tmp/chunk-* | xargs -P 4 -I{} sh -c \
  "grep -c 'Failed password' {} | sed 's/^/{}: /'" > /tmp/chunk-counts.txt

# Port-scan a lab subnet in parallel — 10 at a time, 2 seconds per host max
cat lab-hosts.txt | xargs -P 10 -I{} timeout 2 bash -c \
  'echo -n "{}: "; nc -zv -w 1 {} 22 2>&1 | grep -o "succeeded\|failed"'

# The same idea for checking many log files at once
find /var/log -name 'auth.log*' -type f -print0 \
  | xargs -0 -P 4 -I{} sh -c 'echo "== {}"; grep -c "Failed password" {}'
```

`timeout` is the most underused security command in Bash. Every network call in a script gets one. A script that hangs on a dead host at 3 a.m. is a script that never finishes, and a scan that never finishes produces no report.

```bash
# Every network probe, wrapped: 5 seconds, then move on
timeout 5 bash -c 'echo > /dev/tcp/192.168.1.10/22' && echo "22 open" || echo "22 closed or timed out"
```

`/dev/tcp` is a Bash feature, not a real device — it opens a TCP connection from inside the shell, with no external tool. It is a check, not a scan: one port, one host, and I use Nmap when I need a real scan.

## 10. From alert to evidence: triage without destroying the log

A finding is not finished when the detector flags it. It is finished when I can show, in order: the first failure, the burst, the success if there was one, and what happened after the success.

```bash
# Everything one IP did, in time order — the whole story on one screen
grep '192.168.1.50' /var/log/auth.log | sort -k1,1M -k2,2n -k3,3

# What happened in the 10 minutes after the first success from that IP
awk '/Accepted/ && /192\.168\.1\.50/ {print; exit}' /var/log/auth.log

# Preserve the evidence before I do anything else
cp /var/log/auth.log /tmp/evidence-auth-20261210.log
sha256sum /var/log/auth.log /tmp/evidence-auth-20261210.log | tee /tmp/evidence-hash.txt

# Correlate: the same IP in the web log and the firewall log
grep '192.168.1.50' /var/log/apache2/access.log | head -20
grep '192.168.1.50' /var/log/ufw.log | head -20
```

If the same IP appears in SSH failures, then in a web 404 scan, then in a successful SSH login, that is one incident with three chapters, not three separate alerts. I write it up as one finding, with the exact commands and output that produced each chapter, so the next person can re-run every step and get the same answer.

## 11. Common failures and fixes

**The field number moved.** "Failed password for invalid user admin" and "Failed password for root" put the username and IP in different fields. Fix: match on the words "for" and "from", never on a fixed field number. Section 3 shows how.

**`uniq -c` counted 1 for everything.** `uniq` only counts adjacent duplicates. Fix: `sort` first, always, before `uniq -c`.

**The pipeline swallowed the error.** `grep pattern missing.log | wc -l` prints 0 and exits 0, even though the file does not exist. Fix: `set -o pipefail`, and check the file exists before the pipeline.

**The detector flagged the monitoring host.** A Nagios or Zabbix check logs in every minute and fails when its key rotates. Fix: an allowlist file, checked before the blocklist is written, and a comment in the report saying which IPs were excluded and why.

**The log rotated mid-analysis.** `auth.log` became `auth.log.1` at midnight and my counts split across two files. Fix: analyse `auth.log*` together with `cat` or `zgrep` for the compressed ones, and record which files were included.

```bash
# All rotated logs, compressed and not, in one pass
zgrep -h 'Failed password' /var/log/auth.log* \
  | awk '{for (i=1; i<=NF; i++) if ($i=="from") print $(i+1)}' \
  | sort | uniq -c | sort -rn | head -10
```

**Timestamps do not compare as strings.** "Dec 9" sorts after "Dec 10" as text, and "05:12" is not comparable to "5:12". Fix: convert to epoch with `mktime` or `date -d`, compare numbers.

**I blocked an IP and the attack continued.** The attacker has more addresses, or the attack is distributed. Fix: block the behaviour, not the address — rate-limit the service, require key-only login, and look at the targeted usernames instead of the source IPs. Section 5, shape 3.


## 12. Shell internals a researcher must actually know

Most people use Bash as a command launcher. A researcher uses it as a
programmable interface to the operating system: file descriptors, signals,
process trees, job control, redirections, and the exact order in which the
shell expands a line before anything runs. When a script behaves strangely,
the explanation is almost always in that expansion order.

### 12.1 The expansion order, and why it decides security

Bash processes a command line in a fixed sequence:

```
brace expansion          {a,b,c}          -> a b c
tilde expansion          ~/notes          -> /home/user/notes
parameter expansion      $var, ${var:-x}
command substitution     $(date)
arithmetic expansion     $((2 + 3))
word splitting           unquoted $var splits on IFS
pathname expansion       *.log expands to matching files
quote removal            the quotes themselves disappear
```

Two security consequences follow directly. First, an unquoted variable is
split and then glob-expanded, so a filename like `*` or `-rf` inside data
becomes an argument. Second, command substitution runs before the outer
command, so data that reaches `$(...)` or backticks is code execution, not
data. Every quoting rule in section 1 is a consequence of this list.

```bash
# Parameter expansion forms I use daily in detection scripts
name="auth.log.2026-12-12.gz"
echo "${name%.gz}"        # strip shortest suffix  -> auth.log.2026-12-12
echo "${name##*.}"        # strip longest prefix   -> gz
echo "${name%%.*}"        # strip longest suffix   -> auth
echo "${name/auth/secure}" # replace first match   -> secure.log.2026-12-12.gz
echo "${#name}"           # length
echo "${name^^}"          # upper case (Bash 4+)
echo "${name,,}"          # lower case

# Defaults and guards
log="${1:-/var/log/auth.log}"          # default if unset or empty
: "${TARGET:?TARGET must be set}"      # abort with message if unset
count="${count:-0}"
```

### 12.2 Arrays and associative arrays

Indexed arrays hold ordered evidence lists. Associative arrays (Bash 4+)
hold counters and maps without leaving the shell — useful when awk would
need a second pass to hand results back.

```bash
declare -a evidence=()
evidence+=("auth.log")
evidence+=("access.log")
printf '%s\n' "${evidence[@]}"     # each element, quoted, spaces survive
echo "files: ${#evidence[@]}"      # element count

declare -A failures=()
while IFS= read -r ip; do
    failures["$ip"]=$(( ${failures["$ip"]:-0} + 1 ))
done < <(awk '/Failed password/ {for(i=1;i<=NF;i++) if($i=="from") print $(i+1)}' /var/log/auth.log)

for ip in "${!failures[@]}"; do
    printf '%s %s\n' "${failures[$ip]}" "$ip"
done | sort -rn | head -10
```

The `while` loop reads from process substitution, not a pipeline, so the
associative array survives after the loop. In a pipeline the loop would run
in a subshell and the counts would vanish — the single most common Bash
data-loss bug in analyst scripts.

### 12.3 File descriptors beyond 0, 1, 2

A researcher script often needs several streams at once: results, errors,
and a progress log that must not pollute the results.

```bash
#!/usr/bin/env bash
set -euo pipefail
exec 3>results.txt        # fd 3: findings
exec 4>errors.txt         # fd 4: problems
exec 5>&1                 # fd 5: saved copy of stdout

while IFS= read -r ip; do
    if timeout 2 bash -c "echo > /dev/tcp/$ip/22" 2>/dev/null; then
        echo "$ip ssh-open" >&3
    else
        echo "$ip no-answer" >&4
    fi
    echo "checked $ip" >&5
done < lab-hosts.txt

exec 3>&- 4>&- 5>&-
```

Reading from two files in lockstep uses the same idea:

```bash
while IFS= read -r host <&3 && IFS= read -r owner <&4; do
    printf '%s owned by %s\n' "$host" "$owner"
done 3<hosts.txt 4<owners.txt
```

### 12.4 Signals, traps, and cleanup that always runs

A long scan will be interrupted. The question is whether it leaves partial
evidence labelled as partial, or a half-written report that looks complete.

```bash
#!/usr/bin/env bash
set -euo pipefail
workdir=$(mktemp -d /tmp/triage.XXXXXX)
partial=1
cleanup() {
    if [ "$partial" -eq 1 ]; then
        echo "INTERRUPTED — results in $workdir are partial" >&2
    else
        rm -rf "$workdir"
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ... work ...
partial=0
```

Exit codes carry meaning: 130 is Ctrl-C (128+2), 143 is SIGTERM (128+15).
A wrapper script or scheduler can tell "interrupted" from "failed" only if
the script preserves that distinction instead of exiting 1 for everything.

### 12.5 Job control and controlled parallelism

Unbounded parallelism is a self-inflicted denial of service. I cap workers
and collect every exit status.

```bash
#!/usr/bin/env bash
set -uo pipefail   # note: no -e, one host failing must not kill the sweep
max_jobs=8
declare -a pids=()

check_host() {
    local host="$1"
    timeout 3 bash -c "echo > /dev/tcp/$host/22" 2>/dev/null \
        && echo "$host 22 open" || echo "$host 22 closed-or-filtered"
}

while IFS= read -r host; do
    check_host "$host" &
    pids+=($!)
    # throttle: wait until fewer than max_jobs are running
    while [ "$(jobs -rp | wc -l)" -ge "$max_jobs" ]; do
        wait -n || true
    done
done < lab-hosts.txt

for pid in "${pids[@]}"; do wait "$pid" || true; done
echo "sweep complete"
```

`wait -n` waits for the next job to finish. Without throttling, a list of
ten thousand hosts becomes ten thousand processes, and the analyst machine
becomes the incident.

### 12.6 Functions, local scope, and return discipline

```bash
#!/usr/bin/env bash
set -euo pipefail

log_msg() { printf '%s [%s] %s\n' "$(date '+%F %T')" "$1" "$2" >&2; }

count_failures() {
    local logfile="$1" ip="$2"
    # local keeps ip/logfile out of the caller's namespace
    grep -c "Failed password.*from $ip " "$logfile" || true
}

main() {
    local logfile="${1:?usage: $0 auth.log}"
    [ -r "$logfile" ] || { log_msg ERROR "cannot read $logfile"; return 2; }
    log_msg INFO "analysing $logfile"
    grep 'Failed password' "$logfile" \
      | awk '{for(i=1;i<=NF;i++) if($i=="from") print $(i+1)}' \
      | sort | uniq -c | sort -rn | head -10
}

main "$@"
```

Rules I keep: functions take arguments, never read globals silently;
results go to stdout, diagnostics to stderr; a function returns a status,
and only the main body decides whether that status ends the program.

### 12.7 Argument parsing with getopts

```bash
#!/usr/bin/env bash
set -euo pipefail
threshold=10
window=600
while getopts ":t:w:h" opt; do
    case "$opt" in
        t) threshold="$OPTARG" ;;
        w) window="$OPTARG" ;;
        h) echo "usage: $0 [-t threshold] [-w window-seconds] auth.log"; exit 0 ;;
        :) echo "option -$OPTARG needs a value" >&2; exit 2 ;;
        \?) echo "unknown option -$OPTARG" >&2; exit 2 ;;
    esac
done
shift $((OPTIND - 1))
logfile="${1:?auth.log required}"
echo "threshold=$threshold window=${window}s log=$logfile"
```

The leading `:` in the option string puts getopts in silent mode so the
script prints its own errors. A detector whose threshold cannot be set
from the command line will be edited in place during an incident, badly.

## 13. Regular expressions: ERE, PCRE, and honest matching

`grep -E` uses extended regular expressions. `grep -P` uses Perl-compatible
expressions where available. The difference matters for lookarounds and
non-greedy matching, and a pattern that silently matches nothing is a
detector that reports "all clear" forever.

```bash
# ERE: alternation, grouping, intervals
grep -E 'Failed password for (invalid user )?[a-z_][a-z0-9_-]* from' /var/log/auth.log

# Anchoring: a pattern that can match anywhere matches surprises
grep -E '^Dec 1[0-9] .*sshd\[[0-9]+\]: Failed' /var/log/auth.log

# Word boundaries stop 192.168.1.5 matching inside 192.168.1.50
grep -w '192.168.1.5' /var/log/auth.log
grep -E '\b192\.168\.1\.5\b' /var/log/auth.log

# PCRE lookahead: lines where a success follows the word Accepted
grep -P 'Accepted (?=password|publickey)' /var/log/auth.log

# Case-insensitive probe patterns in web logs, counted by path
grep -Ei '(union[[:space:]]+select|sleep\(|benchmark\(|information_schema)' \
  /var/log/apache2/access.log | awk '{print $7}' | sort | uniq -c | sort -rn
```

Every detection pattern gets a positive test and a negative test before I
trust it: a line it must match, and a similar line it must not match. A
pattern tested only against the attack it was written for is a story, not
a detector.

```bash
# Pattern self-test, run before the real scan
pattern='Failed password for (invalid user )?[a-z]+ from'
echo 'Dec 10 05:12:44 kali sshd[1]: Failed password for invalid user admin from 192.168.1.50 port 1 ssh2' \
  | grep -Eq "$pattern" && echo "positive test passed"
echo 'Dec 10 05:12:44 kali sshd[1]: Accepted password for admin from 192.168.1.50 port 1 ssh2' \
  | grep -Eq "$pattern" || echo "negative test passed"
```

## 14. Time: the field every log lies about

Log timestamps omit the year, mix timezones, and occasionally run backwards
when a clock is corrected. Correlation across hosts is impossible until
every timestamp is epoch seconds in one timezone.

```bash
# Convert common formats to epoch
date -d '2026-12-10 05:12:44' +%s
date -d '10/Dec/2026:05:12:44 +0600' +%s
date -u -d @1797000000 '+%F %T UTC'

# auth.log has no year: supply it, and watch the December/January boundary
# A January line in a file rotated in December belongs to the next year.
awk -v year=2026 '
/Failed password/ {
  split($3, t, ":")
  m = index("JanFebMarAprMayJunJulAugSepOctNovDec", $1)
  month = int((m + 2) / 3)
  epoch = mktime(year" "month" "$2" "t[1]" "t[2]" "t[3])
  print epoch, $0
}' /var/log/auth.log | sort -n | head
```

Clock skew is itself a finding. If the web server is four minutes ahead of
the SSH server, an attack sequence reconstructed naively appears to run
backwards, and the report will claim the login happened before the scan.
I record each host's offset against a known-good clock before correlating.

```bash
# Compare a host clock with local time over SSH (lab hosts only)
for host in 192.168.1.10 192.168.1.11; do
    remote=$(timeout 5 ssh -o BatchMode=yes "$host" 'date +%s' 2>/dev/null || echo fail)
    echo "$host remote=$remote local=$(date +%s)"
done
```

## 15. The exact sliding window

Section 5 used totals. A burst detector needs a real sliding window: for
each failure, count how many failures from the same IP fall in the previous
N seconds. This is the detector fail2ban implements; writing it once by
hand teaches exactly what its parameters mean.

```bash
#!/usr/bin/env bash
# sliding-window.sh — flag IPs with >= THRESHOLD failures in WINDOW seconds
# Input: auth.log. Output: epoch, ip, count-in-window for each flagged event.
set -euo pipefail
LOG="${1:?usage: $0 auth.log [threshold] [window-seconds]}"
THRESHOLD="${2:-5}"
WINDOW="${3:-600}"

awk -v year=2026 '
/Failed password/ {
  for (i=1; i<=NF; i++) if ($i == "from") ip = $(i+1)
  split($3, t, ":")
  m = index("JanFebMarAprMayJunJulAugSepOctNovDec", $1)
  month = int((m + 2) / 3)
  print mktime(year" "month" "$2" "t[1]" "t[2]" "t[3]), ip
}' "$LOG" | sort -n | awk -v th="$THRESHOLD" -v win="$WINDOW" '
{
  epoch = $1; ip = $2
  # keep a queue of recent epochs per IP as a space-separated string
  q[ip] = q[ip] " " epoch
  n = split(q[ip], times, " ")
  kept = ""; count = 0
  for (j = 1; j <= n; j++) {
    if (times[j] != "" && epoch - times[j] < win) {
      kept = kept " " times[j]; count++
    }
  }
  q[ip] = kept
  if (count >= th) print epoch, ip, count
}'
```

The queue is pruned on every event, so memory stays proportional to the
window, not the log. The comparison is `< win`, not `<= win`: an event
exactly 600 seconds after the first is outside a 10-minute window that
starts at the first event. Off-by-one choices like this are policy, and I
write them in the script where a reviewer can challenge them.

Testing this detector needs synthetic data with known answers:

```bash
# Six failures inside 5 minutes must flag at threshold 5; one an hour later must not
cat > /tmp/test-auth.log <<'EOF'
Dec 10 05:00:00 kali sshd[1]: Failed password for root from 192.168.1.50 port 1 ssh2
Dec 10 05:01:00 kali sshd[1]: Failed password for root from 192.168.1.50 port 2 ssh2
Dec 10 05:02:00 kali sshd[1]: Failed password for root from 192.168.1.50 port 3 ssh2
Dec 10 05:03:00 kali sshd[1]: Failed password for root from 192.168.1.50 port 4 ssh2
Dec 10 05:04:00 kali sshd[1]: Failed password for root from 192.168.1.50 port 5 ssh2
Dec 10 05:05:00 kali sshd[1]: Failed password for root from 192.168.1.50 port 6 ssh2
Dec 10 06:30:00 kali sshd[1]: Failed password for root from 192.168.1.50 port 7 ssh2
EOF
./sliding-window.sh /tmp/test-auth.log 5 600
# Expected: flags at 05:04 (count 5) and 05:05 (count 6); nothing at 06:30
```


## 16. Statistics for analysts: baselines, z-scores, entropy

Thresholds catch volume. Statistics catch shape: the host that suddenly
talks ten times more than its own history, the username field with random
characters, the connection that repeats every 60 seconds with machine
regularity. Bash plus awk computes all of it.

### 16.1 Mean, variance, and the z-score

```bash
# Requests per hour from a web log, then flag hours > 3 standard deviations
awk '{split($4, a, ":"); hour[substr(a[1],2)" "a[2]]++}
END {for (h in hour) print hour[h], h}' /var/log/apache2/access.log \
| awk '{x[NR] = $1; sum += $1}
END {
  mean = sum / NR
  for (i = 1; i <= NR; i++) var += (x[i] - mean) ^ 2
  sd = sqrt(var / NR)
  printf "hours=%d mean=%.1f sd=%.1f\n", NR, mean, sd
  for (i = 1; i <= NR; i++)
    if (sd > 0 && (x[i] - mean) / sd > 3)
      printf "SPIKE count=%d z=%.2f\n", x[i], (x[i] - mean) / sd
}'
```

A z-score is only as honest as its baseline. A baseline that includes the
attack inflates the standard deviation and hides the spike inside it. I
compute baselines from a window I believe is clean, and I say which window
in the report.

### 16.2 Beacon detection by interval regularity

Malware command-and-control beacons repeat at near-fixed intervals with
small jitter. Human traffic does not. The coefficient of variation
(standard deviation divided by mean) separates them.

```bash
# Input: epoch timestamps of connections to one destination, sorted
# Output: mean interval, sd, coefficient of variation
sort -n conn-times.txt | awk '
NR > 1 { d = $1 - prev; sum += d; sumsq += d * d; n++ }
{ prev = $1 }
END {
  if (n < 5) { print "not enough intervals"; exit }
  mean = sum / n
  var = sumsq / n - mean * mean
  sd = sqrt(var > 0 ? var : 0)
  printf "intervals=%d mean=%.1fs sd=%.1fs cv=%.3f\n", n, mean, sd, (mean ? sd / mean : 0)
  if (mean > 0 && sd / mean < 0.15) print "REGULAR — investigate as possible beacon"
}'
```

A CV under roughly 0.15 over many intervals deserves investigation, but
legitimate updaters, monitoring agents, and NTP also beacon. Regularity is
a reason to look, never a verdict by itself.

### 16.3 Shannon entropy for encoded and generated strings

Base64 payloads, hex strings, and algorithmically generated domains carry
higher character entropy than human text. Entropy is a triage score.

```bash
# Entropy of each hostname in a DNS log extract, highest first
awk '{print $NF}' dns-queries.txt | sort -u | awk '
function entropy(s,   i, c, p, h) {
  for (i = 1; i <= length(s); i++) c[substr(s, i, 1)]++
  h = 0
  for (k in c) { p = c[k] / length(s); h -= p * log(p) / log(2) }
  return h
}
{ printf "%.2f %s\n", entropy($0), $0 }' | sort -rn | head -20
```

Long labels with entropy above roughly 4.0 bits per character, queried
once, returning NXDOMAIN, are a classic generated-domain shape. Short
strings produce noisy entropy, so I apply a minimum length before scoring.

### 16.4 Distinct counting and cardinality

Attack shape often hides in distinct counts, not totals: one IP touching
five hundred distinct URLs, one user logging in from forty distinct
addresses, one host resolving a thousand distinct domains.

```bash
# Distinct URLs per IP, top 10
awk '{print $1, $7}' /var/log/apache2/access.log | sort -u \
  | awk '{print $1}' | sort | uniq -c | sort -rn | head -10

# Distinct source IPs per user in successful logins
awk '/Accepted/ {
  for (i=1;i<=NF;i++) { if ($i=="for") u=$(i+1); if ($i=="from") ip=$(i+1) }
  print u, ip
}' /var/log/auth.log | sort -u | awk '{print $1}' | sort | uniq -c | sort -rn
```

## 17. systemd journal and auditd: the structured sources

Text logs are what services chose to write. The journal and the audit
subsystem record what the system observed, including events no service
logged.

```bash
# Journal: SSH unit, last day, failures only, JSON for jq
journalctl -u ssh --since "24 hours ago" --no-pager -o json \
  | jq -r 'select(.MESSAGE | test("Failed")) | .MESSAGE' | head

# Boot history — unexpected reboots are incident data
journalctl --list-boots --no-pager

# Kernel messages: segfaults, OOM kills, network link changes
journalctl -k --since "24 hours ago" --no-pager | grep -Ei 'segfault|oom|killed process'

# Who logged in, from where, and are they still here
who -a
last -F | head -20
lastb -F 2>/dev/null | head -20    # failed logins, needs privilege
```

auditd records syscalls and file access when rules exist. Reading it well
is a skill of its own; the analyst initials:

```bash
# Recent audit events for authentication
sudo ausearch -m USER_LOGIN,USER_AUTH -ts recent 2>/dev/null | head -40

# File-integrity events if watch rules are configured
sudo ausearch -k integrity -ts today 2>/dev/null | head -40

# Summary report: logins, failures, anomalies
sudo aureport --login --summary 2>/dev/null
sudo aureport --failed --summary 2>/dev/null
```

If auditd is not running, that absence belongs in the hardening report.
A server with no audit trail is a server where the next incident will be
reconstructed from guesses.

## 18. Host triage: accounts, persistence, and privilege

When a host is suspect, I collect the same set every time, in the same
order, into a dated directory, and hash the collection. Consistency is
what makes two collections comparable.

```bash
#!/usr/bin/env bash
# host-triage.sh — read-only collection for a suspect Linux host (lab/owned)
set -uo pipefail
OUT="triage-$(hostname)-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUT"
run() { echo "== $* ==" >> "$OUT/commands.txt"; "$@" > "$OUT/$1.txt" 2>&1 || true; }

run id
run whoami
run uname -a
run uptime
run who -a
run last -F
run ps auxf
run ss -tulpn
run ip a
run ip route
run lsmod
run systemctl list-units --type=service --state=running --no-pager
run systemctl list-timers --all --no-pager
run crontab -l
run mount
run df -h

cp /etc/passwd /etc/group /etc/sudoers "$OUT/" 2>/dev/null || true
ls -la /etc/cron.d /etc/cron.daily /var/spool/cron/crontabs > "$OUT/cron-listing.txt" 2>&1 || true
find /etc/systemd/system -maxdepth 2 -type f -o -type l > "$OUT/systemd-units.txt" 2>&1 || true

(cd "$OUT" && sha256sum ./* > SHA256SUMS.txt 2>/dev/null || true)
echo "collection: $OUT"
```

### 18.1 Account audit

```bash
# Accounts with UID 0 — there should be exactly one
awk -F: '$3 == 0 {print $1, $3, $7}' /etc/passwd

# Accounts with a real shell
awk -F: '$7 ~ /(bash|sh|zsh)$/ {print $1, $3, $6, $7}' /etc/passwd

# Empty password field (second field empty or x with shadow issues)
sudo awk -F: '$2 == "" {print "EMPTY PASSWORD:", $1}' /etc/shadow

# Who can sudo, and how
sudo grep -Ev '^\s*(#|$)' /etc/sudoers /etc/sudoers.d/* 2>/dev/null

# SSH keys present per user — count only, never copy private keys
for d in /home/* /root; do
    [ -f "$d/.ssh/authorized_keys" ] && \
      echo "$d keys=$(grep -c . "$d/.ssh/authorized_keys")"
done
```

### 18.2 Persistence hunting

Attackers persist where the system auto-runs code. I check each location
and compare modification times against the incident window.

```bash
# Cron everywhere
grep -R . /etc/crontab /etc/cron.d /var/spool/cron/crontabs 2>/dev/null | grep -v '^Binary'

# systemd services and timers changed in the last 30 days
find /etc/systemd/system /lib/systemd/system -name '*.service' -o -name '*.timer' \
  -mtime -30 -ls 2>/dev/null

# Shell startup files changed recently
find /home /root -maxdepth 2 \( -name '.bashrc' -o -name '.profile' -o -name '.bash_profile' \) \
  -mtime -30 -ls 2>/dev/null

# LD_PRELOAD and linker tricks
cat /etc/ld.so.preload 2>/dev/null || echo "no ld.so.preload"
env | grep -i preload || echo "no preload in environment"

# Recently modified executables in system paths
find /usr/bin /usr/sbin /bin /sbin -type f -mtime -7 -ls 2>/dev/null | head -40
```

A recent modification time is a question, not an answer: package updates
touch the same files. I cross-check against the package manager.

```bash
# Debian/Ubuntu: does the file belong to a package, and is it modified?
dpkg -S /usr/bin/ssh 2>/dev/null
sudo debsums -c 2>/dev/null | head -20   # changed package files, if debsums exists

# RPM systems
rpm -qf /usr/bin/ssh 2>/dev/null
sudo rpm -Va 2>/dev/null | head -20
```

### 18.3 SUID, capabilities, and writable paths

```bash
# SUID/SGID binaries — compare against a known-good list for the distro
find / -perm -4000 -type f 2>/dev/null | sort > /tmp/suid-now.txt
wc -l /tmp/suid-now.txt

# File capabilities, the quieter cousin of SUID
sudo getcap -r /usr/bin /usr/sbin /bin /sbin 2>/dev/null

# World-writable files outside tmp — a short list is a healthy list
find /etc /usr -type f -perm -0002 2>/dev/null | head -20

# PATH directories writable by non-root: a classic privilege trap
echo "$PATH" | tr ':' '\n' | while IFS= read -r d; do
    [ -d "$d" ] && [ -w "$d" ] && echo "WRITABLE PATH DIR: $d"
done
```

## 19. Network state from the shell

```bash
# Listening sockets with the owning process
sudo ss -tulpn

# Established connections, grouped by remote address
ss -tn state established | awk 'NR>1 {print $5}' | sed 's/:[0-9]*$//' \
  | sort | uniq -c | sort -rn | head

# Processes holding deleted-but-open files (a hiding technique)
sudo lsof +L1 2>/dev/null | head -20

# Which process owns a port, and where its binary lives
sudo ss -tlnp 'sport = :22'
readlink -f /proc/$(pgrep -o sshd)/exe

# DNS configuration and recent resolver behaviour
cat /etc/resolv.conf
grep -E 'nameserver|search' /etc/resolv.conf
```

`/proc` is a live window into every process. For a suspect PID:

```bash
pid=1234
cat /proc/$pid/cmdline | tr '\0' ' '; echo
readlink /proc/$pid/exe /proc/$pid/cwd
ls -l /proc/$pid/fd 2>/dev/null | head -20
grep -E '^(Name|State|Uid|Gid|PPid):' /proc/$pid/status
cat /proc/$pid/environ 2>/dev/null | tr '\0' '\n' | grep -Ei 'preload|proxy|path'
```

A process whose executable path ends in `(deleted)`, whose parent is not
init or a known supervisor, or whose command line pretends to be a kernel
thread in brackets, gets investigated before anything is killed — killing
it first destroys the evidence of what it was.

## 20. File forensics with coreutils

```bash
# Type by content, not extension
file suspicious.bin
file --mime-type suspicious.bin

# Strings with offsets — URLs, paths, commands inside a binary
strings -t x suspicious.bin | grep -Ei 'https?://|/bin/(ba)?sh|powershell|curl|wget' | head -20

# Hex view of the header
xxd suspicious.bin | head -5
od -A x -t x1z suspicious.bin | head -5

# Hashes for the report and for lookup
sha256sum suspicious.bin
md5sum suspicious.bin

# Timestamps: birth, modify, change, access (where the filesystem records them)
stat suspicious.bin

# Find files by content signature regardless of name
grep -rl $'\x7fELF' /tmp /home 2>/dev/null | head
```

Timestomping — setting file times backwards — leaves the change time
(ctime) newer than the modification time (mtime), because ctime cannot be
set directly. `stat` showing mtime years before ctime is a reason to ask
who touched the file and why.

```bash
# Files whose ctime is far newer than mtime in a directory
find /var/www -type f -printf '%T@ %C@ %p\n' 2>/dev/null \
  | awk '$2 - $1 > 86400 {print "ctime-mtime gap days:", int(($2-$1)/86400), $3}' | head
```


## 21. Firewall and fail2ban log analysis

```bash
# UFW blocks by source
grep 'UFW BLOCK' /var/log/ufw.log \
  | grep -oE 'SRC=[0-9.]+' | cut -d= -f2 | sort | uniq -c | sort -rn | head

# UFW blocks by destination port — what is being probed
grep 'UFW BLOCK' /var/log/ufw.log \
  | grep -oE 'DPT=[0-9]+' | cut -d= -f2 | sort | uniq -c | sort -rn | head

# fail2ban bans over time
grep -E 'Ban|Unban' /var/log/fail2ban.log | tail -20
sudo fail2ban-client status
sudo fail2ban-client status sshd

# iptables/nftables current rules, saved with the collection
sudo iptables -L -n -v --line-numbers 2>/dev/null | head -40
sudo nft list ruleset 2>/dev/null | head -40
```

A block log proves attempts, not compromise. I report it as exposure
evidence and pair it with the service log: blocked at the firewall plus
absent from the service log means the control worked.

## 22. DNS log analysis

```bash
# Most-queried domains
awk '{print $NF}' dns-queries.txt | sort | uniq -c | sort -rn | head -20

# NXDOMAIN rate — generated domains fail to resolve
grep -ci nxdomain dns-queries.txt
awk 'END {print NR}' dns-queries.txt

# Long subdomain labels: possible data exfiltration over DNS
awk '{print length($NF), $NF}' dns-queries.txt | sort -rn | head -20

# TXT queries, rare in normal browsing, common in tunnelling
grep -iw txt dns-queries.txt | head -20

# Query volume per client — one host doing all the resolving
awk '{print $1}' dns-queries.txt | sort | uniq -c | sort -rn | head
```

DNS exfiltration hides data in subdomain labels, so label length, label
entropy (section 16.3), unique-subdomain count per parent domain, and
query rate together form the detector. Any one alone false-alarms on
content-delivery networks.

```bash
# Unique subdomains per parent domain (last two labels)
awk '{n=split($NF,a,"."); if (n>=2) print a[n-1]"."a[n], $NF}' dns-queries.txt \
  | sort -u | awk '{print $1}' | sort | uniq -c | sort -rn | head
```

## 23. Web shell and upload hunting in web roots

On a web server I own or am authorised to test, these checks find the
files that do not belong.

```bash
# PHP files changed in the last 14 days under the web root
find /var/www -name '*.php' -mtime -14 -ls

# Script files inside upload directories — uploads should hold media, not code
find /var/www -path '*upload*' \( -name '*.php' -o -name '*.phtml' -o -name '*.jsp' -o -name '*.asp*' \) -ls

# Classic web-shell function patterns in PHP (triage, then read the file)
grep -RlnE 'eval\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)|base64_decode\s*\(\s*\$_(GET|POST)|shell_exec\s*\(\s*\$' \
  /var/www --include='*.php' 2>/dev/null | head -20

# Files owned by the web-server user outside cache/upload areas
find /var/www -user www-data -type f 2>/dev/null | grep -vE 'cache|upload|tmp' | head -20

# .htaccess files — small, powerful, and often overlooked
find /var/www -name '.htaccess' -exec ls -l {} \;
```

Pattern matches are leads. Legitimate plugins use `eval`-adjacent code,
and a grep hit is never reported as a shell until a human reads the file
and confirms what it does.

## 24. Correlation: one incident, many logs

The researcher's core move is joining sources on a shared key — usually
IP plus a time window — and reading the merged story.

```bash
#!/usr/bin/env bash
# correlate-ip.sh — everything one IP did across auth, web, and firewall logs
set -euo pipefail
IP="${1:?usage: $0 IP}"
for log in /var/log/auth.log /var/log/apache2/access.log /var/log/ufw.log; do
    echo "===== $log ====="
    if [ -r "$log" ]; then
        grep -w "$IP" "$log" | head -50 || echo "(no matches)"
    else
        echo "(not readable)"
    fi
done
```

A fuller timeline normalises each source to epoch first, then sorts:

```bash
# Web log to epoch + event, SSH log to epoch + event, merged and sorted
{
  awk '{gsub(/[\[\]]/,"",$4); print $4, "WEB", $1, $6, $7, $9}' /var/log/apache2/access.log
  awk '/Failed|Accepted/ {print $1, $2, $3, "SSH", $0}' /var/log/auth.log
} | head -100
# In practice each source gets its own epoch conversion (section 14)
# before the merge; string-sorting mixed formats produces fiction.
```

I state the join key and the window in every correlation claim: "same
source IP within 30 minutes" is checkable; "related activity" is not.

## 25. Detection engineering in Bash: rules as data

A detector hardcoded for SSH cannot be reused for FTP, VPN, or a web
login. I separate the rule (pattern, key extraction, threshold, window)
from the engine.

```bash
#!/usr/bin/env bash
# rule-engine.sh — threshold detector driven by a rule file
# Rule file format (one rule per line, pipe-separated):
#   name|grep-pattern|key-field-word|threshold
# Example:
#   ssh-fail|Failed password|from|10
#   ftp-fail|FAIL LOGIN|from|10
set -euo pipefail
LOG="${1:?usage: $0 logfile rules.txt}"
RULES="${2:?usage: $0 logfile rules.txt}"

while IFS='|' read -r name pattern keyword threshold; do
    case "$name" in ''|'#'*) continue ;; esac
    echo "== rule: $name (threshold $threshold) =="
    grep -E "$pattern" "$LOG" \
      | awk -v kw="$keyword" '{for(i=1;i<=NF;i++) if($i==kw) print $(i+1)}' \
      | sort | uniq -c | sort -rn \
      | awk -v th="$threshold" '$1 >= th {print "ALERT", $1, $2}'
done < "$RULES"
```

Rules as data can be reviewed, versioned, and tested separately from the
engine. Each rule ships with a positive and negative test line (section
13), and the test run is part of the deliverable, not an afterthought.

### 25.1 Allowlisting without blinding the detector

```bash
# Remove allowlisted IPs before thresholding, but report what was removed
grep -v -F -f allowlist.txt candidates.txt > flagged.txt
echo "allowlisted and excluded:"
grep -F -f allowlist.txt candidates.txt || true
```

An allowlist that silently swallows events will one day swallow the
incident. Exclusions are printed, counted, and reviewed like findings.

### 25.2 Alert output a human can act on

Every alert line answers five questions: what fired, on which key, how
many events, in what window, and where the evidence is.

```bash
printf 'ALERT rule=%s key=%s count=%s window=%ss first=%s last=%s log=%s\n' \
  "$name" "$ip" "$count" "$window" "$first" "$last" "$LOG"
```

An alert without first and last timestamps forces the responder to redo
the analysis. An alert with them starts the response.

## 26. Hardening audit script: SSH and account policy

Detection finds attacks. Auditing removes the conditions that make them
succeed. This read-only audit checks the settings I verify on every
Linux server I am authorised to assess.

```bash
#!/usr/bin/env bash
# ssh-audit.sh — read-only SSH and account policy audit
set -uo pipefail
pass=0; warn=0
check() {  # check "label" "actual" "expected"
    if [ "$2" = "$3" ]; then echo "PASS  $1 = $2"; pass=$((pass+1))
    else echo "WARN  $1 = $2 (expected $3)"; warn=$((warn+1)); fi
}
sshd_val() { sudo sshd -T 2>/dev/null | awk -v k="$1" '$1==k {print $2}'; }

check "permitrootlogin"        "$(sshd_val permitrootlogin)"        "no"
check "passwordauthentication" "$(sshd_val passwordauthentication)" "no"
check "pubkeyauthentication"   "$(sshd_val pubkeyauthentication)"   "yes"
check "maxauthtries"           "$(sshd_val maxauthtries)"           "3"
check "x11forwarding"          "$(sshd_val x11forwarding)"          "no"
check "allowtcpforwarding"     "$(sshd_val allowtcpforwarding)"     "no"

echo "--- accounts with UID 0 ---"
awk -F: '$3==0 {print $1}' /etc/passwd
echo "--- password ageing defaults ---"
grep -E '^PASS_(MAX|MIN|WARN)_DAYS' /etc/login.defs
echo "summary: pass=$pass warn=$warn"
```

`sshd -T` prints the effective configuration, including defaults and
included files. Grepping `sshd_config` alone misses both, which is how
audits certify settings the daemon never loaded.

## 27. Log integrity: proving the evidence is the evidence

```bash
# Hash on collection, hash on analysis, compare in the report
sha256sum auth.log > auth.log.sha256
sha256sum -c auth.log.sha256

# Append-only attribute for collected evidence (ext filesystems)
sudo chattr +a evidence.log 2>/dev/null || echo "chattr unavailable here"

# A simple hash chain for daily collections: each day hashes the previous
prev=$(cat chain.txt 2>/dev/null || echo genesis)
today=$(sha256sum auth.log | awk '{print $1}')
echo "$prev $today" | sha256sum | awk '{print $1}' > chain.txt
echo "chain head: $(cat chain.txt)"
```

The chain makes silent replacement of an old day's log detectable: any
change breaks every later link. It is not a substitute for off-host
shipping, but it costs three lines.

## 28. Performance: when the log is bigger than the machine

```bash
# Never load a huge log into a shell variable. Stream it.
# Wrong:  data=$(cat huge.log)
# Right:  while read ... done < huge.log   (or awk, one pass)

# LC_ALL=C makes grep/sort byte-wise and several times faster on ASCII logs
LC_ALL=C grep -c 'Failed password' /var/log/auth.log
LC_ALL=C sort big-extract.txt | uniq -c | sort -rn | head

# Fixed-string search when no regex is needed
grep -F -c 'Failed password' /var/log/auth.log

# Count without printing matches; stop early when only existence matters
grep -q 'Accepted password' /var/log/auth.log && echo "a success exists"

# Parallel decompression of rotated logs where pigz exists
ls /var/log/auth.log.*.gz 2>/dev/null | xargs -P 4 -I{} sh -c 'zgrep -c "Failed" {}'
```

The order of optimisation: one pass instead of five, fixed strings
instead of regex, C locale, then parallelism. Parallelism first just
makes an inefficient pipeline finish wrong sooner.

## 29. Testing Bash like a researcher

```bash
#!/usr/bin/env bash
# test-detector.sh — known-answer tests for the sliding-window detector
set -uo pipefail
fail=0
assert_contains() {  # assert_contains "label" "needle" "haystack"
    if printf '%s' "$3" | grep -qF "$2"; then echo "PASS $1"
    else echo "FAIL $1 — expected to find: $2"; fail=1; fi
}
assert_absent() {
    if printf '%s' "$3" | grep -qF "$2"; then echo "FAIL $1 — unexpected: $2"; fail=1
    else echo "PASS $1"; fi
}

out=$(./sliding-window.sh /tmp/test-auth.log 5 600)
assert_contains "burst flags" "192.168.1.50" "$out"
lines=$(printf '%s\n' "$out" | grep -c .)
[ "$lines" -eq 2 ] && echo "PASS exactly two flags" || { echo "FAIL flag count=$lines"; fail=1; }

# Empty log must produce no output and exit cleanly
: > /tmp/empty.log
out=$(./sliding-window.sh /tmp/empty.log 5 600)
assert_absent "empty log silent" "192" "$out"

exit "$fail"
```

Syntax-check every script before it touches a real log, and lint when
shellcheck is available:

```bash
bash -n detector.sh && echo "syntax ok"
shellcheck detector.sh || echo "shellcheck findings above (or not installed)"
```

## 30. A complete incident timeline builder

This script merges SSH successes, SSH failures over threshold, and web
error bursts into one sorted timeline file an investigator can read top
to bottom. It is the shape of deliverable I aim for: evidence first,
interpretation labelled as interpretation.

```bash
#!/usr/bin/env bash
# timeline.sh — merged incident timeline from auth and web logs
set -euo pipefail
AUTH="${1:?usage: $0 auth.log access.log}"
WEB="${2:?usage: $0 auth.log access.log}"
OUT="timeline-$(date +%Y%m%d-%H%M%S).txt"

{
  echo "Incident timeline — generated $(date '+%F %T %Z')"
  echo "Sources: $AUTH , $WEB"
  echo "Hashes:"
  sha256sum "$AUTH" "$WEB"
  echo
  echo "== SSH successes =="
  grep -E 'Accepted (password|publickey)' "$AUTH" || echo "(none)"
  echo
  echo "== SSH failure sources over threshold 10 =="
  grep 'Failed password' "$AUTH" \
    | awk '{for(i=1;i<=NF;i++) if($i=="from") print $(i+1)}' \
    | sort | uniq -c | sort -rn | awk '$1 > 10'
  echo
  echo "== Web error bursts: IPs with >50% errors over 20 requests =="
  awk '{total[$1]++; if ($9 >= 400) err[$1]++}
  END {for (ip in total)
         if (total[ip] > 20 && err[ip] / total[ip] > 0.5)
           print ip, total[ip], "requests,", err[ip], "errors"}' "$WEB" | sort -rn
  echo
  echo "== Most-targeted usernames =="
  grep 'Failed password' "$AUTH" \
    | awk '{for(i=1;i<=NF;i++) if($i=="for") u=(($(i+1)=="invalid") ? $(i+3) : $(i+1)); print u}' \
    | sort | uniq -c | sort -rn | head -10
} > "$OUT"

echo "timeline written: $OUT"
```

## 31. Research method: from question to defensible answer

The tools above serve a method. Mine, stated plainly so a reviewer can
attack it:

```
Question     one sentence, answerable, written before touching data
Hypothesis   what I expect, and what result would prove me wrong
Data         sources named, hashes recorded, time ranges and gaps noted
Detector     pattern + key + threshold + window, with positive/negative tests
Baseline     clean-window statistics, window stated, attack excluded
Result       counts, first/last timestamps, exact commands, raw output kept
Limits       what the data cannot show: NAT, rotation gaps, clock skew,
             encrypted payloads, sampling, missing sources
Report       finding, evidence, interpretation — labelled separately
```

Two habits separate research from anecdote. First, the falsification
condition is written before the run: "if no IP exceeds 10 failures, the
brute-force hypothesis is wrong for this window." Second, negative
results are reported with the same precision as positive ones. "No
success after failure burst in 14 days of auth.log, hashes attached" is
a finding a client can rely on. Silence about what was checked is not.

## 32. Reference shelf

- GNU Bash Manual — expansion order, arrays, redirections, traps.
- GNU Awk User's Guide — field splitting, associative arrays, mktime.
- GNU grep manual — ERE vs PCRE, performance, binary handling.
- sshd_config and sshd man pages — effective configuration with `sshd -T`.
- systemd-journald and journalctl man pages — structured log queries.
- auditd documentation — ausearch, aureport, rule design.
- fail2ban documentation — jail parameters, ban actions, recidive jail.
- MITRE ATT&CK — technique names for the behaviours these detectors catch:
  brute force and password spraying (T1110), valid accounts (T1078),
  scheduled task and systemd persistence (T1053, T1543), DNS tunnelling
  under application-layer protocol (T1071.004).


## 33. Advanced awk programs

One-liners look clever and break silently. A researcher writes awk as a
program: BEGIN sets policy, the body extracts, END reports, and functions
keep extraction logic in one place.

```awk
#!/usr/bin/awk -f
# ssh-report.awk — full SSH authentication summary in one pass
function extract(   i) {
    user = ""; ip = ""
    for (i = 1; i <= NF; i++) {
        if ($i == "for")  user = ($(i+1) == "invalid") ? $(i+3) : $(i+1)
        if ($i == "from") ip = $(i+1)
    }
}
BEGIN { print "SSH authentication summary" }
/Failed password/  { extract(); fail_ip[ip]++; fail_user[user]++; total_fail++ }
/Accepted/         { extract(); ok_ip[ip]++;   ok_user[user]++;   total_ok++;
                     if (fail_ip[ip] > 5)
                         print "SUCCESS AFTER " fail_ip[ip] " FAILURES: " $0 }
/Invalid user/     { invalid++ }
/Connection closed by authenticating user/ { closed++ }
END {
    printf "failures=%d successes=%d invalid-user-lines=%d closed=%d\n", \
        total_fail, total_ok, invalid, closed
    print "-- failures by IP (over 10) --"
    for (ip in fail_ip) if (fail_ip[ip] > 10) print fail_ip[ip], ip
    print "-- successes by user --"
    for (u in ok_user) print ok_user[u], u
}
```

Run it as `awk -f ssh-report.awk /var/log/auth.log`. Sorting inside awk
needs gawk's `asorti`; without it, pipe the END output through `sort`.
Portability is a design decision: I note in the script header whether it
needs gawk features (`mktime`, `asorti`, three-argument `match`) or runs
under any POSIX awk.

```bash
# gawk: capture groups with three-argument match
awk 'match($0, /from ([0-9.]+) port ([0-9]+)/, m) {print m[1], m[2]}' /var/log/auth.log | head

# Field separator as regex: split web log on quotes and brackets together
awk -F'[][]' '{print $2}' /var/log/apache2/access.log | head -3
```

## 34. Log formats beyond auth.log

### 34.1 nginx combined and JSON

```bash
# nginx combined is field-compatible with Apache combined for $1,$7,$9
awk '$9 >= 500 {print $1, $7, $9}' /var/log/nginx/access.log | sort | uniq -c | sort -rn | head

# nginx JSON log_format: one object per line
jq -r 'select(.status >= 400) | [.remote_addr, .request, .status] | @tsv' \
  /var/log/nginx/access.jsonl | sort | uniq -c | sort -rn | head -20

# Slow requests: upstream response time over one second
jq -r 'select(.upstream_response_time > 1) | [.request, .upstream_response_time] | @tsv' \
  /var/log/nginx/access.jsonl | sort -k2 -rn | head
```

### 34.2 Syslog RFC 5424 and structured data

Modern syslog carries structured data in brackets. The analyst value is
the message ID and the structured fields, which survive forwarding better
than free text.

```bash
# Extract priority, timestamp, host, app, msgid from RFC5424 lines
awk '{print $1, $2, $3, $4, $6}' /var/log/syslog-rfc5424.log | head

# All messages from one application across all syslog files
grep -h 'sshd' /var/log/syslog* 2>/dev/null | wc -l
zgrep -h 'sshd' /var/log/syslog*.gz 2>/dev/null | wc -l
```

### 34.3 CEF and key-value logs

Firewalls and WAFs emit `key=value` pairs. Extraction by key name beats
field numbers every time.

```bash
# CEF/key-value: pull src, dst, act, msg
grep -oE '(src|dst|act)=[^ ]+' firewall.log | sort | uniq -c | sort -rn | head -20

# Blocked actions by source
awk '/act=blocked/ {
  for (i=1;i<=NF;i++) if ($i ~ /^src=/) {split($i,a,"="); count[a[2]]++}
}
END {for (s in count) print count[s], s}' firewall.log | sort -rn | head
```

## 35. Cloud and container logs from the shell

Cloud logs arrive as JSON through CLIs. Bash plus jq keeps the same
detector shapes; only the extraction changes. Credentials stay in the
provider CLI configuration, never inside scripts.

```bash
# AWS CloudTrail: console login failures (own account, read-only)
aws cloudtrail lookup-events \
  --lookup-attributes AttributeKey=EventName,AttributeValue=ConsoleLogin \
  --max-results 50 2>/dev/null \
  | jq -r '.Events[] | .CloudTrailEvent | fromjson
           | select(.responseElements.ConsoleLogin == "Failure")
           | [.eventTime, .sourceIPAddress, .userIdentity.userName] | @tsv'

# Docker container logs, timestamps on, last hour
docker logs --since 1h --timestamps webapp 2>&1 | grep -Ei 'error|failed|exception' | head -40

# Kubernetes: previous crashed instance logs for one pod
kubectl logs deploy/webapp --previous --tail=200 2>/dev/null | tail -40

# All containers restarting repeatedly — a stability and security signal
docker ps -a --format '{{.Names}} {{.Status}}' | grep -i restart || echo "none restarting"
```

Container escape and persistence checks from the host side:

```bash
# Privileged containers and host mounts — audit findings, read-only
docker ps -q | while IFS= read -r id; do
    docker inspect "$id" --format '{{.Name}} privileged={{.HostConfig.Privileged}} network={{.HostConfig.NetworkMode}}'
done

# Images running that were never pulled from the expected registry
docker images --format '{{.Repository}}:{{.Tag}} {{.ID}} {{.CreatedSince}}'
```

## 36. Packet capture triage with tshark and Bash

Bash does not replace Wireshark; it triages captures too large to open
and extracts the lists Wireshark then inspects.

```bash
# Capture summary without the GUI
capinfos capture.pcapng 2>/dev/null | head -20

# Top talkers by IP from a capture
tshark -r capture.pcapng -q -z ip_hosts,tree 2>/dev/null | head -30

# DNS queries in the capture, counted
tshark -r capture.pcapng -Y dns.flags.response==0 -T fields -e dns.qry.name 2>/dev/null \
  | sort | uniq -c | sort -rn | head -20

# TLS server names (SNI) — where encrypted traffic is going
tshark -r capture.pcapng -Y tls.handshake.type==1 -T fields -e tls.handshake.extensions_server_name \
  2>/dev/null | sort | uniq -c | sort -rn | head -20

# Plain HTTP requests still crossing the wire
tshark -r capture.pcapng -Y http.request -T fields -e ip.src -e http.host -e http.request.uri \
  2>/dev/null | head -20
```

Every tshark extraction gets the capture filename and hash in the notes.
A list of domains without the capture it came from is unverifiable.

## 37. Secrets hygiene in scripts

```bash
# Never hardcode a token. Read from environment or a protected file.
: "${API_TOKEN:?set API_TOKEN in the environment}"
curl -s -H "Authorization: Bearer $API_TOKEN" https://api.example.invalid/v1/status

# A secrets file must be owner-only; check before trusting it
perm=$(stat -c '%a' ~/.config/tool/secrets 2>/dev/null || echo missing)
[ "$perm" = "600" ] || echo "WARN secrets file permissions: $perm"

# Keep secrets out of process lists: pass via environment or stdin,
# never as a command-line argument visible in ps output.
# History: a leading space keeps a command out of history only when
# HISTCONTROL contains ignorespace — verify, do not assume.
echo "HISTCONTROL=$HISTCONTROL"

# Scrub a log copy before sharing: tokens, passwords, keys
sed -E 's/(password|token|api[_-]?key|secret)=[^ &"]+/\1=REDACTED/gi' app.log > app-redacted.log
grep -Eic 'password=[^R]' app-redacted.log || true
```

The redaction check at the end matters: a redacted file is verified by
searching it for what should no longer exist, not by trusting the sed.

## 38. Supply-chain verification before running anything

```bash
# Verify a downloaded tool against its published checksum
sha256sum -c tool.tar.gz.sha256

# Verify a signature when the project publishes one
gpg --verify tool.tar.gz.asc tool.tar.gz 2>&1 | head

# Read an install script before executing it — always
curl -fsSL https://example.invalid/install.sh -o /tmp/install.sh
less /tmp/install.sh
# Only after reading: bash /tmp/install.sh

# What does this script download or execute? Quick static scan
grep -nE 'curl|wget|eval|base64 -d|chmod \+x|/dev/tcp' /tmp/install.sh
```

`curl | bash` runs code the analyst has not read, from a server that can
serve different content per request. In a security lab that habit is the
vulnerability.

## 39. Scheduling detectors: cron and systemd timers

```bash
# Cron: run the detector hourly, append to a dated log, keep stderr
# 17 * * * * /home/user/bin/ssh-brute-detect.sh /var/log/auth.log >> /var/log/detector.log 2>&1

# Inspect what is actually scheduled, for every user I can see
crontab -l 2>/dev/null
sudo ls -la /var/spool/cron/crontabs/ 2>/dev/null
systemctl list-timers --all --no-pager | head -20

# A systemd timer unit pair is the modern replacement:
# detector.service runs the script; detector.timer schedules it with
# OnCalendar=hourly and Persistent=true so a missed run catches up.
systemctl cat detector.timer 2>/dev/null || echo "no detector timer installed"
```

A scheduled detector that fails silently is worse than none, because the
team believes coverage exists. The job writes a heartbeat line on success
and the absence of heartbeats is itself monitored.

```bash
# Heartbeat pattern inside the detector
echo "$(date '+%F %T') detector-ok findings=$findings" >> /var/log/detector-heartbeat.log
# Check: last heartbeat older than two hours means the detector is down
tail -1 /var/log/detector-heartbeat.log
```

## 40. Report generation from the shell

Findings become a report a client can read. Markdown generated by the
script keeps numbers and prose in sync; hand-typed numbers drift.

```bash
#!/usr/bin/env bash
# make-report.sh — Markdown findings report from detector outputs
set -euo pipefail
REPORT="findings-$(date +%Y%m%d).md"
{
  echo "# SSH brute-force findings — $(date +%F)"
  echo
  echo "Analyst: Md Esrafil Hossen, Synvora IT"
  echo "Source log hash: $(sha256sum /var/log/auth.log | awk '{print $1}')"
  echo
  echo "## Flagged sources"
  echo
  echo "| Failures | Distinct users | Source IP |"
  echo "|---:|---:|---|"
  sort -rn per-ip.txt | head -10 | awk '{printf "| %s | %s | %s |\n", $1, $2, $3}'
  echo
  echo "## Method"
  echo "Threshold 10 failures or 10 distinct users per IP; sliding window"
  echo "5 failures in 600 seconds; success-after-burst checked separately."
  echo "Commands and raw outputs are attached to this report."
} > "$REPORT"
echo "report: $REPORT"
```

The method section is not decoration. A finding without its threshold,
window, and data range cannot be reproduced, and an irreproducible
finding is an opinion with a table attached.

## 41. Worked investigation: one IP, start to finish

A single synthetic case tying the sections together. Lab log, attacker
`192.168.1.50`, target SSH and web on the same host.

```bash
IP=192.168.1.50

# 1. Preserve
cp /var/log/auth.log /tmp/auth-copy.log
sha256sum /var/log/auth.log /tmp/auth-copy.log

# 2. Shape: failures, distinct users, time range
grep "Failed password.*from $IP " /tmp/auth-copy.log | wc -l
grep "Failed password.*from $IP " /tmp/auth-copy.log \
  | awk '{for(i=1;i<=NF;i++) if($i=="for") u=(($(i+1)=="invalid") ? $(i+3) : $(i+1)); print u}' \
  | sort -u | wc -l
grep "from $IP " /tmp/auth-copy.log | head -1
grep "from $IP " /tmp/auth-copy.log | tail -1

# 3. Burst: sliding window at 5 per 600 seconds
./sliding-window.sh /tmp/auth-copy.log 5 600 | grep "$IP" | head

# 4. Success?
grep -E "Accepted .* from $IP " /tmp/auth-copy.log || echo "no success from $IP"

# 5. Web side: scanning before or after the SSH attempts?
awk -v ip="$IP" '$1 == ip {print $4, $7, $9}' /var/log/apache2/access.log | head -20

# 6. Regularity: human, script, or beacon-like?
grep "Failed password.*from $IP " /tmp/auth-copy.log \
  | awk '{split($3,t,":"); print t[2]}' | sort | uniq -c | sort -rn | head
```

Conclusion discipline for this shape: many failures, many distinct users,
no success, web 404 scanning in the same hour — that is an opportunistic
scanner, reported as exposure with hardening recommendations (key-only
SSH, fail2ban, rate limiting), not as a compromise. The same shape with
one success becomes an incident: preserve the host, find what the session
did, and treat every credential on the box as exposed until rotated.

## 42. Limits of Bash analysis, stated honestly

Bash pipelines are superb at counting, filtering, and joining text. They
are the wrong tool when the data needs a real database, when timestamps
need timezone databases across many hosts, when the log is binary or
protobuf, or when the analysis must be repeated by a team with shared
state. The researcher knows the boundary: prototype the detector in Bash
in an hour, prove it on known-answer tests, then hand the proven logic to
the SIEM, the Python service, or the detection-as-code repository — with
the Bash version kept as the reference implementation the production rule
must match.

---

*Lab only. Analyse logs from systems you own or have written permission to test. If a finding involves a real system you do not own, report it through the owner's disclosure channel with the exact log lines and timestamps — never test the finding further yourself.*
