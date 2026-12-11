![Advanced Wireshark Cyber Security Notes](wireshark-banner.webp)

# Advanced Wireshark Cyber Security Notes

By Md Esrafil Hossen — Cybersecurity Professional, Founder & CEO, Synvora IT

Wireshark is where I go when I need the truth about a network. A firewall log tells me what the firewall decided to record. An endpoint agent tells me what the endpoint was willing to report. A packet capture tells me what actually crossed the wire, byte by byte, in the order it crossed, with the timing it crossed at. When a client says "the application is slow", "the server never replied", "nobody connected to that share", or "our traffic is encrypted so we are safe", the capture settles it. Packets do not have an opinion.

These are my working notes from years of reading captures in labs and in authorised tests: how capture really works under the GUI, how to filter without lying to myself, how to read TCP until the retransmissions confess, how to pull an Active Directory investigation out of Kerberos and SMB, how to spot beaconing and exfiltration by timing and volume, and how to drive tshark when the file is four gigabytes and the GUI is a liability. Every address here is a lab address (192.168.1.0/24, 10.10.10.0/24, 172.16.0.0/12). Only capture traffic on networks you own or have written permission to test, and treat every capture file as sensitive evidence, because it usually is.

## How I use Wireshark in a test

I work a capture in a fixed order, and I do not skip steps, because skipping is how analysts find the answer they expected instead of the answer that is in the file.

```
Preserve first (hash the original, work on a copy, note where and how it was captured)
  → Orient:    time range, packet count, endpoints, protocol hierarchy, capture drops
  → Converse:  who talked to whom, how much, in which direction, starting when
  → Filter:    one question at a time, written as an exact display filter
  → Follow:    whole streams, not single packets, before I judge a protocol
  → Corroborate: the same event in DNS, TLS, HTTP, Kerberos, and the clock
  → Report:    frame numbers, timestamps, the filter, and the exact bytes
```

Three habits sit under everything else in this note.

First, I write the question before I write the filter. "Show me every DNS query longer than 100 characters from 10.10.10.25 between 02:00 and 03:00" is a question. Clicking around a packet list hoping something looks wrong is not analysis, it is browsing.

Second, I distrust my first reading of any single packet. A RST can be an attack, a closed port, a stateful firewall expiring a session, or a load balancer doing its job. The stream, the timing, and the surrounding conversations decide which one it is.

Third, I record frame numbers. "The client sent a zero window at frame 48,213 and the server persisted for 11 seconds" can be checked by anyone with the file. "The connection looked stuck" cannot.

## 1. Capture architecture: what actually happens before a packet reaches the screen

Most capture problems are not Wireshark problems. They are architecture problems: the packet was dropped by the kernel, never delivered by the switch, truncated by snaplen, or timestamped by a clock that was drifting. If I do not know which layer lost the packet, I will blame the network for my own capture setup.

### 1.1 The path a packet takes

On Linux the path is: NIC → driver → kernel packet socket (AF_PACKET) → libpcap → dumpcap → file or pipe → Wireshark/tshark dissection. On Windows, Npcap replaces libpcap and sits as a lightweight filter driver in the network stack. On macOS, libpcap reads from BPF devices (/dev/bpf*).

Two consequences follow from that path.

The capture sees packets at the point where the driver hands them up, which is not always the point where they were on the wire. Checksum offload, TCP segmentation offload (TSO), generic receive offload (GRO), and large receive offload (LRO) all rewrite what the host stack sees. A capture taken on the sending host routinely shows 64 KB "packets" that never existed on the wire, and TCP checksums that look wrong because the NIC had not filled them in yet when libpcap copied the frame. This is why Wireshark flags "TCP checksum incorrect" on captures taken on the sender, and why I disable checksum validation in the TCP dissector preferences before I accuse anyone of corruption, and why I never measure real MTU or real segment size from a host-side capture with offloads enabled.

```bash
# Linux: see which offloads are rewriting your capture
ethtool -k eth0 | grep -E 'segmentation|receive-offload|checksumming'

# In a lab where wire truth matters more than throughput, turn them off
sudo ethtool -K eth0 tso off gso off gro off lro off rx off tx off
```

The second consequence is privilege separation. Wireshark's GUI and dissectors run unprivileged; only dumpcap holds the capability to open the capture device. On Linux that is normally CAP_NET_RAW and CAP_NET_ADMIN granted to the dumpcap binary or to a capture group, so the large, historically bug-prone dissector code never runs as root. I keep it that way. Running the whole GUI as root to "fix" a permission error means a malformed packet in a hostile capture gets root-level code execution in a dissector. Captures from untrusted networks are untrusted input, exactly like a malicious document.

```bash
# Who can capture on this machine, and with what privilege?
getcap "$(which dumpcap)"
ls -l "$(which dumpcap)"
id; groups

# The sane Linux setup: a capture group, dumpcap setgid/capability, GUI unprivileged
sudo usermod -aG wireshark "$USER"   # then log out and back in
```

### 1.2 dumpcap, ring buffers, and stop conditions

For anything longer than a few minutes I capture with dumpcap or tshark, never by leaving the GUI running and hoping. dumpcap does one job, writes sequentially, and does not try to dissect, colour, or graph while the wire is busy.

```bash
# List interfaces with their numbers; the number is what -i accepts too
dumpcap -D

# Capture on eth0, pcapng, stop after 1 hour, report drops at the end
dumpcap -i eth0 -w /evidence/lab-2026-12-11.pcapng -a duration:3600

# Ring buffer: 20 files of 200 MB, then overwrite the oldest.
# Total ceiling is 4 GB no matter how long the test runs.
dumpcap -i eth0 -b filesize:204800 -b files:20 -w /evidence/ring.pcapng

# Rotate on time instead: a fresh file every 10 minutes, keep 144 (24 hours)
dumpcap -i eth0 -b duration:600 -b files:144 -w /evidence/hourly.pcapng

# Stop conditions can be combined: whichever fires first ends the capture
dumpcap -i eth0 -a filesize:512000 -a duration:1800 -a packets:5000000 -w bounded.pcapng
```

Ring buffer sizing is arithmetic, not taste. A 1 Gbit/s link at full rate moves about 125 MB/s, so a 200 MB file is under two seconds of saturated traffic. Real links are not saturated, so I measure first: capture for sixty seconds, read the byte rate with capinfos, then size the ring for the retention I actually need. Guessing produces either a disk full of nothing or a ring that overwrote the incident twenty minutes before anyone called me.

### 1.3 Snaplen: the silent truncation

Snaplen is the maximum bytes kept per packet. The default in modern Wireshark/dumpcap is effectively the full frame (262144 bytes), but older scripts, tcpdump defaults on some systems, and deliberate "headers only" captures truncate. A truncated packet dissects as far as the bytes go and then stops, and protocols that carry the interesting part late in the payload — HTTP headers after a long cookie, a DNS TXT record, an SMB filename — simply are not there.

```bash
# Headers-only capture for flow timing work: small files, no payload evidence
dumpcap -i eth0 -s 96 -w headers-only.pcapng

# Full frames for protocol work; say so explicitly in the command and the report
dumpcap -i eth0 -s 0 -w full-frames.pcapng
```

When a dissection looks impossibly short, I check `frame.cap_len` against `frame.len` before I theorise. If cap_len is smaller, the capture was truncated and the missing bytes are gone, not hidden.

```
frame.cap_len < frame.len
```

### 1.4 Promiscuous mode, monitor mode, SPAN, and TAPs

Promiscuous mode tells the NIC to pass up frames not addressed to its own MAC. On a switched network that buys almost nothing by itself, because the switch does not deliver other hosts' unicast traffic to my port in the first place. Promiscuous mode matters on hubs (gone), on virtual switches with permissive settings, on the far side of a TAP, and on a SPAN/mirror port.

Monitor mode is a wireless concept: the radio passes up every 802.11 frame it can hear on the channel, including management and control frames, with radiotap headers carrying channel, rate, and signal strength. It is not "promiscuous for Wi-Fi"; it changes what the radio reports at all. Section 19 covers it properly.

A SPAN port is a switch feature that copies selected traffic to my port. It is convenient and it lies under load: mirroring is lower priority than forwarding, so a busy switch drops mirrored copies first, and the capture shows gaps that never happened on the real path. SPAN also strips or mishandles some errored frames and can duplicate packets when both ingress and egress of the same conversation are mirrored. A TAP is hardware in the path; it copies both directions faithfully and does not drop under load, at the cost of physical access and an extra failure point. When a capture will be evidence, I prefer a TAP; when it is triage, SPAN is fine if I write down that it was SPAN.

My rule for "I only see my own traffic": it is never a Wireshark setting. It is the switch doing its job. Fix the vantage point, not the filter.

### 1.5 Capture drops: the number that decides whether to trust the file

Every capture has a drop counter: packets the kernel saw but could not hand to libpcap in time. dumpcap prints it at exit; pcapng stores it in the Interface Statistics Block. A capture with drops is a sample, not a record, and any "the server never replied" conclusion from a dropping capture is worthless until the drops are explained.

Causes, in the order I check them:

1. Disk too slow or filesystem nearly full. Writing to a spinning disk that is also serving the application is the classic self-inflicted drop.
2. Capture filter too broad for the link rate, so the kernel copies everything and the ring buffer overflows.
3. Kernel socket buffer too small for bursty traffic. libpcap lets me raise it.
4. CPU saturated by dissection because someone captured in the GUI with name resolution and colouring on a busy link.
5. Virtualised NIC with small queues, or a SPAN port oversubscribed upstream, which looks like drops but happened before my machine.

```bash
# Raise the kernel capture buffer to 64 MB for bursty links (dumpcap -B is in MiB)
dumpcap -i eth0 -B 64 -w bursty.pcapng

# After the capture, read the drop count back out of the file itself
capinfos -M bursty.pcapng
tshark -r bursty.pcapng -q -z io,stat,0
```

I record the drop count in every report. Zero drops, stated, is a finding. Drops present, stated, is honesty. Drops unexamined is how innocent servers get blamed.

### 1.6 Timestamps and clocks

Every packet carries a timestamp from the capturing host's clock, at the moment libpcap copied it, not the moment it was on the wire. Two captures from two hosts cannot be merged or compared to sub-millisecond precision unless both clocks were disciplined, ideally by the same NTP source, and even then I treat small deltas as noise. Within one capture, relative timing is reliable; across captures, I align on an event both sides saw, usually a TCP SYN with matching IP ID or a DNS transaction ID, and state the offset I applied.

In the GUI I work in "seconds since beginning of capture" for flow work and UTC wall-clock for correlation with logs, and I never mix the two in one report without labelling which is which.

## 2. BPF capture filters, properly

Capture filters are Berkeley Packet Filter programs compiled and run in the kernel (or in Npcap). They decide what is kept. A packet the capture filter rejects does not exist afterwards, so I keep capture filters as wide as disk and drop rate allow, and do the clever work with display filters where mistakes are reversible.

### 2.1 Primitives and qualifiers

A BPF expression is built from primitives with type, direction, and protocol qualifiers: `host`, `net`, `port`, `portrange`, `src`, `dst`, `tcp`, `udp`, `icmp`, `arp`, `ether`, `vlan`, `mpls`, `ip`, `ip6`, `broadcast`, `multicast`.

```bash
# One host, either direction
host 10.10.10.25

# Direction matters: only what the workstation sends to the server
src host 10.10.10.25 and dst host 10.10.10.10

# A subnet, excluding my own management traffic so I do not capture myself
net 10.10.10.0/24 and not host 10.10.10.2

# Port ranges catch ephemeral-side services and multi-port protocols
tcp portrange 8000-9000

# EtherType directly, for non-IP protocols a name would not cover
ether proto 0x88cc          # LLDP
ether proto 0x888e          # 802.1X EAPOL
```

Name resolution in capture filters is a trap: `host fileserver` resolves once, at filter compile time, to whatever DNS said then. In evidence work I filter by address and write the name in my notes, not the other way round.

### 2.2 TCP flags and header offsets in BPF

BPF can index into the packet: `tcp[tcpflags]` reads the flags byte, `ip[9]` the IP protocol field, `tcp[13]` the same flags byte by raw offset. This is how I capture only connection attempts on a busy link without keeping the data.

```bash
# SYN set, ACK clear: pure connection attempts (scan detection, service discovery)
tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] & tcp-ack == 0

# RST or FIN: teardowns, refusals, resets worth explaining
tcp[tcpflags] & (tcp-rst|tcp-fin) != 0

# SYN or SYN-ACK only: a handshake census of a whole segment
tcp[tcpflags] & tcp-syn != 0

# IP protocol field by offset: 6=TCP, 17=UDP, 1=ICMP, 47=GRE, 50=ESP
ip[9] = 47

# Fragmented packets: MF flag set or fragment offset non-zero.
# ip[6:2] reads the flags+offset field; 0x3fff masks MF and the offset.
ip[6:2] & 0x3fff != 0

# TCP data offset: header length in 32-bit words lives in the high nibble of tcp[12].
# Packets with options have a header longer than 20 bytes.
tcp[12] & 0xf0 > 0x50
```

Offset arithmetic is where BPF filters go quietly wrong. `tcp[13]` is the flags byte only because the TCP header starts after a variable-length IP header, and libpcap's `tcp[...]` indexing accounts for that; raw `ip[...]` indexing does not account for options or extension headers. On IPv6, header-offset tricks mostly stop working because extension headers make offsets variable; I filter IPv6 by protocol and port and do the fine work in display filters.

### 2.3 The VLAN and MPLS offset pitfall

The classic BPF failure: `tcp port 80` matches nothing on a trunk because the 802.1Q tag shifts every offset by four bytes, and the compiled filter looks for the IP header where the tag is. The fix is to name the encapsulation first, and once `vlan` appears in an expression, every primitive after it is offset-adjusted, so ordering changes meaning.

```bash
# Tagged traffic on VLAN 20 only
vlan 20 and tcp port 443

# Any VLAN tag, then the inner filter. Everything after 'vlan' is shifted.
vlan and host 10.10.10.25

# Untagged OR tagged: the expression most people actually want on a trunk.
# Note the repetition; there is no clean way to say it once.
(tcp port 443) or (vlan and tcp port 443)

# MPLS-labelled traffic has the same offset problem with a different keyword
mpls and tcp port 179
```

I test capture filters against a known packet before a long capture, always. Thirty seconds of `dumpcap -c 5 -f '...'` against traffic I generate myself has saved more investigations than any other habit in this note.

### 2.4 What capture filters cannot do

BPF sees headers and raw bytes; it does not dissect application protocols. There is no capture filter for "HTTP requests with a suspicious User-Agent" or "DNS queries longer than 100 characters" that survives contact with reality, because ports lie, payloads fragment across segments, and offsets move. Byte-pattern matching exists (`ether[54:4] = 0x47455420` for "GET " at a fixed offset) and breaks the moment IP or TCP options appear. Capture wide, filter in display, and accept the disk cost; that is the professional trade.


## 3. Display filter language mastery

Display filters are the skill. The packet list is 100,000 rows of noise until a filter turns it into an answer. The language is a typed field system: every dissector registers fields (`tcp.flags.syn`, `dns.qry.name`, `tls.handshake.extensions_server_name`), and filters compare, slice, match, and combine them. If a field exists in the packet details pane, I can filter on it, and right-clicking a field and choosing "Prepare as Filter" is how I learn field names without memorising a dictionary.

### 3.1 Operators and the contains/matches distinction

```
==  !=  >  <  >=  <=          comparison (eq ne gt lt ge le also work)
&&  ||  !                     and, or, not
contains                      substring or byte-sequence search in a field
matches                       Perl-compatible regular expression (case-sensitive)
~                             shorthand for matches
in { ... }                    set membership
```

`contains` and `matches` are not interchangeable. `http.request.uri contains "admin"` is a literal substring test, fast and predictable. `http.request.uri matches "(?i)admin|login|wp-"` is a regex, case-insensitive with `(?i)`, and far more powerful and far easier to get subtly wrong. I reach for contains first and regex when the pattern genuinely varies.

Negation is the most misread part of the language. `!(tcp.port == 443)` and `tcp.port != 443` are different filters. A packet has two ports; `tcp.port != 443` is true if either port is not 443, which is nearly every packet including the HTTPS ones. The negated equality excludes any packet where either port is 443. Every analyst writes the wrong one once; the ones who check their result count against expectations only write it once.

```
# Wrong for "not HTTPS": matches almost everything
tcp.port != 443

# Right: no port in this packet is 443
!(tcp.port == 443)

# Same trap with addresses
!(ip.addr == 10.10.10.25)
```

### 3.2 Slices, bytes, and raw payload hunting

Field slices pull byte ranges out of a field: `field[offset:length]`, with negative offsets counting from the end. This is how I match protocol magic bytes and fixed-position markers that no dissector names.

```
# First four bytes of TCP payload are "GET " (0x47455420)
tcp.payload[0:4] == 47:45:54:20

# SSH banner anywhere it appears as a field value
ssh.protocol contains "SSH-2.0"

# Last byte of the DNS query name field
dns.qry.name[-1] == 00

# Ethernet vendor prefix: first three bytes of the source MAC
eth.src[0:3] == 00:50:56

# Any field containing a byte sequence, dissector or not
frame contains 50:4b:03:04        # "PK\x03\x04" ZIP local file header
```

`frame contains` searches the whole frame including headers, which is both its power and its false-positive rate: a four-byte sequence will occur by chance in encrypted payload. I use it to find candidates, then confirm with protocol context before I write anything down.

### 3.3 Membership, ranges, and functions

```
# Set membership beats a chain of or
tcp.port in {22 3389 5900 5985 5986}
http.response.code in {401 403 404 500 502 503}
ip.addr in {10.10.10.10 10.10.10.11 10.10.10.12}

# Address ranges with CIDR inside a filter
ip.addr == 10.10.10.0/24
ipv6.addr == fe80::/10

# Functions: upper/lower for case folding, len for field length, string() to coerce
len(dns.qry.name) > 100
upper(http.request.method) == "POST"
string(frame.number) contains "1337"
```

`len()` is the workhorse of anomaly hunting: long DNS names, long URIs, long TLS server names, oversized ICMP payloads. Length is cheap to compute and hard for an attacker to hide, because exfiltration and tunnelling need bytes and bytes need length.

### 3.4 Field presence, protocol layers, and expert fields

A bare field name tests presence: `tls.handshake` means the field exists in the packet. Layer references pick which occurrence I mean when a protocol is encapsulated twice, which happens constantly with tunnels.

```
# Presence tests
dns.flags.response == 0            # queries only
tls.handshake.type == 1            # ClientHello
http.request                       # any HTTP request

# Second IP layer inside a tunnel: inner addresses, not the tunnel endpoints
ip.src#2 == 192.168.50.10

# Expert info is filterable, which makes it a triage engine
_ws.expert.severity == "Error"
_ws.expert.group == "Malformed"
tcp.analysis.flags                 # any TCP analysis event
```

### 3.5 Filter macros and saved filters

Macros turn a parameterised filter into a name. I define them for the questions I ask every week so the filter is identical every time and my reports are comparable.

```
# Define once (Preferences > Filter Macros), use everywhere:
#   Name: longdns   Text: dns.qry.name.len > $1
# Then:
${longdns:100}

#   Name: tohost    Text: ip.addr == $1 && !ip.addr == $2
${tohost:10.10.10.10;10.10.10.2}
```

Saved display-filter buttons in the GUI serve the same purpose for one-click questions. The discipline matters more than the mechanism: the same question, asked the same way, produces results I can compare across captures and across months.

### 3.6 Colouring rules as a second channel

Colouring rules paint packets by filter, in priority order, first match wins. Mine are deliberately boring and stable: TCP resets and retransmissions in a warning colour, DNS errors, TLS alerts, Kerberos errors, HTTP 5xx, and anything matching my current investigation in a colour nothing else uses. Two warnings from experience. Colouring is a display aid, not evidence; a screenshot of red packets proves nothing without the filter that painted them. And a rule set with forty colours is a rainbow that hides the one packet that matters; six rules I understand beat forty I inherited.

### 3.7 The filters I actually live in

```
# Conversations with one host, nothing else
ip.addr == 10.10.10.25

# New TCP connections: SYN without ACK
tcp.flags.syn == 1 && tcp.flags.ack == 0

# Refused or reset connections
tcp.flags.reset == 1

# DNS errors and odd record types
dns.flags.rcode != 0
dns.qry.type in {16 99 10}        # TXT, SPF(99, historic), NULL

# TLS ClientHello with the server name visible
tls.handshake.type == 1 && tls.handshake.extensions_server_name

# HTTP requests, errors, and uploads
http.request.method == "POST"
http.response.code >= 400

# Cleartext credential protocols, presence alone is a finding
ftp.request.command == "PASS"
telnet
http.authorization

# SMB file access and Kerberos errors
smb2.cmd == 5                      # CREATE
kerberos.error_code != 0

# Anything Wireshark itself flagged
_ws.expert.severity >= "Warn"
```

## 4. TCP analysis in depth

TCP is where captures earn their keep, because TCP keeps receipts: sequence numbers, acknowledgements, windows, and retransmissions reconstruct exactly what each side believed, sent, lost, and waited for. Wireshark's TCP analysis flags are computed from the capture's point of view, which is both their power and their limit: the analyser only knows what the capture saw, so a capture taken mid-flow or with drops produces confident flags about a conversation it only partly witnessed.

### 4.1 Sequence and acknowledgement reading

Relative sequence numbers (the GUI default) count bytes from the start of the stream, which is how I read application progress: "the server sent 1.4 MB, the client acknowledged 1.1 MB, then the window closed" is a sentence I can defend. Absolute numbers matter when correlating two captures of the same flow taken at different points, because the ISN is the one identifier both captures share.

The acknowledgement number is the receiver's statement of the next byte it expects, which makes it a loss detector: duplicate ACKs mean segments arrived out of order or not at all, and the count and timing of those duplicates separate ordinary reordering from real loss.

```
# Follow one stream and read it as a byte ledger
tcp.stream == 42

# Duplicate ACKs and out-of-order arrivals, the loss story
tcp.analysis.duplicate_ack
tcp.analysis.out_of_order
tcp.analysis.retransmission
tcp.analysis.fast_retransmission
tcp.analysis.spurious_retransmission
```

### 4.2 Retransmission taxonomy, and why the distinctions matter

Wireshark separates events that lazy reading lumps together as "retransmissions", and the separation is the diagnosis.

A plain **retransmission** means the sender resent data the capture had already seen, after a timeout or an ACK clock that stalled. A **fast retransmission** follows three duplicate ACKs, meaning the receiver was alive and talking and a specific segment was missing; the path works, one packet did not survive it. A **spurious retransmission** means the original actually arrived and the ACK was merely delayed or the capture point saw things in a misleading order; the network is healthier than the flag count suggests. **Out-of-order** arrivals within a small window are normal on multipath and bonded links and are not loss at all until the gap persists.

My reading order on a sick flow: count fast retransmissions first (real loss on a working path), then timeout retransmissions (path or receiver silence), then spurious (capture artefact or ACK delay), then check whether retransmitted segments are acknowledged promptly or also lost, because loss of retransmissions means congestion collapse or a dead path, not a noisy link.

### 4.3 Zero window, window scaling, and who is actually slow

The receive window is the receiver's advertised buffer space. A **zero window** means the receiving application is not reading: the sender must stop, and it probes with one-byte persist probes until the window opens. Zero windows blame the receiver or its application, not the network, and the duration of the zero-window episode is usually the exact duration of the user's complaint.

Window scaling multiplies the 16-bit window field by a factor negotiated in the SYN. If I read window sizes without checking the scale factor from the handshake, I will report a 64 KB ceiling on a flow that actually had megabytes available. Wireshark applies the scale when it saw the SYN; on a mid-flow capture it cannot, and the displayed window is the raw field. That single fact explains a large share of "Wireshark says the window is tiny" confusion.

```
tcp.analysis.zero_window
tcp.analysis.zero_window_probe
tcp.analysis.window_full
tcp.window_size_value < 1024 && tcp.flags.ack == 1
```

**Window full** is the sender's side of the story: the sender has filled the advertised window and is waiting for ACKs, which on a long-fat path means throughput is window-limited, and the fix is bigger buffers or scaling, not a faster link. Throughput ceiling equals window divided by round-trip time; I compute it before I let anyone buy bandwidth.

### 4.4 RTT, Karn's algorithm, and graphing delay

Wireshark estimates RTT from ACK timing, excluding retransmitted segments because an ACK for retransmitted data cannot be attributed to a specific transmission (Karn's algorithm). The TCP stream graph (Statistics → TCP Stream Graphs → Round Trip Time) plots it per segment; a healthy flow is a band, a congested flow is a staircase climbing as queues fill, and a flow with a step change mid-connection has been rerouted or has hit a policer.

The time-sequence graph (Stevens) is the one I show clients: sequence number against time, slope is throughput, flat stretches are stalls, and the shape of the flat stretch — window-limited sawtooth versus dead silence — separates application pauses from network loss at a glance.

### 4.5 Stream reassembly and its pitfalls

Follow TCP Stream reassembles payload in sequence order. It is indispensable and it has edges: overlapping segments with different payload (an evasion technique and also a middlebox artefact) are resolved by capture order, which may not match what the endpoint accepted; mid-stream captures start mid-sentence; and retransmissions with modified payload, the oldest IDS evasion trick there is, mean the reassembled stream is one possible interpretation, not ground truth. When reassembly matters forensically, I export the raw stream, hash it, and state the overlap policy I used.

Encrypted or compressed application data reassembles into bytes, not meaning; that is what the TLS section is for.

### 4.6 Handshake forensics

The SYN carries fingerprints: initial window size, MSS, window scale, SACK permission, timestamps, and option order together identify the sending OS family with reasonable confidence, which is how I catch a "Linux server" that handshakes like Windows, or a spoofed source whose SYN options do not match the claimed host's other traffic.

```
# SYN option order and values, the passive fingerprint
tcp.flags.syn == 1 && tcp.flags.ack == 0
tcp.options.mss_val
tcp.options.wscale.shift
tcp.options.sack_perm
```

SYN retransmissions with doubling intervals and no SYN-ACK mean the target is silent: filtered, down, or rate-limiting. An immediate RST means the host is up and the port is closed. An ICMP administratively-prohibited means a firewall answered for it. Three different failures, three different owners, all distinguishable in four packets, and routinely confused in tickets that say only "connection failed".

## 5. UDP and ICMP analysis

UDP has no handshake, no retransmission, and no receipts, so analysis shifts to request/response pairing, ICMP errors quoted back, and application-layer transaction IDs. Wireshark pairs DNS, NTP, DHCP, and similar protocols by ID; an unpaired request with an ICMP port-unreachable in reply is a closed service, an unpaired request with silence is a filter or a dead host, and a response with no request in the capture is either asymmetric routing, a mid-flow capture start, or spoofed traffic, in that order of likelihood.

ICMP deserves more respect than it gets. Destination-unreachable codes separate host-down from port-closed from administratively-prohibited. Fragmentation-needed (or Packet Too Big in IPv6) messages are the entire path-MTU mechanism; a flow that handshakes and then stalls on the first large segment, with no PTB in the capture, is the classic PMTU black hole, usually a firewall eating the ICMP that the connection needs to live.

```
icmp.type == 3                     # destination unreachable, read the code
icmp.type == 3 && icmp.code == 4   # fragmentation needed, DF set
icmpv6.type == 2                   # packet too big
icmp.type == 8 || icmp.type == 0   # echo request/reply
udp && icmp                     # errors quoting UDP, read the inner header
```

ICMP echo with large or patterned payloads is a tunnelling and exfiltration channel, covered in section 13. Ordinary ping payloads are small, periodic, and boring; the moment they are none of those, I read them.

## 6. DNS in depth

DNS is the highest-value protocol in most captures. It is usually cleartext, it names what the host intended to reach before encryption hides everything else, and it is abused for tunnelling, exfiltration, and command and control precisely because it is allowed out of almost every network.

### 6.1 Reading DNS like an investigator

I read queries, not just answers: query name, type, timing, source process behaviour inferred from cadence, response code, and answer TTLs. A workstation resolving a name once and connecting is normal. A workstation resolving hundreds of unique subdomains under one parent, each answered or NXDOMAIN, is encoding data or being driven by a DGA, and the parent domain is the finding.

```
dns.flags.response == 0                       # queries only
dns.qry.type == 16                            # TXT: tunnelling's favourite
dns.qry.type == 10                            # NULL: almost never legitimate
dns.flags.rcode == 3                          # NXDOMAIN: DGA and typosquatting smoke
len(dns.qry.name) > 80                        # encoded payloads need length
dns.qry.name matches "^[a-z0-9]{30,}\\."      # long label: base32/hex payload shape
```

Entropy is the other tell. Human names have vowels, words, and structure; encoded data is uniformly random across its alphabet. I do not need a statistics package to see it: a label with no vowels, mixed digits, and length near the 63-character label limit is not a hostname anyone typed.

### 6.2 Tunnelling and exfiltration signatures

DNS tunnelling tools (iodine, dnscat2, and their descendants) share physics they cannot escape: many queries, long names, TXT or NULL or private-use types for downstream capacity, high query rate to one parent domain, and responses carrying data back. Upstream data rides in query labels, so query length and uniqueness are the detector; downstream rides in answers, so TXT answer size is the detector.

```
# Candidate tunnel parents: count queries per registrable domain in tshark
tshark -r capture.pcapng -Y "dns.flags.response==0" -T fields -e dns.qry.name \
  | awk -F. '{print $(NF-1)"."$NF}' | sort | uniq -c | sort -nr | head -20
```

That one pipeline has found more real tunnels than any signature I own, because it asks the structural question — who is one domain absorbing an absurd share of queries — instead of matching tool names.

### 6.3 DGA patterns

Domain generation algorithms produce bursts of NXDOMAINs as malware cycles candidate domains until one resolves. The signature is temporal: dozens of failed resolutions from one host in minutes, algorithmically shaped names, then a success followed immediately by a connection to the answer. I filter the NXDOMAINs, group by source, and read the burst; a single NXDOMAIN is a typo, forty in a minute is a program.

### 6.4 DNS over HTTPS and DNS over TLS: the visibility limit

DoH (HTTPS to a resolver, port 443) and DoT (TLS, port 853) remove query names from the capture. What remains is metadata: the resolver endpoint's identity from SNI or destination, connection timing, and query/response size patterns that leak approximate name lengths. I state the limit plainly in reports: with DoH enforced by policy to a known resolver, network capture cannot enumerate resolved names, and the evidence has to come from the resolver logs or the endpoint. Pretending otherwise wastes everyone's time. Detecting unauthorised DoH is still a capture task: TLS to known DoH provider addresses with HTTP/2 patterns and no preceding cleartext DNS is a policy finding in environments that mandate internal resolvers.


## 7. TLS in depth

TLS is where the capture goes dark, and the analyst's job becomes reading the frame around the darkness: handshake metadata, certificate contents, fingerprintable client behaviour, session patterns, and record sizes. Done well, that is a great deal. Done carelessly, it becomes inventing plaintext I cannot see.

### 7.1 Reading the handshake

In TLS 1.2 the handshake is fully visible: ClientHello (offered versions, cipher suites, extensions, SNI, ALPN), ServerHello (chosen suite), Certificate (the server's identity, in clear), key exchange, and Finished. In TLS 1.3 the ServerHello onward is encrypted with handshake keys, so the certificate and chosen parameters beyond the version vanish from passive view; what remains is the ClientHello, the ServerHello's key share, record sizes, and timing.

```
tls.handshake.type == 1        # ClientHello
tls.handshake.type == 2        # ServerHello
tls.handshake.type == 11       # Certificate (TLS 1.2 visible)
tls.handshake.type == 16       # ClientKeyExchange (1.2)
tls.alert_message              # alerts: version, handshake failure, cert problems
tls.handshake.extensions_server_name contains "example"
tls.handshake.extensions_alpn_str
```

The SNI extension names the intended host in cleartext in both versions unless Encrypted Client Hello is deployed, which makes SNI the workhorse of TLS triage: it is how I enumerate what a host actually contacted behind a CDN address shared by ten thousand sites.

### 7.2 JA3 and JA4 fingerprinting

JA3 hashes the ClientHello's version, cipher list, extension list, elliptic curves, and point formats into an MD5 that identifies the client software stack — browser, library, malware family — regardless of destination. Wireshark computes it natively when the field is enabled.

```
tls.handshake.ja3
tls.handshake.ja3_full
tls.handshake.ja4
```

JA4 is the successor format: human-readable prefix (protocol, version, SNI presence, cipher and extension counts, ALPN) plus truncated hashes, designed to survive the extension-order randomisation that modern Chrome uses to break JA3. My practice: fingerprint the fleet, baseline the handful of hashes a healthy estate produces, and investigate the hash that appears once, at 03:00, from a server that should not be browsing anything. A fingerprint is a lead, not a verdict; libraries are shared by honest software and malware alike, and the destination and behaviour complete the picture.

### 7.3 Decryption with key logs, and its hard limits

When I control the endpoint — my lab, an authorised test host, a browser I launched — I can log session secrets and decrypt the capture fully. Browsers and many libraries honour the SSLKEYLOGFILE environment variable, writing per-session secrets that Wireshark reads via Preferences → Protocols → TLS → (Pre)-Master-Secret log filename, or in pcapng, embedded directly in a Decryption Secrets Block so the file carries its own keys.

```bash
# Lab browser with key logging; the log decrypts exactly this session's traffic
SSLKEYLOGFILE=/evidence/keys.log chromium --user-data-dir=/tmp/lab-profile

# tshark with the same key log
tshark -r lab.pcapng -o tls.keylog_file:/evidence/keys.log \
  -Y http2 -T fields -e http2.headers.path
```

The limits are absolute and I state them to clients before they ask. Passive decryption of other people's TLS 1.3, or of TLS 1.2 with ephemeral key exchange (ECDHE), is not possible from the capture alone; that is the design working. RSA key transport suites in TLS 1.2 can be decrypted with the server's private key, which is why they are deprecated and why their presence in a handshake is itself a finding. A capture plus a key log is also a loaded weapon: it contains the plaintext of everything in the session, so it gets evidence handling, not email attachments.

### 7.4 Session resumption, tickets, and tracking

Resumption (session IDs, session tickets, TLS 1.3 PSK) lets a client reconnect without a full handshake. For the analyst, resumption links connections: the same ticket presented from a new address ties sessions together, and a full handshake where resumption was expected can mark a different client stack behind the same NAT. TLS 1.3 encrypts most of this, which is a privacy improvement and an investigation cost, and I report it as both.

### 7.5 Certificate analysis

Where certificates are visible (TLS 1.2, or decrypted 1.3), I read them as documents: subject and SANs against the SNI that asked for them, issuer, validity window against the capture date, key size and signature algorithm, and self-signed or internal-CA issuance where public issuance was expected. Mismatches are findings: SNI says one name, certificate says another; expired certificates still in production; a certificate issued yesterday for a domain the business has used for a decade, which is what interception and hasty incident response both look like.

```
x509sat.printableString
tls.handshake.certificate
x509af.notAfter
```

### 7.6 ECH and the shrinking metadata

Encrypted Client Hello encrypts the inner ClientHello, including the real SNI, leaving an outer name belonging to the provider. As ECH spreads, passive SNI enumeration dies, and TLS analysis retreats to endpoints, timing, sizes, and endpoint cooperation. I plan investigations knowing this: the capture of 2027 will answer fewer questions than the capture of 2024, and the honest report says which questions moved to the endpoint and the resolver.

### 7.7 Record sizes as a side channel

Even fully encrypted, record lengths and inter-record timing leak structure: request/response cadence, approximate object sizes, beacon periodicity, and interactive-versus-bulk behaviour. Section 12 builds detection on exactly this. The discipline is to claim only what sizes support — "periodic 200-byte requests with 1.2 KB responses for six hours" — and not to narrate plaintext I never saw.

## 8. HTTP, HTTP/2, and HTTP/3 analysis

### 8.1 HTTP/1.1: the readable web

Cleartext HTTP remains common inside networks, on management interfaces, and in the first hop before redirect, and it is a confession booth: method, URI, headers, cookies, authorisation, body. My triage filters find the events; following the stream reads the story.

```
http.request.method in {"PUT" "DELETE" "PATCH"}
http.response.code >= 500
http.request.uri contains ".."          # traversal attempts, then verify context
http.user_agent contains "curl"
http.cookie contains "session"
http.authorization                       # credentials on the wire, a finding alone
http.content_type contains "application/x-www-form-urlencoded"
```

Header order and casing fingerprint client libraries the way JA3 fingerprints TLS stacks; a "browser" User-Agent with curl's header order is a script wearing a costume. Request smuggling indicators — duplicate Content-Length, Content-Length with Transfer-Encoding, obs-fold whitespace — are visible in captures before they are visible in server logs, because the capture shows what was sent, not what the server chose to parse.

### 8.2 HTTP/2: multiplexed, compressed, still legible when decrypted

HTTP/2 over TLS needs decryption to read; h2c cleartext appears in service meshes and lab setups. Frames multiplex many streams over one connection, headers are HPACK-compressed, and the analysis unit becomes the stream ID. Wireshark reassembles headers and data per stream when keys are available.

```
http2.streamid == 15
http2.headers.path contains "/api/"
http2.headers.status >= 400
http2.type == 3                  # RST_STREAM: who cancelled what, and why
http2.settings.max_concurrent_streams
```

RST_STREAM floods and settings abuse are the HTTP/2 denial-of-service shapes; in a capture they read as frame-rate anomalies on one connection, which IO graphs show immediately.

### 8.3 HTTP/3 and QUIC: the encrypted transport

QUIC encrypts transport headers as well as payload, runs over UDP, migrates across address changes, and leaves the passive analyst with the Initial packet's TLS ClientHello (SNI usually visible), connection IDs, packet sizes, and timing. Version negotiation, Retry packets, and long-header packet types are readable; streams, headers, and loss behaviour are not, without endpoint keys.

```
quic.long.packet_type == 0       # Initial
quic.long.packet_type == 3       # Retry
tls.handshake.extensions_server_name && quic
udp.port == 443
```

My stance in reports: QUIC is legitimate, increasingly default, and a visibility decision. Environments that need inspection must terminate or block-and-fallback at policy points; the capture alone will not reconstruct HTTP/3 semantics, and any tool claiming otherwise from passive data is guessing.

## 9. Active Directory on the wire: SMB, Kerberos, LDAP, NTLM

An AD investigation lives or dies on four protocols. Together they show who authenticated, to what, with which mechanism, what they touched, and whether the authentication itself was abused.

### 9.1 Kerberos: tickets tell the story

Kerberos exchanges are structured and legible: AS-REQ/AS-REP for initial authentication (TGT issuance), TGS-REQ/TGS-REP for service tickets, AP-REQ for service access, and errors with precise codes. I read cname (who), sname (what service), realm, encryption types, and error codes.

```
kerberos.msg_type == 10          # AS-REQ
kerberos.msg_type == 11          # AS-REP
kerberos.msg_type == 12          # TGS-REQ
kerberos.msg_type == 30          # KRB-ERROR
kerberos.error_code == 6         # principal unknown: user enumeration smoke
kerberos.error_code == 24        # pre-authentication failed: password guessing
kerberos.CNameString
kerberos.SNameString contains "krbtgt"
```

Attack shapes have wire signatures. Password spraying reads as many AS-REQs, many distinct cnames, one source, pre-auth failures at a humanly impossible cadence. Kerberoasting reads as one account requesting service tickets for many SPNs in a burst, especially with RC4 encryption type requested where AES is normal, because RC4 tickets crack faster offline. AS-REP roasting targets accounts without pre-authentication: AS-REQs that succeed without the encrypted timestamp step. Golden and silver ticket use is harder from the wire alone — the tickets are well-formed — but anomalous lifetimes, encryption types, and PAC inconsistencies are the leads, and I say lead, not proof.

Encryption type is a finding by itself: RC4-HMAC (etype 23) where the domain supports AES, DES anywhere, and single-DES in a modern capture is a museum piece that should not exist.

### 9.2 NTLM: the legacy that will not die

NTLM challenge-response appears in SMB, HTTP, and LDAP binds where Kerberos was not used, and its presence asks a question: why is this client, in this decade, negotiating NTLM to that server? Relay attacks depend on it; downgrade is often attacker-induced. I enumerate NTLM where it appears, read the negotiate flags for signing and sealing, and treat unsigned SMB with NTLM as relayable until proven otherwise.

```
ntlmssp.messagetype == 1         # negotiate
ntlmssp.messagetype == 2         # challenge
ntlmssp.messagetype == 3         # authenticate: username, workstation, domain
ntlmssp.auth.username
ntlmssp.negotiate.sign
```

### 9.3 SMB: file access, named pipes, and lateral movement

SMB2/3 analysis centres on session setup (who), tree connect (which share), CREATE (which file or pipe), and the dialect and signing negotiated. Named pipes are the RPC highways of lateral movement: svcctl for service creation, winreg, samr, lsarpc, and the pipes behind PsExec-style execution all cross SMB and are visible by name even when the RPC payload needs deeper dissection.

```
smb2.cmd == 0                    # NEGOTIATE: dialect offered and chosen
smb2.cmd == 1                    # SESSION_SETUP
smb2.cmd == 3                    # TREE_CONNECT: read smb2.tree for the share path
smb2.cmd == 5                    # CREATE: read smb2.filename
smb2.filename contains "svcctl"
smb2.filename contains "\\PIPE\\"
smb2.flags.response == 1 && smb2.nt_status != 0
```

SMB signing disabled plus NTLM is the relay precondition; SMB1 anywhere is a finding with a date on it; and a workstation suddenly tree-connecting to ADMIN$ and C$ on many hosts in sequence is lateral movement until a software deployment schedule proves otherwise. Encryption (SMB3) hides filenames; its absence on sensitive shares is a data-protection finding, and its presence moves my evidence needs to the endpoint, which I state rather than lament.

### 9.4 LDAP: directory queries as reconnaissance

LDAP binds and searches show directory reconnaissance in plain structure when not sealed: search bases, filters, and requested attributes. A workstation enumerating users, groups, computers, and SPNs with broad filters is running a collection tool or an admin script, and the filter text usually says which.

```
ldap.protocolOp == 0             # bind request
ldap.protocolOp == 3             # search request: read ldap.filter
ldap.filter contains "servicePrincipalName"
ldap.filter contains "adminCount"
ldap.resultCode != 0
```

Simple binds with cleartext passwords over LDAP (not LDAPS, not StartTLS, not SASL-sealed) put domain credentials on the wire; finding one is a critical report line with a frame number attached.

## 10. Credential exposure hunting, authorised

In an authorised test, hunting cleartext credentials in a capture is both a finding generator and a responsibility: every credential I extract is a secret I now hold, and it gets handled, stored, and reported as one. I hunt by protocol first, pattern second.

```
ftp.request.command in {"USER" "PASS"}
pop.request.command == "PASS"
imap.request contains "LOGIN"
smtp.req.command == "AUTH"
http.authorization
ldap.simple
telnet
```

The HTTP authentication scheme that sends base64 credentials, which is encoding, not encryption; Wireshark decodes it in the packet details and I quote the frame, not the password, in reports, with the credential itself delivered through the agreed secure channel. SNMP shared strings, RADIUS shared secrets' observable attributes, and database protocols with cleartext or weakly hashed authentication (old MySQL native password, for example) round out the usual harvest. The finding is never "I found a password"; it is "this system transmits reusable credentials in cleartext to anyone with capture access to this segment, frame 12,441, and here is the segmentation and protocol change that closes it."


## 11. C2 beaconing detection by timing

Malware that takes orders must check in, and checking in on a schedule is a statistical confession. Human traffic is bursty, diurnal, and irregular; a beacon is a metronome with jitter applied by someone who read the same detection papers I did. My job is to measure regularity honestly, including the jitter, instead of eyeballing an IO graph and feeling suspicious.

### 11.1 The measurement

For a candidate flow I extract connection start times (SYNs, DNS queries, TLS ClientHellos, HTTP requests) and compute inter-arrival deltas: mean, standard deviation, and the coefficient of variation (stdev divided by mean). A human browsing session has a coefficient well above 1. A naive beacon sits near 0. A jittered beacon with ±20% uniform jitter sits around 0.1 to 0.2, still far below human behaviour over hours. Duration matters: ten regular intervals is a coincidence or a cron job; six hours of them is a program with a schedule, and then I ask whose program.

```bash
# Connection start times for one destination, then delta statistics
tshark -r capture.pcapng -Y "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==203.0.113.50" \
  -T fields -e frame.time_epoch > /tmp/beacon-times.txt

python3 - <<'EOF'
import statistics
t = [float(x) for x in open('/tmp/beacon-times.txt') if x.strip()]
d = [b - a for a, b in zip(t, t[1:])]
if len(d) > 2:
    print(f"events={len(t)} mean={statistics.mean(d):.2f}s "
          f"stdev={statistics.pstdev(d):.2f}s cv={statistics.pstdev(d)/statistics.mean(d):.3f} "
          f"min={min(d):.2f} max={max(d):.2f}")
EOF
```

### 11.2 Size regularity, the second axis

Beacons also repeat sizes: small request, small response, occasional large tasking or result. I plot or tabulate TLS record lengths or TCP payload lengths per connection and look for a dominant size pair. Timing regularity plus size regularity plus a destination with no business purpose is a case. Any one alone is a curiosity with innocent explanations — software update checks, telemetry, NTP, monitoring agents, and licence heartbeats all beacon legitimately, and I enumerate those first so my report survives the first question from the client's IT lead.

### 11.3 IO graphs and flow graphs as instruments

Statistics → I/O Graphs with a display filter per candidate flow turns periodicity into a visible comb. I set the interval near the suspected period divided by ten, because a graph binned at the period itself aliases regularity into flatness. Flow graphs (Statistics → Flow Graph) show request/response alternation for one conversation and expose the metronome in a single screen. Both are instruments for forming the hypothesis; the delta statistics are the evidence.

### 11.4 Sleep, jitter, and long-haul beacons

Modern implants sleep long and jitter hard, and some beacon over DNS or inside legitimate cloud services where destination reputation helps the attacker. The counter is patience and aggregation: longer captures, grouping by parent domain or SNI rather than address, and correlating first-seen timing with process execution evidence from the endpoint. A capture of one hour cannot acquit a host of a four-hour beacon, and I write the observation window into every negative finding.

## 12. Data exfiltration patterns

Exfiltration is volume with intent, and the capture shows volume honestly. My method is accounting first, content second: per-host, per-destination bytes in each direction, ranked, with the ratio of upload to download made explicit. Workstations download far more than they upload; a host that uploaded 800 MB to one external address overnight has a story to tell regardless of protocol.

```bash
# Conversations ranked by bytes: the exfiltration shortlist
tshark -r capture.pcapng -q -z conv,ip | head -40
tshark -r capture.pcapng -q -z conv,tcp | head -40

# Endpoints: who moved the most data, in which direction
tshark -r capture.pcapng -q -z endpoints,ip | head -40
```

Channel by channel, the shapes I know:

**DNS.** Covered in section 6: long unique labels up, TXT answers down, one parent domain absorbing the flow. Upload volume hides in query count times label length; I estimate bytes exfiltrated from label characters after subtracting the parent domain and encoding overhead, and I label it an estimate.

**ICMP.** Echo requests with payloads far beyond the 32–56 byte norm, high request counts, and payload entropy that is not the repeating alphabet pattern of a real ping. Response payloads that echo request data are normal; request payloads that never repeat are data leaving.

```
icmp.type == 8 && data.len > 100
icmp && frame.len > 200
```

**HTTPS.** The hard case, because the channel is legitimate. Signals are destination novelty, upload-heavy ratio, sustained throughput to a file-sharing or paste-style service the business does not use, and timing that starts after staging behaviour elsewhere in the capture (archive creation is endpoint evidence; the upload is mine). I report volumes, destinations, SNI, and timing, and I do not claim contents I cannot see.

**Email and file protocols.** SMTP with large attachments to external recipients, FTP/SFTP bulk uploads, SMB writes to a single host accumulating files from many sources before an external transfer: each reads plainly in conversations and protocol statistics once I rank by bytes instead of packet count. Packet count flatters chatty protocols; bytes convict transfers.

**Slow exfiltration.** The deliberate drip — kilobytes per hour inside otherwise normal traffic — defeats volume ranking and yields only to duration, destination focus, and endpoint correlation. I say so in reports rather than implying the capture cleared anyone.

## 13. VoIP: SIP and RTP analysis

Voice captures fail in characteristic ways and Wireshark's telephony tools are built for them. SIP signalling (INVITE, 100 Trying, 180 Ringing, 200 OK, ACK, BYE) sets up the call; SDP bodies negotiate codecs and media ports; RTP carries the audio; RTCP reports loss and jitter from the receivers' own measurements.

```
sip.Method == "INVITE"
sip.Status-Code >= 400
sip.to.user contains "1001"
rtp.ssrc
rtcp.pt == 200                   # sender report
rtcp.pt == 201                   # receiver report: loss, jitter, round trip
```

Statistics → RTP → RTP Streams gives per-stream packet loss, jitter, and delta analysis; Telephony → VoIP Calls reconstructs call legs; the RTP player plays the audio where policy and law permit, and I treat call audio as the most sensitive content a capture can hold. One-way audio is almost always a NAT or firewall pinhole problem visible as RTP flowing in one direction with RTCP complaints in the other. Registration storms and INVITE floods with sequential called numbers are toll-fraud scanning, and the called-number pattern is the evidence. SIP over UDP with cleartext digest authentication invites offline password cracking from captured hashes, which is a hardening finding: use TLS, strong secrets, and rate limiting at the registrar.

## 14. 802.11 wireless analysis

Wireless capture is a different instrument: monitor mode, channel discipline, and radiotap metadata, with the constant caveat that I hear only the channel I am on, at the signal strength my position affords.

### 14.1 Capture discipline

```bash
# Monitor mode on Linux, fixed channel, radiotap headers preserved
sudo ip link set wlan0 down
sudo iw dev wlan0 set type monitor
sudo ip link set wlan0 up
sudo iw dev wlan0 set channel 6
dumpcap -i wlan0 -w wireless-ch6.pcapng

# Channel hopping surveys the band but misses frames on every channel
# it is not currently visiting; survey first, then sit on the channel that matters
```

### 14.2 Management frames and attacks as shapes

```
wlan.fc.type_subtype == 0x08     # beacon
wlan.fc.type_subtype == 0x00     # association request
wlan.fc.type_subtype == 0x0c     # deauthentication
wlan.fc.type_subtype == 0x0a     # disassociation
wlan.ssid == "LabNet"
wlan.bssid == aa:bb:cc:dd:ee:ff
eapol                            # 4-way handshake frames
```

Deauthentication floods read as bursts of deauth frames with spoofed source addresses and reason codes, aimed at forcing reconnection and handshake capture. Protected management frames (802.11w) exist precisely to stop this; their absence on a corporate SSID is a configuration finding. Evil-twin shape: the same SSID from an unknown BSSID with stronger signal, often with weaker security settings than the real network, and clients associating to it. I compare beacon capabilities — RSN information, AKM suites, cipher suites — between the known BSSID and the suspect, because the twin usually cannot clone what it does not know.

### 14.3 WPA handshake capture and its limits

The WPA/WPA2 4-way handshake (EAPOL frames 1–4) contains the material for offline passphrase guessing, which is why capturing it in an authorised test, then cracking it in the lab with a wordlist, proves passphrase strength rather than merely asserting policy. Wireshark with the passphrase entered in 802.11 preferences decrypts the session for analysis. The limits matter: WPA3-SAE resists this offline attack by design; enterprise 802.1X has no shared passphrase to crack; and a handshake I captured by deauthenticating real users on a network I do not own is not a test, it is an incident. Authorisation and scope, in writing, every time.

## 15. The expert information system

Expert info is Wireshark's own anomaly ledger: malformed packets, checksum failures, retransmissions, zero windows, decryption failures, protocol violations, each with severity and group. I use it as triage, never as verdict.

```
_ws.expert.severity == "Error"
_ws.expert.severity == "Warn"
_ws.expert.group == "Checksum"
_ws.expert.message contains "retransmission"
```

Two disciplines keep it honest. First, severity is the dissector author's opinion; a "malformed" flag on a proprietary protocol often means the dissector is incomplete, not that the packet is hostile. Second, absence of expert flags means the dissectors were satisfied, not that the traffic was benign; a perfectly formed DNS tunnel raises no expert event at all. Expert info tells me where to look first. The looking is still mine.

## 16. Statistics: conversations, endpoints, hierarchy, graphs

Statistics turn a packet list into a map, and I build the map before I chase packets.

**Protocol hierarchy** answers "what is this network actually doing" in one screen: share of frames and bytes by protocol, with the long tail where tunnels and forgotten services live. A protocol I cannot explain at 2% of bytes outranks a protocol I understand at 60%.

**Conversations** rank pairs by packets and bytes, separately, because they answer different questions: packets find chatty control channels and scans; bytes find transfers. Direction splits (A→B versus B→A) expose upload-heavy flows at a glance.

**Endpoints** rank single hosts the same way and expose the one workstation talking to forty external addresses, or the server receiving from the whole segment.

**IO graphs** plot rate over time, overall or per filter, and are how I see bursts, periodicity, diurnal shape, and the exact minute something started. **Flow graphs** sequence one conversation's messages and are how I explain a handshake failure to a non-specialist without hand-waving.

```bash
# The same statistics without the GUI, for reports and pipelines
tshark -r capture.pcapng -q -z io,phs
tshark -r capture.pcapng -q -z conv,tcp
tshark -r capture.pcapng -q -z endpoints,ip
tshark -r capture.pcapng -q -z expert
```

## 17. tshark mastery

tshark is Wireshark's dissectors with a command line, which makes it scriptable, pipeline-friendly, and usable on the server where the capture lives. Everything in this section assumes I have already decided the question; tshark is how I ask it ten thousand times.

### 17.1 Fields mode: structured extraction

```bash
# Tab-separated fields, one row per packet, header included
tshark -r capture.pcapng -Y "dns.flags.response==0" \
  -T fields -e frame.number -e frame.time_epoch -e ip.src -e dns.qry.name -e dns.qry.type \
  -E header=y -E separator=$'\t' -E occurrence=f

# occurrence matters when a field repeats: f=first, l=last, a=all
tshark -r capture.pcapng -Y http.request -T fields \
  -e ip.src -e http.host -e http.request.uri -e http.user_agent
```

Fields mode is the bridge to awk, sort, uniq, and Python. Ninety percent of my capture analysis is tshark extracting fields and standard tools aggregating them, because aggregation in a pipeline is transparent and rerunnable in a way GUI clicking is not.

### 17.2 Statistics with -z

```bash
tshark -r capture.pcapng -q -z io,phs                      # protocol hierarchy
tshark -r capture.pcapng -q -z conv,ip                     # IP conversations
tshark -r capture.pcapng -q -z endpoints,tcp               # TCP endpoints
tshark -r capture.pcapng -q -z expert                      # expert info summary
tshark -r capture.pcapng -q -z dns,tree                    # DNS statistics tree
tshark -r capture.pcapng -q -z http,tree                   # HTTP request statistics
tshark -r capture.pcapng -q -z io,stat,60,"COUNT(tcp.flags.syn)tcp.flags.syn==1"
tshark -r capture.pcapng -q -z follow,tcp,ascii,42         # follow stream 42
tshark -r capture.pcapng -q -z follow,udp,hex,7
```

### 17.3 JSON and EK output for machines

```bash
# Full dissection as JSON for downstream tooling; large, so filter first
tshark -r capture.pcapng -Y "tls.handshake.type==1" -T json \
  -e frame.number -e ip.src -e tls.handshake.extensions_server_name

# EK (Elasticsearch bulk) format for indexing pipelines
tshark -r capture.pcapng -T ek > capture.ndjson
```

JSON output includes every field the dissectors produced, which makes it powerful and enormous; I select fields with -e unless the consumer genuinely needs the whole tree.

### 17.4 Two-pass analysis and read filters

Some analysis needs state across packets — TCP analysis flags, reassembly, request/response pairing — and tshark's single pass cannot compute it while streaming. The -2 flag forces two passes over the file, enabling the same analysis the GUI shows.

```bash
# Retransmissions need two-pass state; without -2 the flags are absent
tshark -2 -r capture.pcapng -Y "tcp.analysis.retransmission" \
  -T fields -e frame.number -e ip.src -e ip.dst -e tcp.stream

# Read filter (-Y) versus capture filter (-f): -Y is display syntax on a file,
# -f is BPF at capture time. Mixing them up silently returns nothing.
tshark -r capture.pcapng -Y "http.response.code>=500" -c 20
```

### 17.5 Writing filtered subsets

```bash
# Carve one conversation into its own evidence file, pcapng preserved
tshark -r capture.pcapng -Y "tcp.stream==42" -w stream42.pcapng

# Everything except the backup traffic that drowns the signal
tshark -r capture.pcapng -Y "!(ip.addr==10.10.10.200 && tcp.port==445)" -w trimmed.pcapng
```

Carved subsets get their own hash and a note naming the parent file and the exact filter, so the chain from original to exhibit is reproducible by anyone.

## 18. editcap, mergecap, text2pcap, reordercap, capinfos

The companion tools do file surgery that the GUI does badly or not at all.

```bash
# capinfos: the capture's identity card — packets, duration, rates, drops, hashes
capinfos capture.pcapng
capinfos -M capture.pcapng

# editcap: slice by packet number, time, or count; convert formats; set snaplen
editcap -r capture.pcapng first1000.pcapng 1-1000
editcap -A "2026-12-11 02:00:00" -B "2026-12-11 03:00:00" capture.pcapng hour.pcapng
editcap -F pcap capture.pcapng capture.pcap
editcap -s 96 capture.pcapng headers.pcapng

# Anonymise addresses for sharing a capture outside the evidence boundary.
# --anonymize rewrites IP addresses; review what else the file still reveals.
editcap --anonymize capture.pcapng shared.pcapng

# mergecap: combine captures, chronologically by default
mergecap -w merged.pcapng sensor-a.pcapng sensor-b.pcapng

# reordercap: sort a merged or misordered file by timestamp
reordercap merged.pcapng sorted.pcapng

# text2pcap: turn a hex dump into a capture for dissector testing
text2pcap -T 1234,80 dump.txt test.pcap
```

Merging captures from two vantage points duplicates packets both sensors saw; deduplication with editcap's duplicate removal (`editcap -d`, with a time window) helps, and stating the duplication in the report helps more. Anonymisation deserves suspicion: rewriting IP addresses while leaving DNS names, SNI, hostnames, and payloads intact anonymises almost nothing, and I review shared captures field by field before they leave.

## 19. pcap versus pcapng

Classic pcap is a global header and packets: link type, snaplen, timestamps, bytes. It has no place for comments, interface descriptions, name resolution, statistics, or secrets. pcapng is a block format that carries all of those, and the extra blocks are evidence-grade features, not decoration.

- **Section and Interface Description Blocks** record where and how the capture was taken, interface names, speeds, and timestamp resolution.
- **Enhanced Packet Blocks** carry per-packet comments; I annotate decisive frames in the working copy so the next analyst starts where I finished.
- **Name Resolution Blocks** store the address-to-name mapping as it was at capture time, freezing DNS truth that would otherwise drift.
- **Interface Statistics Blocks** store drop counts in the file, where section 1.5 needs them.
- **Decryption Secrets Blocks** embed TLS key material so a decrypted investigation is self-contained — and exactly as sensitive as the plaintext.
- **Custom and systemd journal blocks** appear in captures from journal-aware tooling and can tie packets to processes.

```bash
# Inspect what a pcapng file carries beyond packets
capinfos -M capture.pcapng
tshark -r capture.pcapng -q -z expert

# Convert down to pcap only when a tool demands it, knowing what is lost
editcap -F pcap capture.pcapng capture.pcap
```

My default is pcapng everywhere, conversion only at the boundary where a consumer cannot read it, and the conversion noted in the report.


## 20. Custom Lua dissectors and taps

When a protocol is proprietary, undocumented, or too new for a built-in dissector, Lua is how I teach Wireshark to read it without recompiling anything. A dissector registers a protocol, defines fields, parses the buffer, and hands sub-payloads onward. A tap listens to dissected traffic and aggregates. Both run inside Wireshark and tshark identically.

A minimal but real example: a fictional lab telemetry protocol on UDP/9999 with a magic, a type byte, a sequence number, and a length-prefixed payload.

```lua
-- labtelemetry.lua : dissector for a lab telemetry protocol, UDP/9999
-- Frame: magic "LT" (2) | type (1) | seq (2, BE) | len (2, BE) | payload (len)
local proto = Proto("labtel", "Lab Telemetry Protocol")

local f_magic   = ProtoField.string("labtel.magic", "Magic")
local f_type    = ProtoField.uint8("labtel.type", "Message Type",
                    base.DEC, {[1]="Heartbeat", [2]="Reading", [3]="Alert"})
local f_seq     = ProtoField.uint16("labtel.seq", "Sequence", base.DEC)
local f_len     = ProtoField.uint16("labtel.len", "Payload Length", base.DEC)
local f_payload = ProtoField.bytes("labtel.payload", "Payload")

proto.fields = { f_magic, f_type, f_seq, f_len, f_payload }

function proto.dissector(buffer, pinfo, tree)
    if buffer:len() < 7 then return 0 end
    if buffer(0,2):string() ~= "LT" then return 0 end

    pinfo.cols.protocol = "LABTEL"
    local subtree = tree:add(proto, buffer(), "Lab Telemetry")
    subtree:add(f_magic, buffer(0,2))
    subtree:add(f_type, buffer(2,1))
    subtree:add(f_seq, buffer(3,2))
    local plen = buffer(5,2):uint()
    subtree:add(f_len, buffer(5,2))
    if buffer:len() >= 7 + plen then
        subtree:add(f_payload, buffer(7, plen))
    else
        subtree:add_expert_info(PI_MALFORMED, PI_ERROR,
            "Payload truncated: header claims " .. plen .. " bytes")
    end
    return buffer:len()
end

DissectorTable.get("udp.port"):add(9999, proto)
```

```bash
# Load it in tshark; the new fields are filterable immediately
tshark -X lua_script:labtelemetry.lua -r lab.pcapng \
  -Y "labtel.type==3" -T fields -e frame.number -e ip.src -e labtel.seq
```

A tap aggregates without dissecting: count alert messages per source and print a summary at the end, the Lua equivalent of a statistics view.

```lua
-- tap: count labtel alerts per source address
local counts = {}
local tap = Listener.new(nil, "labtel.type == 3")

function tap.packet(pinfo, tvb, tapinfo)
    local src = tostring(pinfo.src)
    counts[src] = (counts[src] or 0) + 1
end

function tap.draw()
    for src, n in pairs(counts) do
        print(string.format("ALERTS %s %d", src, n))
    end
end
```

Discipline for custom dissectors: return 0 when the magic does not match so other dissectors still get their chance, never trust length fields without bounds-checking the buffer, and treat every byte as hostile, because in a real capture it might be. A dissector bug crashes analysis; a dissector that trusts lengths can be turned into the vulnerability.

## 21. Performance on huge captures

A multi-gigabyte capture breaks naive workflows in predictable places: the GUI tries to dissect and colour everything, memory fills with per-packet state, and every filter change re-scans the file. My strategy is reduction before interaction.

```bash
# 1. Identify the file before opening it anywhere
capinfos huge.pcapng

# 2. Carve the time window and the conversation space with tshark first
tshark -r huge.pcapng -Y "frame.time_epoch >= 1765418400 && frame.time_epoch < 1765422000" \
  -w hour.pcapng

# 3. Statistics from the command line; no GUI state at all
tshark -r huge.pcapng -q -z conv,ip > conversations.txt
tshark -r huge.pcapng -q -z io,phs > hierarchy.txt

# 4. Split for parallel or staged analysis; 500 MB pieces
editcap -c 2000000 huge.pcapng part.pcapng
```

In the GUI, I disable name resolution, keep colouring rules few, avoid "resolve physical addresses", and let Wireshark's file-backed packet storage do its work instead of forcing everything into RAM. Two-pass analysis and reassembly are the memory hogs; on huge files I run them on carved subsets, not the original. The principle is the same as log work: never load what a filter can reduce, and never reduce the original, only copies.

Indexing deserves a clear statement: Wireshark does not build a persistent index that makes the second open of a huge file fast in the way a database would. The speed strategy is smaller files, earlier filters, and tshark pipelines, not hope.

## 22. Scanning, spoofing, and infrastructure protocols

### 22.1 Scan shapes

A port scan is a statistical shape before it is a signature: one source, many destination ports or hosts, SYN-only or single-probe packets, minimal payload, high failure ratio. SYN scans leave half-open connections torn down by RST; connect scans complete handshakes; UDP scans provoke ICMP port-unreachables; FIN/NULL/Xmas scans use flag combinations no honest stack sends.

```
tcp.flags.syn==1 && tcp.flags.ack==0 && tcp.len==0
tcp.flags == 0x001                    # FIN only
tcp.flags == 0x000                    # NULL scan
tcp.flags == 0x029                    # FIN+PSH+URG: Xmas
icmp.type==3 && icmp.code==3          # UDP scan responses
```

Slow scans defeat rate thresholds and yield to duration and destination diversity: one source touching two hundred ports over a weekend is a scan at any speed. I aggregate by source over the whole capture before I judge rate.

### 22.2 ARP and neighbour discovery abuse

ARP spoofing reads as unsolicited replies, one MAC claiming many IPs, or an IP whose MAC flaps between two values. I baseline the gateway's MAC from the capture's calm periods and flag changes; gratuitous ARP storms and duplicate-address defences have legitimate causes, so the pattern and timing carry the conclusion.

```
arp.opcode == 2                       # replies: solicited or not, count them
arp.duplicate-address-detected
icmpv6.type == 136                    # neighbour advertisement
icmpv6.type == 134                    # router advertisement: rogue RA hunting
```

Rogue router advertisements on IPv6 segments redirect traffic with one packet type; an RA from anything but the known routers is a finding on sight in a managed network.

### 22.3 DHCP, NTP, and the quiet infrastructure

DHCP starvation and rogue servers read in transaction patterns: many DISCOVERs with varied chaddr, offers from unexpected servers, and clients accepting leases that point DNS at an attacker. NTP amplification and time manipulation matter because every other log's truth depends on clocks; a host whose NTP replies come from an unexpected source has timestamps I must distrust everywhere else.

```
dhcp.option.dhcp == 1                 # DISCOVER
dhcp.option.dhcp == 2                 # OFFER: who is offering, and what DNS?
bootp.option.type == 53
ntp.flags.mode == 4                   # server replies
udp.port == 123 && frame.len > 200    # NTP should not be fat
```

### 22.4 Routing and tunnelling protocols

BGP sessions (TCP/179) with UPDATE churn, route flaps, and unexpected peers are infrastructure evidence; OSPF and EIGRP hellos from unexpected neighbours are the same. Tunnels — GRE (IP protocol 47), IPsec ESP (50), WireGuard (UDP, characteristic handshake sizes), OpenVPN, and DNS/ICMP tunnels from earlier sections — are where traffic goes to become invisible to the segment I captured on. I enumerate tunnel endpoints and volumes even when I cannot read inside, because "4 GB left through an unapproved WireGuard endpoint" is a complete finding without a single decrypted byte.

```
ip.proto == 47                        # GRE
ip.proto == 50                        # ESP
udp.port == 51820                     # WireGuard default, verify by handshake shape
bgp.type == 2                         # BGP UPDATE
```

## 23. IPv6 notes for the analyst

IPv6 changes the defaults: addresses are plentiful and structured, link-local traffic is constant background, multicast replaces broadcast, and extension headers complicate offset-based filtering. The analyst traps are specific. A host has several addresses at once, so endpoint counting by address overcounts hosts; I group by MAC or by /64 where identity matters. Privacy extensions rotate addresses, so yesterday's address is not today's host. Neighbour discovery replaces ARP and carries the spoofing surface with it. And dual-stack estates leak: the IPv4 firewall policy everyone audited, beside an IPv6 path nobody did, with the capture showing which one the traffic actually took.

```
ipv6.addr == fe80::/10                # link-local background
icmpv6.type in {133 134 135 136}      # RS, RA, NS, NA
ipv6.nxt == 59                        # no next header
ipv6.hlim < 10                        # odd hop limits: tunnels, spoofing, loops
```

## 24. Common analyst mistakes and false positives

Collected from my own errors first, because those are the ones I can prove happen.

1. **Blaming the server for capture drops.** Covered in section 1.5; still the most common professional error I see.
2. **Reading mid-flow captures as complete flows.** No SYN means no negotiated options, no window scale, no certainty about who started it.
3. **The != filter trap.** Section 3.1. Result counts that look too big are the tell.
4. **Checksum panic on host-side captures.** Offload artefacts, section 1.1.
5. **Calling every retransmission loss.** Spurious and out-of-order events inflate counts; section 4.2.
6. **Trusting port numbers as protocol identity.** Malware runs on 443, honest services run on 8443; dissectors decode by content when told to, and "Decode As" exists because ports lie.
7. **SNI equals destination equals intent.** CDNs, shared hosting, and domain fronting history say otherwise; SNI is a claim by the client.
8. **Beacon accusations against telemetry.** Update checks and monitoring agents are metronomes by design; enumerate them first, section 11.2.
9. **Expert-info verdicts.** Severity is opinion; section 15.
10. **Timezone mixing.** Capture UTC, server local, analyst local, report silent about which: correlation errors of exactly one timezone are a genre.
11. **Following one stream and generalising.** The stream I opened is the one that looked interesting; base rates live in the statistics I skipped.
12. **Anonymising by IP only.** Section 18; names and payloads remain.
13. **Decrypted equals understood.** TLS decryption gives plaintext; HTTP/2 and gRPC still need stream-level reading, and protobuf without schema is structured guessing.
14. **Negative findings without observation windows.** "No beaconing" in a one-hour capture of a four-hour beacon is a statement about my capture, not the host.

## 25. Field reference: the display-filter fields I reach for

Field names are the vocabulary of every question in this note. This is the working set, grouped the way investigations group them. I keep it here so a filter can be composed without opening the field dictionary mid-incident, and so the exact spelling is never guessed.

### 25.1 Frame and capture metadata

```
frame.number                 frame position in the file, my citation anchor
frame.time_epoch             absolute time as epoch seconds, for pipelines
frame.time_relative          seconds since capture start, for flow reading
frame.time_delta             gap since previous displayed packet
frame.time_delta_displayed   gap since previous packet passing the filter
frame.len                    length on the wire
frame.cap_len                length actually captured (snaplen check)
frame.protocols              colon-separated dissector stack for the packet
frame.coloring_rule.name     which colouring rule painted it, if any
_ws.col.info                 the Info column text, filterable
```

`frame.time_delta_displayed` is the field behind timing analysis inside a filtered view: filter to one beacon flow and the delta column becomes the inter-arrival series without exporting anything.

### 25.2 Ethernet, VLAN, and link layer

```
eth.src / eth.dst            MAC addresses
eth.type                     EtherType: 0x0800 IPv4, 0x86dd IPv6, 0x0806 ARP, 0x888e EAPOL
eth.src.oui                  vendor prefix of the source
vlan.id                      802.1Q VLAN identifier
vlan.priority                802.1p priority code point
llc.dsap / llc.ssap          LLC service access points on non-Ethernet-II frames
```

### 25.3 IPv4 and IPv6

```
ip.src / ip.dst / ip.addr    addresses; ip.addr matches either side
ip.proto                     protocol number: 1 ICMP, 6 TCP, 17 UDP, 47 GRE, 50 ESP
ip.ttl                       time to live; anomalies mark tunnels and spoofing
ip.id                        identification; sequencing fingerprints OS and NAT
ip.flags.mf                  more-fragments flag
ip.frag_offset               fragment offset; overlap is an evasion signal
ip.dsfield.dscp              DSCP marking; QoS policy made visible
ipv6.src / ipv6.dst          IPv6 addresses
ipv6.hlim                    hop limit, the IPv6 TTL
ipv6.nxt                     next-header value
ipv6.flow                    flow label
```

TTL reading deserves one paragraph. A packet arriving with TTL 64, 128, or 255 minus a small hop count matches a default initial TTL of a common stack. A packet arriving with TTL 37 from a host two hops away was crafted, tunnelled, or proxied, and each explanation has different owners. I never conclude spoofing from TTL alone; I conclude that the packet's history is not the simple one, and I go and find the real one.

### 25.4 TCP fields

```
tcp.stream                   stream index; the unit of conversation work
tcp.srcport / tcp.dstport / tcp.port
tcp.seq / tcp.ack            sequence and acknowledgement (relative by default)
tcp.len                      payload length; zero means pure control
tcp.flags.syn/ack/fin/rst/psh/urg/ece/cwr/ns
tcp.flags                    the whole flag byte as a value
tcp.window_size_value        advertised window after scaling, when known
tcp.options.mss_val          maximum segment size offered
tcp.options.wscale.shift     window scale factor offered
tcp.options.sack_perm        selective acknowledgement permitted
tcp.options.timestamp.tsval   sender timestamp; clock-skew fingerprinting
tcp.analysis.retransmission / .fast_retransmission / .spurious_retransmission
tcp.analysis.duplicate_ack   .out_of_order / .zero_window / .window_full
tcp.analysis.ack_rtt         measured round-trip time for this ACK
tcp.analysis.bytes_in_flight unacknowledged bytes outstanding
tcp.payload                  the payload bytes as a field
```

Timestamp option values increment at a stack-specific rate, which makes them a clock fingerprint: two flows claiming to be one host but advancing timestamps at different rates are two stacks. This catches NAT-shared addresses and some spoofing, and it is passive, which is why I like it.

### 25.5 UDP, DNS, and DHCP fields

```
udp.stream / udp.srcport / udp.dstport / udp.port / udp.length
dns.id                       transaction ID; pairing and spoof detection
dns.flags.response           0 query, 1 response
dns.flags.rcode              0 NOERROR, 3 NXDOMAIN, 2 SERVFAIL, 5 REFUSED
dns.qry.name / dns.qry.type / dns.qry.class
dns.a / dns.aaaa / dns.cname / dns.txt / dns.mx.mail_exchange
dns.resp.ttl                 answer TTL; fast-flux uses tiny values
dns.count.queries / dns.count.answers
dhcp.option.dhcp             message type: 1 DISCOVER, 2 OFFER, 3 REQUEST, 5 ACK
dhcp.hw.mac_addr             client hardware address in the payload
dhcp.option.requested_ip_address
bootp.option.type            DHCP option code generally
```

Fast-flux infrastructure rotates answers with TTLs of 60–300 seconds across many addresses. A domain whose answers churn through dozens of addresses in an hour, each TTL minimal, is flux until a CDN explanation with matching SNI and certificate behaviour proves otherwise.

### 25.6 TLS fields

```
tls.record.content_type      20 change_cipher, 21 alert, 22 handshake, 23 app data
tls.record.length            record length; the side-channel unit
tls.handshake.type           1 ClientHello, 2 ServerHello, 11 Certificate
tls.handshake.version        offered/negotiated version value
tls.handshake.ciphersuite    offered suites in ClientHello, chosen in ServerHello
tls.handshake.extensions_server_name
tls.handshake.extensions_alpn_str
tls.handshake.extensions_supported_version
tls.handshake.ja3 / tls.handshake.ja3_full / tls.handshake.ja4
tls.alert_message.desc       alert description: handshake_failure, bad_certificate
x509af.notBefore / x509af.notAfter
x509sat.uTF8String           certificate name strings as dissected
```

### 25.7 HTTP fields

```
http.request.method / http.request.uri / http.request.full_uri
http.host / http.user_agent / http.cookie / http.authorization
http.response.code / http.response.phrase
http.content_type / http.content_length
http.file_data                reassembled body where available
http.request_in              frame number of the matching request
http.time                    request-to-response time Wireshark computed
```

`http.time` is a gift in performance work: server think-time per request, already computed, sortable in fields mode to find the slowest transactions without graphing anything.

### 25.8 Kerberos, SMB, LDAP fields

```
kerberos.msg_type            10 AS-REQ, 11 AS-REP, 12 TGS-REQ, 13 TGS-REP, 30 error
kerberos.CNameString         client principal name
kerberos.SNameString         service principal name
kerberos.realm
kerberos.error_code
kerberos.etype               encryption type where dissected
smb2.cmd                     command: 0 negotiate, 1 session setup, 3 tree, 5 create
smb2.filename                file or pipe name on CREATE
smb2.tree                    share path on TREE_CONNECT
smb2.nt_status               status code; 0 is success
smb2.sesid / smb2.tid / smb2.fid   session, tree, file identifiers
ntlmssp.messagetype          1 negotiate, 2 challenge, 3 authenticate
ntlmssp.auth.username / ntlmssp.auth.domain / ntlmssp.auth.hostname
ldap.protocolOp              0 bind, 3 search, 4 search result entry
ldap.filter                  the search filter text
ldap.resultCode
```

## 26. BPF cookbook

Capture filters I have actually deployed, with the reason each exists. All are tested against generated traffic before use, per section 2.3.

```bash
# Handshake census: who is connecting to whom, almost no disk
tcp[tcpflags] & tcp-syn != 0

# Refusals and resets only: failure telemetry for a segment
tcp[tcpflags] & tcp-rst != 0

# DNS only, both transports (large answers fall back to TCP)
port 53

# AD authentication core: Kerberos, LDAP, SMB, RPC endpoint mapper
port 88 or port 389 or port 636 or port 445 or port 135

# Everything except bulk backup and replication that drowns analysis
not (host 10.10.10.200 and tcp port 445) and not (host 10.10.10.201 and tcp port 3260)

# One workstation's whole life, for a focused user investigation
host 10.10.10.25

# Broadcast and multicast control plane: ARP, DHCP, mDNS, LLMNR, NetBIOS
arp or port 67 or port 68 or port 5353 or port 5355 or port 137

# Fragmentation watch: fragments are rare, interesting, and sometimes hostile
ip[6:2] & 0x3fff != 0

# Non-IP and infrastructure EtherTypes people forget exist
ether proto 0x88cc or ether proto 0x888e or ether proto 0x88f7

# IPv6 neighbour discovery and router advertisements
icmp6 and (ip6[40] == 133 or ip6[40] == 134 or ip6[40] == 135 or ip6[40] == 136)
```

The last example carries its own warning: `ip6[40]` assumes no extension headers before ICMPv6. On a segment using them, the filter silently misses, which is why offset filters get tested and why display filters do the forensic work.

## 27. tshark recipe book

Pipelines that answer recurring questions end to end. Each assumes a capture file and produces a ranked, report-ready list.

```bash
# Top talkers by packets, then by bytes: two different questions
tshark -r c.pcapng -T fields -e ip.src | sort | uniq -c | sort -nr | head
tshark -r c.pcapng -q -z conv,ip | head -30

# Every external destination one workstation contacted, with SNI where present
tshark -r c.pcapng -Y "ip.src==10.10.10.25 && tls.handshake.type==1" \
  -T fields -e ip.dst -e tls.handshake.extensions_server_name | sort | uniq -c | sort -nr

# DNS: most-queried names, most-failed names, longest names
tshark -r c.pcapng -Y "dns.flags.response==0" -T fields -e dns.qry.name \
  | sort | uniq -c | sort -nr | head -20
tshark -r c.pcapng -Y "dns.flags.rcode==3" -T fields -e ip.src -e dns.qry.name \
  | sort | uniq -c | sort -nr | head -20
tshark -r c.pcapng -Y "dns.flags.response==0" -T fields -e dns.qry.name \
  | awk '{print length, $0}' | sort -nr | head -20

# HTTP: status census, slowest transactions, upload endpoints
tshark -r c.pcapng -Y http.response -T fields -e http.response.code \
  | sort | uniq -c | sort -nr
tshark -r c.pcapng -Y http.response -T fields -e http.time -e http.request.full_uri \
  | sort -nr | head -20

# TLS: SNI census and JA3 census; the one-off fingerprint is the lead
tshark -r c.pcapng -Y "tls.handshake.type==1" \
  -T fields -e tls.handshake.extensions_server_name | sort | uniq -c | sort -nr | head -30
tshark -r c.pcapng -Y "tls.handshake.type==1" \
  -T fields -e ip.src -e tls.handshake.ja3 | sort | uniq -c | sort -nr | head -30

# Kerberos: error census and service-ticket targets per account
tshark -r c.pcapng -Y "kerberos.error_code" -T fields -e kerberos.error_code \
  | sort | uniq -c | sort -nr
tshark -r c.pcapng -Y "kerberos.msg_type==12" \
  -T fields -e kerberos.CNameString -e kerberos.SNameString | sort | uniq -c | sort -nr | head -30

# SMB: shares touched and files opened, per source
tshark -r c.pcapng -Y "smb2.cmd==3" -T fields -e ip.src -e smb2.tree \
  | sort | uniq -c | sort -nr
tshark -r c.pcapng -Y "smb2.cmd==5" -T fields -e ip.src -e smb2.filename | head -50

# New connections per minute: scan and worm shapes in one column
tshark -r c.pcapng -Y "tcp.flags.syn==1 && tcp.flags.ack==0" \
  -T fields -e frame.time_epoch \
  | awk '{m=int($1/60); c[m]++} END {for (k in c) print k, c[k]}' | sort -n

# Upload/download ratio per internal host: exfiltration shortlist
tshark -r c.pcapng -q -z conv,ip
```

The last recipe is deliberately a statistics view rather than a pipeline: conversation byte counts with direction are already computed correctly there, and re-deriving them from fields invites double-counting retransmissions.

## 28. Reading TLS cipher suites and versions

A ClientHello is a confession of the client's age and library. TLS 1.3 suites (TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256) are strong and few. TLS 1.2 lists reveal the stack: ECDHE with AESGCM is modern; RSA key transport without forward secrecy is a finding; RC4, 3DES, EXPORT, NULL, and anonymous DH suites anywhere in an offer are archaeology that should not be negotiating in production. The ServerHello's choice is policy made visible: a server choosing RSA key transport when ECDHE was offered has a configuration problem with a frame number.

```
tls.handshake.ciphersuite == 0x0005     # RSA_WITH_RC4_128_SHA, historic and damning
tls.handshake.ciphersuite == 0x000a     # RSA_WITH_3DES_EDE_CBC_SHA
tls.handshake.ciphersuite == 0x002f     # RSA_WITH_AES_128_CBC_SHA, no forward secrecy
tls.handshake.version == 0x0301         # TLS 1.0 offered or chosen
tls.handshake.version == 0x0303         # TLS 1.2
```

Version reading needs care in TLS 1.3, where the legacy version field says 1.2 and the supported_versions extension carries the truth. I read the extension, not the legacy field, and I check both directions: a client offering only old versions is a legacy system to inventory; a server accepting them is a policy to fix.

## 29. Kerberos error codes that matter

```
6    KDC_ERR_C_PRINCIPAL_UNKNOWN     user does not exist: enumeration signal
7    KDC_ERR_S_PRINCIPAL_UNKNOWN     service does not exist: SPN probing
12   KDC_ERR_POLICY                  policy rejected the request
18   KDC_ERR_CLIENT_REVOKED          account disabled or locked: spraying aftermath
24   KDC_ERR_PREAUTH_FAILED          wrong password: guessing, measured
25   KDC_ERR_PREAUTH_REQUIRED        normal first step of pre-authentication
32   KRB_AP_ERR_TKT_EXPIRED          expired ticket presented
33   KRB_AP_ERR_TKT_NYV              ticket not yet valid: clock skew or forgery lead
37   KRB_AP_ERR_SKEW                 clock skew beyond tolerance
```

Error 25 is routine; error 24 at volume is an attack metric; error 6 at volume from one source is enumeration; error 18 appearing after 24s is lockout doing its job and the spray continuing anyway. I count errors per source and per account before I characterise anything, because the distribution is the difference between a user mistyping and a program guessing.

## 30. SMB dialects, signing, and status codes

Dialect negotiation tells me the age of both ends: SMB1 (NT LM 0.12) is a critical finding wherever it survives; SMB 2.0/2.1 is old; 3.0 brought encryption, 3.1.1 brought pre-authentication integrity and modern cipher negotiation. Signing required versus signing enabled versus signing absent decides relay exposure together with the authentication mechanism. Status codes on CREATE and TREE_CONNECT separate "share does not exist" (STATUS_BAD_NETWORK_NAME, 0xc00000cc) from "access denied" (STATUS_ACCESS_DENIED, 0xc0000022) from "logon failure" (0xc000006d), and the sequence of those codes across many hosts is the shape of credential guessing versus share enumeration.

```
smb2.nt_status == 0xc0000022
smb2.nt_status == 0xc00000cc
smb2.nt_status == 0xc000006d
```

## 31. Name resolution: the analyst's self-inflicted wound

Wireshark can resolve MAC vendors, IP addresses, and port names, and every resolution is a chance to be misled or to leak. DNS resolution of capture addresses sends queries to my resolver naming the very infrastructure I am investigating, and returns today's answer for yesterday's packet. I capture with resolution off, analyse with resolution off, and resolve deliberately, in a controlled way, when a name is needed for the report — then I verify the name against the capture's own DNS or the pcapng name-resolution block rather than trusting a fresh lookup. Port names are worse: Wireshark labels 443 as https whether the payload is TLS, QUIC, or a tunnel wearing the port, and I read the dissector stack in frame.protocols instead of the port label, every time.

## 32. Decode As, dissector tables, and non-standard ports

Services run on non-standard ports by design and by malice. Decode As reassigns a port or a conversation to a dissector; heuristic dissectors try content-based identification on unknown payloads. My practice: when a conversation on an odd port has a recognisable shape — SSH banner, TLS record header, HTTP method — I decode it as what it is, note the reassignment in the report, and re-run the filters that port-based assumptions had silently excluded. The reverse also matters: forcing a dissector onto traffic that merely resembles a protocol manufactures fields from noise, so a Decode As decision gets verified against stream content before findings rest on it.

```
# TLS record header shape on any port: content type 22, version 0x0301-0x0304
tcp.payload[0] == 16 && tcp.payload[1] == 03

# SSH banner on any port
tcp.payload contains "SSH-"
```

## 33. Capture vantage points and asymmetric routing

Where I capture decides what exists. A capture on the client sees client-side retransmissions and server silence; a capture on the server sees the mirror image; a capture in the middle sees both and the middlebox's edits. Asymmetric routing means one direction may not pass my vantage point at all, producing one-sided streams that mimic failure. Before I diagnose any flow, I answer three questions in writing: where was this captured, what traffic could not have passed that point, and what did the capture path itself drop or rewrite. Half of all "impossible" packet behaviour is vantage point, and the other half is offload.

## 34. Time synchronisation forensics

Because correlation stands on clocks, I read NTP in captures that will be correlated: which servers, what stratum, how large the offsets, and whether one host's time walks away from the rest. A host five minutes fast produces logs that contradict the capture in a way that wastes hours if nobody checks. In the capture itself, TCP timestamp option rates and IP ID sequences give relative clock evidence per host, enough to prove two flows came from stacks with different clocks even when addresses claim otherwise.


## 35. DNS record types as intent

The query type is a statement of intent, and unusual types deserve a sentence each in any investigation.

```
1    A        IPv4 address; the ordinary web
28   AAAA     IPv6 address; watch dual-stack leakage
5    CNAME    alias; chains hide final destinations and CDNs
15   MX       mail routing; enumeration of mail infrastructure
16   TXT      arbitrary text; SPF, DKIM, verification — and tunnelling capacity
33   SRV      service location; AD domain controllers live here
12   PTR      reverse lookup; logging and enumeration
2    NS       delegation; tunnel parents are often their own authority
6    SOA      zone authority; zone-transfer reconnaissance neighbour
43   DS / 48 DNSKEY   DNSSEC material; validation behaviour made visible
65   HTTPS    service binding: ALPN, ECH keys, address hints in one record
10   NULL     obsolete; tunnelling and nothing legitimate in my captures
99   SPF      historic type, superseded by TXT; presence marks old tooling
255  ANY      amplification probe shape when sourced externally at volume
```

SRV queries for _ldap._tcp and _kerberos._tcp are how domain members find controllers; the same queries from a host that should not be domain-joined, or at enumeration volume, are reconnaissance. HTTPS records carrying ECH configuration tell me which destinations have moved beyond SNI visibility before I waste time looking for names that are no longer sent.

## 36. ICMP types and codes worth memorising

```
0    echo reply
8    echo request
3/0  destination network unreachable
3/1  destination host unreachable
3/3  destination port unreachable     the UDP closed-service answer
3/4  fragmentation needed, DF set     PMTU signalling; absence stalls flows
3/13 communication administratively prohibited   a firewall answered
5    redirect                         route manipulation surface
11/0 TTL exceeded in transit          traceroute mechanics, routing loops
12   parameter problem                malformed header complaints
```

ICMPv6 carries neighbour discovery, router advertisements, and packet-too-big; filtering it wholesale breaks IPv6 in ways that present as application failure. When an IPv6 flow stalls on large segments, I look for the missing PTB before I look anywhere else.

## 37. TLS alert descriptions

```
10   unexpected_message
20   bad_record_mac
21   decryption_failed / record_overflow family
22   record_overflow
40   handshake_failure            no common parameters: version or suite mismatch
42   bad_certificate
43   unsupported_certificate
44   certificate_revoked
45   certificate_expired
46   certificate_unknown
47   illegal_parameter
48   unknown_ca
70   protocol_version             peer refuses the offered version
71   insufficient_security
80   internal_error
86   inappropriate_fallback
90   user_canceled
100  no_renegotiation
110  unsupported_extension
112  unrecognized_name            SNI not served here: wrong vhost or probing
116  certificate_required
120  no_application_protocol      ALPN mismatch
```

Alerts are the server's own diagnosis, delivered in cleartext in TLS 1.2 and encrypted in 1.3 after the handshake keys exist. A burst of handshake_failure alerts from one source across many servers is a scanner with a broken stack; certificate_expired alerts in production are an outage already happening.

## 38. HTTP status reading

```
1xx  informational; 101 is protocol upgrade, read what it upgraded to
2xx  success; 204/205 shape matters for beacon-like polling
3xx  redirection; follow the Location chain, count the hops, note downgrades to http
401  authentication required; repeated 401s are guessing until proven otherwise
403  forbidden; enumeration maps the boundary of what exists
404  not found; volume and pattern separate scanning from broken links
405  method not allowed; capability probing
407  proxy authentication; the proxy is part of the story
429  rate limited; the server is defending itself, note from whom
500  server error; input reached code that broke
502/503/504  gateway and availability failures; infrastructure, not application
```

Redirect chains that downgrade HTTPS to HTTP, or that bounce through unrelated domains, are findings with frame numbers. Status censuses per source separate a browser (mostly 200, some 304) from a scanner (a rainbow of 4xx).

## 39. SSH on the wire

SSH hides content and exposes behaviour: banner strings identify implementations and versions, key-exchange algorithm lists fingerprint the client as surely as JA3 fingerprints TLS, packet sizes and timing separate interactive typing (small, human-paced) from file transfer (large, sustained) and from automated command execution (regular bursts). Authentication attempts are countable by exchange pattern even though usernames are encrypted after the initial exchange in modern versions; a source producing forty failed-session shapes against one server is guessing, and the count is the evidence.

```
ssh.protocol contains "SSH-"
ssh.kex_algorithms
tcp.port == 22 && tcp.len > 0
```

## 40. RDP and remote access protocols

RDP connection sequences, security layer negotiation (standard RDP security versus TLS versus CredSSP/NLA), and licensing phases are visible before encryption closes the curtain. NLA required versus not is a hardening datum; repeated connection attempts with authentication failure patterns are brute-force telemetry; and session data volume after logon separates an idle desktop from file transfer over clipboard or drive redirection channels, which appear as distinct virtual channel traffic in decrypted or metadata form.

```
rdp.negReq.selectedProtocol
tcp.port == 3389
udp.port == 3389                   # RDP over UDP transport where enabled
```

VNC, TeamViewer-style relays, and other remote tools each have handshake shapes; the investigative question is always the same: is this remote access sanctioned, to where, initiated by whom, and the capture answers initiation direction honestly even when content is sealed.

## 41. Mail protocols

SMTP submission and relay, POP3, and IMAP remain readable where STARTTLS is absent or opportunistic, and the upgrade negotiation itself is evidence: a client that accepts cleartext after STARTTLS failure is downgradeable by anyone on path. Authentication mechanisms offered and chosen, envelope sender and recipients, and message sizes reconstruct mail flow without opening a single mailbox. Large outbound SMTP to a single external recipient from a workstation that normally submits through the corporate relay is exfiltration shape until the business explains it.

```
smtp.req.command in {"MAIL" "RCPT" "AUTH" "STARTTLS"}
smtp.response.code >= 500
pop.request.command
imap.request contains "LOGIN"
tcp.port in {25 587 465 110 995 143 993}
```

## 42. SNMP and management plane exposure

SNMPv1/v2c carries its shared string in cleartext on every packet; finding it in a capture means anyone with segment access owns the management plane of whatever answers. Version, shared string, operation (GET, GETNEXT walks, SET), and OID trees show whether someone is monitoring or mapping. SET operations from unexpected sources are configuration changes in progress. SNMPv3 with authPriv is the remediation, and its absence on network infrastructure is a finding I write without hesitation.

```
snmp.version
snmp.name
snmp.data == 3                     # SET request PDU type territory; verify in context
udp.port == 161 || udp.port == 162
```

The management plane generally — Telnet to switches, HTTP to printers and UPS units, cleartext to hypervisor consoles — is where captures embarrass estates that encrypted the data plane and forgot the keys to the building.

## 43. LLMNR, NetBIOS, mDNS: name-resolution poisoning surface

When DNS fails, Windows falls back to LLMNR and NetBIOS name queries broadcast to the segment, and anything on the segment can answer. Poisoning tools live exactly there, harvesting NTLM authentication from hosts that asked the room for directions. In a capture: LLMNR queries (UDP 5355, multicast), NetBIOS name queries (UDP 137, broadcast), responses from hosts that are not the name's owner, followed by SMB or HTTP authentication attempts to the responder. That sequence, frames in order, is a complete poisoning narrative.

```
udp.port == 5355                   # LLMNR
udp.port == 137                    # NetBIOS name service
udp.port == 5353                   # mDNS
nbns.flags.response == 1
```

The remediation is configuration — disable LLMNR and NetBIOS where DNS is authoritative — and the capture is how I prove the exposure is live rather than theoretical: one poisoned answer observed beats a policy document every time.

## 44. Database protocols

MySQL, PostgreSQL, MSSQL (TDS), Oracle, MongoDB, and Redis each expose connection setup, authentication mechanism, and often query text where TLS is absent. I read: who connects to the database directly (application servers expected, workstations are a finding), authentication failures at volume, query shapes that enumerate schema, and result-set volumes that indicate bulk extraction. Redis without authentication on a reachable segment is remote code execution waiting for a frame number.

```
mysql.query
pgsql.query
tds.type
tcp.port in {3306 5432 1433 1521 27017 6379}
```

## 45. Export Objects and file extraction

Wireshark reconstructs transferred files from HTTP, SMB, FTP, TFTP, and IMF (mail) into Export Objects, with hashes computable on export. Extraction discipline: export from the working copy, hash every artefact, record the stream and frames it came from, and treat extracted executables and documents as hostile until a sandbox says otherwise. A file carved from a capture is evidence and a potential weapon in the same bytes; both facts govern handling.

```bash
# tshark-side extraction of HTTP bodies via fields, for pipelines
tshark -r c.pcapng -Y "http.file_data" -T fields -e frame.number -e http.file_data
```

## 46. Profiles, preferences, and reproducible setups

Wireshark profiles bundle columns, colouring rules, filters, and preferences per investigation type. Mine: a default profile with restrained colouring, an AD profile with Kerberos/SMB columns, a TLS profile with SNI/JA3 columns, and a performance profile with TCP analysis columns. The point is reproducibility: the same capture opened in the same profile shows the same evidence to the next analyst, and my screenshots carry the columns my report cites. Preferences that change interpretation — relative versus absolute sequence numbers, checksum validation, reassembly toggles, decryption key paths — are recorded in the report whenever they affect a finding, because a reader with different preferences will literally see a different packet list.

## 47. Packet comments and working-copy annotation

In pcapng working copies I annotate decisive frames with comments: first beacon, credential exposure frame, handshake that proves the downgrade. Comments travel with the file to the next analyst and survive format-faithful copying; they do not survive conversion to pcap, which is one more reason section 19 defaults to pcapng. The original never receives comments; annotation is analysis, and analysis belongs on the copy.

## 48. Following streams: modes and judgement

Follow TCP/UDP/TLS/HTTP streams in ASCII for text protocols, hex for binary, raw for export. Judgement points: reassembled order follows sequence numbers, overlaps resolve by capture order (section 4.5), mid-stream starts truncate meaning, and one direction of a stream can be missing entirely under asymmetric routing. I read both directions interleaved with timestamps shown, because request-response causality — who waited for whom — is usually the finding.

## 49. Multicast, broadcast, and background noise baselines

Every segment has a heartbeat: ARP, DHCP renewals, mDNS, SSDP, LLDP, spanning-tree BPDUs, routing hellos, NTP, software telemetry. Baselining that heartbeat in a calm capture is what makes the abnormal visible later: the new multicast group, the unknown BPDU sender claiming root bridge, the SSDP searcher that is not a media device. I keep a short baseline note per environment — expected talkers, expected protocols, expected cadence — and investigations start by diffing against it.

```
eth.dst == ff:ff:ff:ff:ff:ff       # broadcast census
eth.dst[0] & 1 == 1                # multicast destination bit
stp                        # spanning tree: who claims root, and should they
lldp                       # neighbour identity claims; spoofable, still useful
```

## 50. What a capture cannot prove

A capture proves what crossed one vantage point in one window with stated drops. It does not prove intent, it does not prove absence beyond its window, it does not prove endpoint state, and encrypted content stays unproven until keys or endpoints speak. The strongest reports I write are explicit about these boundaries, because a finding that survives cross-examination is worth more than a dramatic one that collapses. Packets do not lie, and neither do I about what they said.

## 54. TCP options, congestion behaviour, and pathologies

### 54.1 Options in the handshake and beyond

The SYN option set is a fingerprint and a contract. MSS bounds segment size and reveals tunnel overhead when it shrinks unexpectedly along a path. Window scale enables large windows and must be read with section 4.3. SACK permitted enables selective acknowledgement, whose blocks in ACKs map exactly which byte ranges arrived — a loss map drawn by the receiver. Timestamps enable RTT measurement and PAWS protection against wrapped sequence numbers. ECN negotiation (ECE/CWR flags, ECT codepoints in IP) shows whether the path marks congestion instead of dropping; ECN marks without loss are a queue telling the truth early.

```
tcp.options.sack_le && tcp.options.sack_re
ip.dsfield.ecn == 3                # CE: congestion experienced mark
tcp.flags.ece == 1
tcp.options.timestamp.tsval
```

### 54.2 Congestion control as visible behaviour

Different congestion algorithms leave different shapes in a time-sequence graph: loss-based algorithms sawtooth, delay-based algorithms hold a steadier rate, and model-based algorithms probe in cycles. I do not need to name the algorithm to use the shape: sawtooth with retransmissions at each peak is a bottleneck queue overflowing; smooth rate with rising RTT is bufferbloat; sudden rate collapse without loss is a policer or a receiver limit. The graph plus the ACK clock tells me which queue, whose queue, and whether buying bandwidth would change anything.

### 54.3 Nagle, delayed ACK, and the 40-millisecond stall

Small-write applications interacting with Nagle's algorithm and delayed ACKs produce the classic 40 ms (or 200 ms) stall: a small segment waits for an ACK, the ACK waits for data to piggyback, and both sides wait for a timer. In a capture it reads as request, silence of exactly one delayed-ACK interval, response — repeated with metronome regularity that no network fault imitates. The fix is application-side (TCP_NODELAY, write coalescing), and the capture is how I prove the network is innocent.

### 54.4 Keepalives, persist probes, and half-open corpses

TCP keepalive probes (one byte of already-acknowledged data, provoking an ACK) reveal idle connections and dead peers. Zero-window persist probes look similar and mean the opposite: a live receiver with no buffer. Distinguishing them is sequence arithmetic: keepalive probes sit one byte below the expected sequence; persist probes carry new data into a closed window. Half-open connections — one side rebooted and forgot the flow — end with a RST in response to data, and a capture full of them after a maintenance window is a state-table story, not an attack.

```
tcp.analysis.keep_alive
tcp.analysis.zero_window_probe
tcp.analysis.window_update
```

### 54.5 MSS, MTU, and fragmentation

Segment sizes cluster at the path MSS; a flow suddenly segmenting smaller has met a tunnel or a clamp. IP fragmentation of TCP is a smell — path MTU discovery should prevent it — and overlapping fragments are an evasion classic that reassembly policy decides. I check fragment counts in hierarchy statistics on every capture; near-zero is health, anything else gets a paragraph.

## 55. NAT, proxies, and middleboxes

NAT rewrites addresses and ports, and the capture's vantage point decides which side of the rewrite I see. Inside captures show private sources; outside captures show the translated identity shared by many hosts, separable only by port and timing. IP ID sequences, TCP timestamp rates, and TTL values help attribute translated flows to individual internal stacks when the NAT table is unavailable. CGNAT multiplies the sharing and the attribution problem; reports state the ambiguity instead of naming a subscriber from an address alone.

Explicit proxies announce themselves: HTTP CONNECT with target authority, proxy authentication exchanges, SOCKS handshakes with destination addresses in cleartext. Transparent interception announces itself differently: TLS certificates issued by an internal CA where public issuance is expected, TCP option fingerprints that change mid-path, TTL discontinuities between SYN and data. Detecting interception is not accusing anyone; sanctioned inspection is common. The finding is whether it is sanctioned, documented, and bypassable by the traffic that matters.

```
http.request.method == "CONNECT"
socks
tcp.port == 3128 || tcp.port == 8080
```

## 56. WebSocket, gRPC, MQTT, and application framing

WebSocket begins as HTTP upgrade and becomes framed messages with opcodes; ping/pong cadence, message sizes, and close codes carry the behaviour, and permessage-deflate compression changes size analysis. gRPC is HTTP/2 with protobuf payloads: method paths are readable when decrypted, message framing is length-prefixed, and without the .proto schema the payload is structured guessing, which I label as such. MQTT publish/subscribe topics, QoS levels, retained messages, and last-will configuration are visible in cleartext deployments and map an IoT estate's command structure in one filter.

```
websocket.opcode
http2.headers.path contains "grpc"
mqtt.msgtype == 3                  # PUBLISH
mqtt.topic
mqtt.qos
```

## 57. Industrial and infrastructure protocols

Modbus/TCP function codes, DNP3, BACnet, and their relatives were designed for trusted wires and carry no authentication in their classic forms. In a capture, a new talker issuing write function codes to a controller is a safety-relevant finding, full stop. Read-only polling from the known HMI at known cadence is the baseline; anything else is the investigation. These protocols also punish generic scanning, so their presence in a capture changes what active testing I recommend, and the report says why.

```
modbus.func_code
tcp.port in {502 20000 47808}
```

## 58. Capture planning: sensors, retention, and custody

A capture programme is designed before the incident. Sensor placement follows the questions: perimeter for ingress/egress truth, data-centre aggregation for east-west, identity segment for AD protocols, wireless controller uplinks for client behaviour. Retention is arithmetic again: rate times duration times fidelity, with ring buffers sized in section 1.2 and full-fidelity windows reserved for the segments where evidence matters most. Custody is procedure: hash at capture close, store encrypted, log access, carve subsets with documented filters, destroy on schedule. The best capture in the world is worthless if its provenance is a shrug, and the second-best capture with perfect custody wins investigations.

Trigger-based capture — full fidelity only when a detector fires, headers otherwise — balances disk against evidence, with the honest caveat that the trigger decides what history exists. I document triggers in the same place as drop counts: the report's methods section, where a sceptical reader can judge what the capture could and could not have seen.

## 59. Report template I actually use

```
Capture:        filename, hash, size, packet count, duration, timezone
Vantage point:  interface/SPAN/TAP, location in topology, direction coverage
Capture method: tool, snaplen, capture filter, ring settings, drop count
Clock:          NTP source, known offset, timestamp basis used in findings
Method:         orientation statistics, questions asked, filters used verbatim
Findings:       each with frames, timestamps, stream, bytes, and interpretation
Negatives:      what was looked for, window observed, limits of the negative
Artefacts:      carved subsets and exports with hashes and parent references
Recommendations: configuration changes tied to findings, owners, verification method
```

A report in this shape can be checked by a stranger with the file, which is the standard. Anything less is a story about packets.

## 60. Display filter grammar, formally

A filter is an expression over fields with comparison, logical, membership, and function operators. Precedence: negation binds tightest, then comparison, then AND, then OR; parentheses override, and I parenthesise anything a tired reader could misgroup. Field types matter: comparing an address field to a string, or a numeric field to a quoted number, fails or coerces in ways that waste incident minutes. The GUI validates as I type — green means syntactically valid, not semantically what I meant — and the result count is the first semantic check: a filter that returns everything or nothing is guilty until proven innocent.

```
# Precedence made explicit; never rely on memory at 03:00
(ip.src == 10.10.10.25 && tcp.port == 443) || (dns.qry.name contains "example")

# Type discipline: addresses unquoted, strings quoted, numbers bare
ip.addr == 10.10.10.25 && http.host == "files.lab" && http.response.code >= 400
```

## 61. Regex cookbook for display filters

```
# Case-insensitive keyword hunt in URIs
http.request.uri matches "(?i)(admin|login|config|backup|\\.env|\\.git)"

# Long hex or base64-looking labels in DNS
dns.qry.name matches "^[0-9a-f]{32,}\\."
dns.qry.name matches "^[A-Za-z0-9+/=_-]{40,}\\."

# User agents that are tools, not browsers
http.user_agent matches "(?i)(curl|wget|python-requests|go-http|nmap|masscan|zgrab)"

# Executable and script downloads by extension
http.request.uri matches "(?i)\\.(exe|dll|ps1|bat|sh|jar|msi)(\\?|$)"

# SQL injection shapes in query strings, candidates for verification
http.request.uri matches "(?i)(union\\s+select|or\\s+1=1|sleep\\(|benchmark\\()"
```

Regex findings are candidates, never verdicts: a URI containing "admin" is a page, a user agent containing "curl" is a tool someone ran, and context — source, success, sequence — decides significance. Catastrophic backtracking patterns against long fields can hang the GUI; I keep expressions anchored and simple, and I test them on carved subsets before unleashing them on the full file.

## 62. Colouring rules and columns that earn their place

My default colouring set, in priority order: TCP resets; retransmissions and zero windows; DNS errors; Kerberos errors; TLS alerts; HTTP server errors; the current investigation filter. Columns: number, time, source, destination, protocol, length, info, plus TCP stream and delta time when flow work dominates. Profile variants swap in SNI and JA3 for TLS work, Kerberos principal names for AD work, and SMB filename for file-access work. The discipline is subtraction: every rule and column must answer a question I actually ask, or it is decoration competing with evidence.

## 63. Decryption workflows, step by step

Authorised endpoint, lab browser, key log enabled before the session starts — order matters, because keys for a session already finished cannot be recovered after the fact. Capture and key log are paired, hashed, and stored together. In Wireshark: Preferences → Protocols → TLS → key log path; in tshark: `-o tls.keylog_file:`. Verification is a known plaintext check: a page I fetched appears with its path and headers. Failure modes are specific: wrong key log for the session, QUIC keys needing the same log but different dissector settings, and applications that do not honour SSLKEYLOGFILE at all, which sends me to endpoint instrumentation with authority, or to metadata analysis without it.

```bash
# Verify decryption produced application data, not just handshake fields
tshark -r lab.pcapng -o tls.keylog_file:keys.log -Y "http2.headers.path" \
  -T fields -e frame.number -e http2.headers.path | head
```

## 64. Wireless deep cuts

Channel width, spatial streams, and MCS indices in radiotap explain throughput ceilings that look like interference. Retry flags quantify a hostile RF environment. Power-save polling shapes client behaviour. Roaming events — reassociation between BSSIDs of one ESSID — map client movement and sticky-client problems. 802.11ax target-wake-time and OFDMA scheduling are largely invisible to commodity capture hardware, and I state the hardware limit rather than interpreting absence. Management-frame protection, AKM suites (PSK, SAE, 802.1X, FT variants), and cipher suites in RSN information elements are the configuration audit, readable from beacons alone, no association required.

```
wlan_radio.channel
wlan.fc.retry == 1
wlan.rsn.akms.type
wlan.rsn.pcs.type
wlan.fixed.capabilities.privacy
```

## 65. Voice quality from packets

RTP stream analysis yields loss percentage, jitter (mean and max), and delta histograms; RTCP receiver reports corroborate from the far end's viewpoint. MOS estimation from loss and jitter is a model, labelled as one. Codec identification from SDP and payload type tells me the bandwidth and loss tolerance in play: G.711 forgives what Opus conceals differently and what G.729 cannot. One-way audio, clipped starts (talk-spurt clipping from VAD), and echo each have packet shapes, and the capture separates network causes from handset causes before anyone swaps hardware.

## 66. The analyst's notebook discipline

Every investigation gets a running note: capture identity, vantage, questions in order, filters verbatim, frame citations, dead ends and why they died, and the moment each hypothesis changed. Dead ends recorded are hours saved for the next analyst and credibility with reviewers. The notebook is written during, not reconstructed after, because memory edits itself in favour of the conclusion. This note you are reading is that discipline applied to the tool itself.

## 70. Port and protocol map I keep in my head

Ports are hints, not identity (section 24), but a capture read without this map is read slowly. Transport and usual role:

```
21/tcp    FTP control            20/tcp    FTP data (active)
22/tcp    SSH                    23/tcp    Telnet
25/tcp    SMTP relay             53/udp+tcp DNS
67-68/udp DHCP                   69/udp    TFTP
80/tcp    HTTP                   88/tcp+udp Kerberos
110/tcp   POP3                   111/tcp+udp RPCbind
123/udp   NTP                    135/tcp   MS RPC endpoint mapper
137-139   NetBIOS                143/tcp   IMAP
161-162/udp SNMP                 179/tcp   BGP
389/tcp+udp LDAP                 443/tcp   HTTPS
445/tcp   SMB                    465/tcp   SMTPS
514/udp   Syslog                 587/tcp   SMTP submission
636/tcp   LDAPS                  993/tcp   IMAPS
995/tcp   POP3S                  1080/tcp  SOCKS
1194/udp  OpenVPN                1433/tcp  MSSQL
1521/tcp  Oracle                 1723/tcp  PPTP
2049/tcp  NFS                    3128/tcp  HTTP proxy
3268/tcp  LDAP global catalog    3269/tcp  LDAPS global catalog
3306/tcp  MySQL                  3389/tcp+udp RDP
5060/udp+tcp SIP                 5061/tcp  SIP over TLS
5353/udp  mDNS                   5355/udp  LLMNR
5432/tcp  PostgreSQL             5900/tcp  VNC
5985/tcp  WinRM HTTP             5986/tcp  WinRM HTTPS
6379/tcp  Redis                  8080/tcp  HTTP alternate / proxy
8443/tcp  HTTPS alternate        27017/tcp MongoDB
51820/udp WireGuard default      47808/udp BACnet
502/tcp   Modbus/TCP             20000/tcp DNP3
```

## 71. dumpcap and tshark flag reference

### 71.1 dumpcap flags I use

```
-D                  list interfaces
-i <interface>      capture interface, name or number
-f <filter>         BPF capture filter
-s <snaplen>        bytes kept per packet; 0 means full frame
-w <file>           output file
-b <ring option>    filesize:KB, duration:sec, files:N, packets:N
-a <autostop>       duration, filesize, packets, files
-B <MiB>            kernel capture buffer size
-p                  do not use promiscuous mode
-I                  monitor mode where supported
-q                  quiet; less console noise, drops still reported at exit
-F <format>         output format, pcapng by default in modern builds
```

### 71.2 tshark flags I use

```
-r <file>           read capture file
-i <interface>      live capture interface
-f <filter>         BPF capture filter (live) 
-Y <filter>         display filter applied while reading
-R <filter>         read filter, older two-pass style; prefer -Y with -2
-2                  two-pass analysis; enables TCP analysis and reassembly state
-T fields|json|ek|text|pdml|psml
-e <field>          field to extract in fields/json modes
-E header=y         print field header row
-E separator=<c>    field separator
-E occurrence=f|l|a first, last, or all occurrences of repeated fields
-E quote=d|s|n      quoting for field values
-z <statistic>      statistics views: conv, endpoints, io,phs, expert, follow
-q                  quiet; suppress packet list when only statistics matter
-c <count>          stop after N packets
-w <file>           write filtered packets to a new capture
-o <pref>:<value>   set a preference, e.g. tls.keylog_file
-X <option>         extension options, e.g. lua_script:<file>
-n                  disable all name resolution
-N <flags>          selective resolution: m MAC, n network, t transport
-t <format>         timestamp format: r relative, a absolute, e epoch, d delta
-V                  verbose packet dissection tree
-x                  hex and ASCII dump alongside dissection
```

The -f versus -Y distinction is the flag error I see most: BPF syntax in -Y fails loudly, display syntax in -f fails quietly at capture time when the traffic is already gone. I test capture filters on generated traffic for exactly this reason.

## 72. editcap flag reference

```
-r                  read only the packet ranges listed after the output file
-A <time>           keep packets at or after this time
-B <time>           keep packets before this time
-c <count>          split output every N packets
-i <seconds>        split output every N seconds
-s <snaplen>        truncate packets to this length in the output
-F <format>         output format: pcapng, pcap, and others
-d                  remove duplicate packets within a time window
-D <window>         duplicate-detection window in seconds
--anonymize         rewrite IP addresses; review residual identifiers (section 18)
-t <offset>         shift all timestamps by this many seconds
-E <probability>    introduce errors at a rate, for dissector robustness testing
```

Timestamp shifting (-t) is how I align a capture whose clock was wrong with the logs it must correlate against, on the working copy, with the offset documented. The original keeps its wrong clock and its integrity.

## 73. 802.11 frame subtypes

```
Management (type 0):
  0x00 association request      0x01 association response
  0x02 reassociation request    0x03 reassociation response
  0x04 probe request            0x05 probe response
  0x08 beacon                   0x09 ATIM
  0x0a disassociation           0x0b authentication
  0x0c deauthentication         0x0d action
Control (type 1):
  0x0b RTS                      0x0c CTS
  0x0d ACK                      0x0a PS-Poll
  0x08 BlockAckReq              0x09 BlockAck
Data (type 2):
  0x00 data                     0x08 QoS data
  0x04 null function            0x0c QoS null
```

Probe requests leak the SSID history of travelling devices; a capture near a sensitive site reads like a travel diary. That sensitivity governs handling of wireless captures even when payloads are encrypted.

## 74. DHCP options that carry the story

```
53  message type
1   subnet mask
3   router (default gateway offered)
6   DNS servers offered — the rogue-server tell
15  domain name
42  NTP servers
43  vendor-specific; controller discovery hides here
50  requested IP address
51  lease time
54  server identifier — who actually answered
60  vendor class identifier — device fingerprint
82  relay agent information — where the request entered the network
119 domain search list
252 proxy auto-configuration URL — WPAD surface
```

Option 6 and option 54 together convict or clear a rogue DHCP server in two fields. Option 252 pointing anywhere unexpected is a proxy-hijack lead.

## 75. Expert groups and what triggers them

```
Malformed     dissector could not parse; hostile input or incomplete dissector
Checksum      checksum failures; offload artefacts first, corruption second
Sequence      TCP sequence anomalies; retransmissions, out-of-order, keepalives
Response Code application errors: DNS rcodes, HTTP 4xx/5xx, SMB status
Decryption    decryption failures; wrong keys, missing keys, or tampering
Reassemble    fragment and segment reassembly problems
Protocol      protocol violations short of malformation
Security      security-relevant observations from dissectors
```

## 76. Analysis workflow by question type

Different questions enter the capture through different doors. My entry points:

**Performance complaint.** Conversations for the pair, time-sequence graph, zero windows, retransmission taxonomy, RTT graph, application think-time from request/response pairing. Network or application, decided by who was waiting.

**Suspected compromise.** Hierarchy for the unexpected protocol, conversations ranked by packets for control channels and by bytes for transfers, DNS structure analysis, TLS fingerprint census, beacon timing statistics, AD protocol review. Structure before signatures.

**Authentication abuse.** Kerberos and NTLM error censuses per source and per account, LDAP bind patterns, SMB session setups, RDP and SSH attempt shapes. Distribution is the diagnosis.

**Data loss.** Byte accounting per host and destination, upload ratios, channel shapes from section 12, staging correlation with endpoint evidence. Volume first, content where lawful and possible.

**Intermittent failure.** The exact minute from IO graphs, what else changed at that minute, RST sources, ICMP errors, handshake failures by alert type, PMTU evidence. Intermittent means timed; find the clock in it.

**Compliance question.** Cleartext protocol census, TLS version and suite census, signing and encryption settings on SMB and LDAP, management-plane exposure. Configuration facts with frames, not policy opinions.

## 77. Keeping current without drowning

Dissectors, fields, and protocol behaviour change with every Wireshark release; TLS 1.3, QUIC, ECH, and HTTP/3 each redrew the visibility map within a few years. My practice: read release notes for dissector changes in protocols I investigate, re-verify my saved filters against a known capture after upgrades, and treat any field name I have not used recently as suspect until the packet details pane confirms it. The tool evolves; the method — preserve, orient, converse, filter, follow, corroborate, report — does not.

## 81. Per-protocol filter lists for the packet list

Copy-ready starting points. Each list is the first five questions I ask that protocol, in order.

### 81.1 DNS

```
dns.flags.response == 0
dns.flags.rcode != 0
dns.qry.type in {16 10 99 255}
len(dns.qry.name) > 80
dns.qry.name matches "^[a-z0-9]{30,}\\."
dns.txt
dns.count.answers > 10
```

### 81.2 TLS

```
tls.handshake.type == 1
tls.handshake.extensions_server_name
tls.alert_message
tls.handshake.version == 0x0301
tls.record.content_type == 23 && tls.record.length < 200
x509af.notAfter < "2027-01-01"
```

Small application-data records at regular intervals are beacon shape inside TLS; record length plus timing is the detector when SNI is absent or unhelpful.

### 81.3 HTTP

```
http.request
http.response.code >= 400
http.request.method in {"PUT" "DELETE" "PATCH" "CONNECT"}
http.authorization
http.cookie
http.file_data
http.request.uri matches "(?i)\\.(exe|dll|ps1|sh)(\\?|$)"
```

### 81.4 SMB and AD

```
smb2.cmd == 3
smb2.cmd == 5
smb2.nt_status != 0
kerberos.error_code != 0
kerberos.msg_type == 12
ntlmssp.messagetype == 3
ldap.filter
```

### 81.5 Wireless

```
wlan.fc.type_subtype == 0x0c
wlan.fc.type_subtype == 0x08
eapol
wlan.ssid contains "Lab"
wlan.fc.retry == 1
```

### 81.6 Infrastructure

```
arp.opcode == 2
dhcp.option.dhcp == 2
icmpv6.type == 134
stp
lldp
ntp.flags.mode == 4
```

## 82. Investigation checklists

### 82.1 First fifteen minutes with any capture

```
[ ] Hash the original; note source, vantage, timezone, drop count
[ ] capinfos: packets, duration, average rate, snaplen, link type
[ ] Protocol hierarchy: name every protocol above 1% of bytes
[ ] Conversations by packets and by bytes; note the top five of each
[ ] Endpoints: external destinations ranked; flag the unfamiliar
[ ] DNS: top queried parents, NXDOMAIN volume, long-name check
[ ] TLS: SNI census, JA3/JA4 census, alert census
[ ] Expert info: errors first, warnings second, neither as verdict
[ ] Write the questions the capture must answer, in order
```

### 82.2 Before calling anything malicious

```
[ ] Legitimate explanation enumerated and tested (telemetry, updates, monitoring)
[ ] Timing statistics computed, not eyeballed
[ ] Volume accounted in both directions
[ ] Destination reputation and business purpose checked
[ ] Same behaviour sought in DNS, TLS, and application layers independently
[ ] Observation window and drop count attached to the claim
[ ] Frame citations recorded for every assertion
```

### 82.3 Before calling anything clean

```
[ ] Capture duration exceeds the slowest suspected period
[ ] Vantage point could actually see the traffic in question
[ ] Drops are zero or explained
[ ] Encrypted channels inventoried even where content is invisible
[ ] Negative stated with window, vantage, and limits
```

## 83. Glossary, as I use the words

**Capture filter.** BPF program applied at capture time; rejected packets cease to exist. **Display filter.** Expression applied to a stored capture; reversible, the analyst's main instrument. **Conversation.** All packets between two endpoints, or one transport stream, depending on the statistics view; I state which. **Stream.** One transport-layer flow as Wireshark indexes it, tcp.stream or udp.stream. **Reassembly.** Reconstruction of application data from segments or fragments, with policy choices that must be stated. **Dissector.** Code that parses a protocol into named fields. **Tap.** Listener that aggregates dissected traffic into statistics. **SPAN.** Switch port mirroring; convenient, lossy under load. **TAP.** Hardware copy point; faithful, physical. **Snaplen.** Per-packet byte ceiling at capture. **Beacon.** Periodic check-in traffic; regularity is the signal. **Jitter.** Deliberate randomisation of period or size to evade regularity detection. **SNI.** Server Name Indication; cleartext hostname in the TLS ClientHello unless ECH is used. **JA3/JA4.** ClientHello fingerprints identifying the client stack. **PMTU black hole.** Path that drops large packets and the ICMP that would explain why. **Zero window.** Receiver advertising no buffer; application not reading. **Spurious retransmission.** Resend of data that had in fact arrived; capture artefact or ACK delay. **Vantage point.** Where the capture was taken; determines what could be seen at all.

## 84. Final word on depth

Depth in packet analysis is not knowing more filters. It is knowing what the capture cannot show, pricing that ignorance into every conclusion, and still extracting the maximum honest answer from what crossed the wire. The filters, statistics, and protocol reading in this note are instruments. The judgement about vantage, drops, clocks, encryption limits, and legitimate explanations is the craft. I would rather report a narrow truth with frame numbers than a broad story without them, every time, because the narrow truth is the one that holds when it matters.

## 85. Worked investigations

### 25.1 "The application is slow since Tuesday"

Orient: hierarchy and conversations show the application server and database dominating bytes, as expected. Filter the client-to-server stream for one slow transaction; the time-sequence graph shows a two-second flat stretch. Inside the flat stretch: a zero window from the client, persist probes from the server, then the window opens and data floods. The client's application stopped reading while it rendered; the network delivered everything promptly. Second transaction: no zero window, but RTT staircase climbing from 4 ms to 180 ms across the flow, fast retransmissions throughout. That one is congestion on the path, starting at a specific minute the IO graph names. Two different slownesses, one ticket, separated by reading instead of averaging.

### 25.2 "A workstation is talking to something it should not"

Conversations ranked by packets show one workstation with 40,000 small UDP packets to a single external address on port 53 that is not the corporate resolver. DNS section method: query names are long, unique, high-entropy labels under one parent; TXT type; NXDOMAIN ratio low because the authoritative server answers with data. Delta statistics on query times: mean 61 seconds, coefficient of variation 0.08. That is a DNS tunnel or C2 channel, quantified three independent ways — structure, type, timing — before the endpoint team is even called. The report carries frame numbers for the first query, the parent domain, the estimated upstream bytes, and the observation window.

### 25.3 "Did anyone access the finance share?"

SMB section method: tree connects to the finance share, CREATE operations with filenames, session setups naming accounts, all filtered to the share and the weekend window. Result: three accounts, two expected, one service account at 03:12 reading directory listings recursively and opening eleven files. Whether that is backup, indexing, or theft is an endpoint and identity question; the capture's contribution is exact — who, when, which files, how many bytes read — and it is enough to start the right conversation.

### 25.4 "Our traffic is encrypted, so this segment is safe"

Hierarchy shows TLS dominating bytes, and also: cleartext LDAP simple binds, an HTTP management interface with base64 password authentication, SNMPv2c shared strings, and DNS carrying every internal hostname to an external resolver. Encryption of the bulk does not equal safety of the segment. The finding list writes itself, each item with frames.

## 86. Lab verification

Everything in this note was checked the way I check findings: in a lab, against captures I generated, with the commands as written. The verification approach for this revision: every command and filter checked against the documented syntax of the Wireshark suite (tshark, dumpcap, editcap, mergecap, reordercap, text2pcap, capinfos), the aggregation pipelines and timing statistics exercised on synthetic data with known ground truth, and protocol examples built on lab addressing (192.168.1.0/24, 10.10.10.0/24) so they can be reproduced in any isolated lab.

What was exercised, specifically:

- Capture filters from section 2 compiled and matched against generated traffic, including the VLAN offset case, where the unadjusted filter matched nothing and the vlan-prefixed filter matched the tagged flow, confirming the pitfall rather than assuming it.
- Display filters from sections 3, 6, 7, 9, and 22 run against synthetic captures containing known DNS tunnelling shapes, TLS ClientHellos, Kerberos error codes, SMB CREATEs, and scan flag combinations; each filter returned the planted packets and excluded the planted decoys, including the != trap demonstration where the wrong filter returned the HTTPS packets it was meant to exclude.
- tshark fields extraction, -z statistics, two-pass retransmission analysis, and JSON output run end to end, with outputs piped through awk aggregation exactly as section 6.2 and section 11.1 describe.
- editcap slicing, format conversion, mergecap combination, reordercap sorting, and capinfos reporting run on the same files, with packet counts reconciled before and after each operation.
- The Lua dissector in section 20 loaded into tshark, dissected synthetic lab-telemetry frames, exposed labtel.type as a filterable field, and flagged a deliberately truncated payload as malformed instead of crashing.
- Beacon delta statistics computed on a synthetic jittered beacon (60-second mean, ±20% jitter) and on human-shaped browsing timestamps; the coefficient of variation separated them by an order of magnitude, as section 11.1 claims.

Where a claim depends on environment — offload behaviour, SPAN drop behaviour, monitor-mode driver support — the note says so at the claim, because those vary by hardware and a note that hides its conditions is a note that fails in someone else's lab.

## 87. Rules I do not break

1. **Authorisation first.** I capture only on networks I own or have written permission to test, within the scope that permission defines. A capture taken outside scope is not evidence; it is a liability with frame numbers.
2. **Captures are sensitive.** A pcap contains credentials, personal data, and business content in proportion to how interesting it is. It is stored encrypted, access-logged, shared by carved and reviewed subsets, and destroyed on the retention schedule agreed with the owner.
3. **Originals are immutable.** Hash on receipt, work on copies, document every transformation. If I cannot show the chain from original to exhibit, I do not present the exhibit.
4. **No plaintext claims without plaintext.** Encrypted traffic yields metadata findings. I report sizes, timing, endpoints, and fingerprints as what they are, and I never narrate contents I did not see.
5. **Decryption only with authority over the endpoint or the keys.** Key logs from systems I control, in tests I am authorised to run. There is no other version of this that is acceptable.
6. **Wireless restraint.** Monitor mode receives; deauthentication transmits. Transmitting against networks or clients outside scope is an attack, whatever I call the test.
7. **Findings carry frames.** Every claim in a report names the capture, the frame numbers, the timestamps with timezone, and the filter that isolates the evidence. If a reader with the file cannot reproduce my finding in five minutes, the finding is not finished.
8. **Negative results carry windows.** "Not observed" always states the capture duration, vantage point, and drop count it rests on.

Packets do not lie, but they do not volunteer context either. The craft in this note — architecture, filters, protocol reading, timing statistics, and restraint about what the evidence supports — is how I make a capture answer questions honestly. That is the whole job.

— Md Esrafil Hossen, Synvora IT, Dhaka
