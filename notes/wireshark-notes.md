# Advanced Wireshark Cyber Security Notes

Wireshark is where I go when I need the truth about a network. Logs can be edited, dashboards can miss things, but packets do not lie. If a connection happened, it is in the capture. This note covers the whole topic the way I actually work with it: capturing, filtering, reading protocols, finding attacks, and using tshark when I need speed. Only capture traffic on networks you own or have written permission to test.

## 1. Capturing properly

First rule: capture on the right interface, and capture with a filter when you know what you want. An unfiltered capture on a busy network fills your disk in minutes and buries the traffic you need.

```bash
# Pick the interface
tshark -D

# Capture on one interface, save to a file
tshark -i eth0 -w capture.pcap

# Capture only web traffic, 1000 packets, then stop
tshark -i eth0 -f "tcp port 80 or tcp port 443" -c 1000 -w web.pcap

# Ring buffer: keep 5 files of 100 MB each, overwrite the oldest
tshark -i eth0 -b filesize:102400 -b files:5 -w long-capture.pcap
```

Capture filters use BPF syntax. They decide what gets written to the file, so a wrong capture filter means the traffic is gone forever. Display filters are different: they only change what you see, the packets stay in the file. When I am not sure what I am looking for, I capture everything and filter later.

```bash
# BPF capture filter examples
host 192.168.1.10
net 192.168.1.0/24
src host 192.168.1.10 and dst port 443
tcp port 22 or tcp port 3389
icmp
not broadcast and not multicast
```

In the Wireshark GUI, promiscuous mode lets you see traffic not addressed to your machine, but only if the network actually delivers it to you. On a switched network you will only see your own traffic and broadcasts unless you have a SPAN port, a TAP, or you are on the same hub. If you are only seeing your own packets, that is why, and no setting in Wireshark will fix it.

## 2. Display filters, the ones I use every day

Display filters are the real skill. Learn these and you can find anything in a capture.

```
# Hosts and conversations
ip.addr == 192.168.1.10
ip.src == 192.168.1.10 and ip.dst == 8.8.8.8
tcp.port == 443
udp.port == 53

# TCP flags, the key to reading scans and handshakes
tcp.flags.syn == 1 and tcp.flags.ack == 0   # SYN packets only, connection attempts
tcp.flags.reset == 1                        # RST packets, rejected or closed connections
tcp.flags.syn == 1 and tcp.flags.ack == 1   # SYN-ACK, the server answering

# Web traffic
http.request                                  # HTTP requests only
http.request.method == "POST"                 # form submissions and logins
http contains "password"                      # plaintext credentials in HTTP
http.response.code == 401                     # failed logins

# DNS
dns.qry.name contains "evil"                  # lookups for a suspicious domain
dns.flags.response == 0                       # DNS queries only
dns.qry.type == 1                             # A record lookups

# TLS
tls.handshake.type == 1                       # Client Hello, see the SNI hostname
tls.handshake.extensions.server_name contains "example.com"

# Errors and retransmissions
tcp.analysis.retransmission                   # retransmitted packets, congestion or loss
tcp.analysis.duplicate_ack                    # duplicate ACKs
icmp.type == 3                                # destination unreachable
```

Two mistakes I see people make: they filter with `tcp.port == 80` and wonder where the HTTPS went (that is port 443), and they type `http` expecting to see HTTPS traffic (you will not, it is encrypted, use `tls` instead).

## 3. Following a conversation

A single packet tells you almost nothing. The story is in the stream.

- Right-click a packet, Follow, TCP Stream: see the whole conversation as the two sides saw it, including HTTP requests and responses in plain text.
- Follow, HTTP Stream: same idea, limited to one HTTP conversation.
- Follow, TLS Stream: shows the encrypted bytes, which is exactly why you need the session keys to read TLS (see section 6).
- Statistics, Conversations: every pair of hosts, with packet and byte counts. The top talker is usually where the story is.
- Statistics, Protocol Hierarchy: what percentage of your traffic is TCP, DNS, TLS, HTTP. On a normal network TLS should dominate. If you see a lot of plain HTTP or strange UDP, look closer.
- Statistics, Endpoints: every IP and MAC address in the capture, sorted by traffic.

When I open a capture I do not know, I always start with Protocol Hierarchy and Conversations before I read a single packet. It tells me where to look in ten seconds.

## 4. Reading the TCP handshake and spotting scans

The three-way handshake is the first thing to check when a connection fails.

```
SYN        client -> server   (I want to talk)
SYN-ACK    server -> client   (OK, I am listening)
ACK        client -> server   (let us talk)
```

What the handshake tells you:

- SYN with no SYN-ACK back, then repeated SYNs: the port is filtered, or the host is down.
- SYN, then RST back: the port is closed, nothing listening.
- SYN, SYN-ACK, then RST from the client: something scanned the port and walked away. A scanner does exactly this.
- Many SYNs to many ports from one host, no full handshakes: a port scan. Filter `tcp.flags.syn == 1 and tcp.flags.ack == 0` and look at the source column. One IP, dozens of ports, seconds apart, that is Nmap.
- SYN flood: thousands of SYNs, no ACKs, one target. That is a DoS, and the source is usually spoofed.

I also check `tcp.analysis.retransmission` when users report slowness. A few retransmissions are normal. Hundreds of them from one host mean packet loss, a bad cable, or a link that is saturated.

## 5. Finding attacks in a capture

These are the patterns I actually look for on a test.

**Port scan:** one source, many destination ports, SYN only, short time window. Confirm with Conversations sorted by packet count.

**Password guessing:** many failed logins in a row. For HTTP, filter `http.response.code == 401` and check the source. For SSH, look for many small TCP streams to port 22 with short sessions. For FTP, `ftp.response.code == 530`.

**DNS tunnelling:** look for DNS queries with very long names, strange subdomains, or a huge number of queries to one domain. Normal DNS names are short. `aGVsbG8td29ybGQ.example.com` is not a hostname, it is data being smuggled out.

**Data exfiltration:** a host sending far more bytes than it receives, especially to an outside IP, especially at night. Check Conversations, sort by bytes, look at the biggest talkers first.

**ARP spoofing:** two different MAC addresses claiming the same IP. Filter `arp`, look for duplicate `arp.src.proto_ipv4` with different `arp.src.hw_mac`. On a healthy network, one IP has one MAC.

**Plaintext credentials:** filter `http contains "password"` or `ftp.request.command == "PASS"`. If you find a password in a capture, that login is already compromised, and the fix is TLS, not a stronger password.

## 6. Decrypting TLS when you have permission

You cannot read TLS traffic without the session keys, and that is the whole point of TLS. But on your own test, with permission, you can get the keys:

```bash
# In Firefox or Chrome, set this before you browse, then capture
SSLKEYLOGFILE=/home/user/sslkeys.log

# In Wireshark: Edit, Preferences, Protocols, TLS, (Pre)-Master-Secret log filename
# Point it at sslkeys.log, and the TLS streams become readable
```

With the key log loaded, `tls` and `http2` filters work on the decrypted traffic, and Follow TLS Stream shows the real HTTP requests. Without it, all you get from a TLS stream is the Client Hello, the SNI hostname, and the certificate. That alone is still useful: the SNI tells you which site the user visited, even when the content is encrypted.

## 7. tshark, when the GUI is too slow

For big captures and for scripts, I use tshark, the command line version of Wireshark.

```bash
# Read a capture and show only HTTP hosts and URLs
tshark -r capture.pcap -Y "http.request" -T fields -e http.host -e http.request.uri

# List every DNS query in the capture
tshark -r capture.pcap -Y "dns.qry.name" -T fields -e dns.qry.name | sort | uniq -c | sort -nr

# Protocol breakdown
tshark -r capture.pcap -q -z io,phs

# Top talkers by bytes
tshark -r capture.pcap -q -z conv,ip

# Extract all files sent over HTTP
tshark -r capture.pcap --export-objects http,/tmp/extracted/

# Follow one TCP stream as text
tshark -r capture.pcap -q -z follow,tcp,ascii,0
```

My rule: the GUI is for understanding, tshark is for repeating. The first time I look at a capture I use the GUI. The tenth time I see the same pattern, I write a tshark one-liner and put it in a script.

## 8. Things I got wrong early

- I captured without a filter on a busy network and filled the disk. Now I always use a ring buffer on long captures.
- I filtered `http` and concluded there was no web traffic. There was, it was all TLS on port 443.
- I saw retransmissions and blamed the server. The server was fine, a switch port was dropping packets.
- I trusted the protocol column. Wireshark labels traffic by port, so malware on port 443 shows up as TLS even when it is not TLS at all. I check the handshake now before I believe the label.
