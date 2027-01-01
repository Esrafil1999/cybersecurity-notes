![Private IP is not public IP](images/private-ip-nat.png)

# Private IP is not public IP

**Author:** Md Esrafil Hossen  
**Role:** Penetration Tester  
**Date:** January 1, 2027

A private IP address identifies a device inside a local or internal network. It is not directly routable on the public internet. A public IP address is globally routable and is the address the outside world sees when traffic leaves through a router, firewall, or ISP gateway.

Understanding that difference matters in penetration testing: the address in a packet capture, the address on a host, and the address seen by a remote server are often three different views of the same connection.

## Private IP ranges

RFC 1918 reserves three IPv4 ranges for private use:

| Range | Addresses | Typical use |
| --- | --- | --- |
| `10.0.0.0/8` | `10.0.0.0` - `10.255.255.255` | Large internal networks, cloud VPCs, corporate LANs |
| `172.16.0.0/12` | `172.16.0.0` - `172.31.255.255` | Medium internal networks, VPNs, Docker and lab networks |
| `192.168.0.0/16` | `192.168.0.0` - `192.168.255.255` | Home routers and small office LANs |

Notes for reading them quickly:

- `10/8` is private.
- Only `172.16` through `172.31` in the second octet is private; for example, `172.32.0.1` is not in the RFC 1918 range.
- `192.168/16` is private, so `192.168.1.10` is an internal host address, not a public destination.
- Private addresses can be reused in many separate networks at the same time. Two different homes can both have a device at `192.168.1.10` without conflict.

## CGNAT: 100.64.0.0/10

`100.64.0.0/10` (`100.64.0.0` - `100.127.255.255`) is shared address space used for Carrier-Grade NAT (CGNAT). An ISP may assign a customer router an address in this range and then translate many customers behind a smaller pool of public addresses.

That means there can be two layers of NAT: one on the home or office router, and another at the ISP. Seeing a `100.64/10` address on a router's WAN interface is a strong hint that the connection is behind CGNAT, which can affect inbound port forwarding, remote access, and how source addresses appear in logs.

CGNAT space is not RFC 1918 private space, but it is also not ordinary public space for a single subscriber to use as a globally reachable address.

## Loopback: 127.0.0.0/8

`127.0.0.0/8` is loopback space. `127.0.0.1` is the address most people know as `localhost`.

Traffic to a loopback address stays on the same host. A service bound only to `127.0.0.1` should not be reachable directly from another machine, while a service bound to `0.0.0.0` listens on all IPv4 interfaces. During testing, always check the bind address before assuming a local service is exposed to the network.

## NAT translation example: 192.168.1.10 to public

Suppose a laptop has the private address `192.168.1.10` and opens a connection to a public web server.

1. The laptop sends traffic from `192.168.1.10` with a temporary source port, for example `192.168.1.10:53124`.
2. The router performs Network Address Translation (NAT), usually Port Address Translation (PAT), and rewrites the source to the router's public address and a mapped port, for example `203.0.113.25:40001`. The `203.0.113.0/24` block is used here only as a documentation example.
3. The web server sees the connection coming from `203.0.113.25:40001`, not from `192.168.1.10:53124`.
4. When the server replies to `203.0.113.25:40001`, the router checks its NAT table and forwards the reply back to `192.168.1.10:53124`.

So the private address is meaningful inside the LAN, while the public address is what external systems log and reply to. NAT is an address-translation mechanism; by itself it is not a complete security boundary.

## How a pentester reads the network

When I look at a network as a penetration tester, I separate the views:

- **Host view:** What address does the machine itself have? Check whether it is RFC 1918, CGNAT, loopback, link-local, or public.
- **LAN view:** What gateway, subnet mask, DNS servers, and neighbouring hosts are visible? A `/24` home network and a `/16` internal network tell different stories about scope and segmentation.
- **External view:** What source address does a remote server see? That reveals the public egress point, which may be a router, firewall, VPN exit, proxy, or CGNAT pool.
- **Log view:** Do firewall, web server, and endpoint logs record the private address, the translated public address, or both? Mismatched views make incident timelines hard to reconstruct.
- **Exposure view:** Is a service bound to loopback only, to a private interface, or to a public interface? The same open port means very different things in each case.
- **Boundary view:** Where does translation happen, and are there multiple NAT layers? Double NAT and CGNAT change assumptions about inbound reachability.

A useful habit: never report an address without saying where it was observed. "The host is `192.168.1.10` on the LAN and egresses as a public address through the gateway" is clearer than naming one address alone.

## Practice questions with answers

### 1. Is `172.20.5.9` a private address?

**Answer:** Yes. `172.16.0.0/12` covers `172.16.0.0` through `172.31.255.255`, so `172.20.5.9` is private.

### 2. Is `172.32.5.9` in the same private range?

**Answer:** No. The second octet `32` is outside `16`-`31`, so `172.32.5.9` is not RFC 1918 private space.

### 3. A router WAN interface shows `100.87.4.20`. What does that suggest?

**Answer:** It is in `100.64.0.0/10` shared address space, which suggests the ISP is using CGNAT. Inbound port forwarding on the local router alone may not make a service reachable from the internet.

### 4. A service listens on `127.0.0.1:8080`. Can another host on the LAN connect to it directly?

**Answer:** Normally no. `127.0.0.1` is loopback, so the service is reachable from the same host only, unless a proxy, tunnel, or port-forward exposes it another way.

### 5. A laptop at `192.168.1.10` visits a website. What source address does the website usually see?

**Answer:** The public address of the NAT device, such as the router or firewall egress address, with a translated source port. It does not normally see `192.168.1.10` directly.

### 6. Why can two separate networks both use `192.168.1.10`?

**Answer:** Private addresses are reused inside separate networks and are not routed as unique destinations on the public internet. NAT separates each internal network from the public side.

---

*Personal note by Md Esrafil Hossen, Penetration Tester.*
