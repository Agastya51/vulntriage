---
title: Network services — SNMP, DNS, ICMP and general exposure
source: CIS Benchmarks and vendor hardening guides
applies_to: CVE-1999-0517, CVE-1999-0524, CVE-2006-0987
keywords: snmp, community string, public, dns, recursion, amplification, ddos, icmp, timestamp, traceroute, port 161, port 53
---

# Network service hardening

## SNMP default community strings (CVE-1999-0517)

An SNMP agent responding to the community string `public` or `private` exposes
system configuration, interface details, running processes, and in some cases
routing tables to anyone who can reach UDP 161. With a writable community
string, configuration can be altered.

**Remediation, in order of preference:**

1. **Disable SNMP** if nothing is polling the device. This is common — SNMP is
   frequently enabled by default and never used.

2. **Move to SNMPv3.** Versions 1 and 2c send the community string in cleartext,
   so changing it only helps against someone who has not captured traffic.
   SNMPv3 supports authentication and encryption:

   ```
   # net-snmp example
   createUser monitoring SHA "authpassphrase" AES "privpassphrase"
   rouser monitoring priv
   ```

3. **If v1/v2c must remain,** change the community string to something
   non-guessable, make it read-only, and restrict source addresses:

   ```
   rocommunity <string> 10.0.5.20
   ```

Filter UDP 161 at the perimeter regardless. SNMP has no business being reachable
from the internet.

## DNS amplification (CVE-2006-0987 and open resolver findings)

A DNS server that answers recursive queries from any source can be used as an
amplifier in a reflection attack — an attacker spoofs a victim's address, sends
a small query, and the server sends a much larger response to the victim.

**Fix depends on the server's role:**

**Authoritative servers** should not perform recursion at all:

```
# BIND
options {
    recursion no;
    allow-query { any; };
};
```

**Recursive resolvers** should only serve your own networks:

```
options {
    recursion yes;
    allow-recursion { 10.0.0.0/8; 192.168.0.0/16; localhost; };
    allow-query-cache { 10.0.0.0/8; 192.168.0.0/16; localhost; };
};
```

Do not run one server in both roles if you can avoid it — separating
authoritative and recursive functions removes this class of problem.

Enable response rate limiting as defence in depth:

```
rate-limit {
    responses-per-second 10;
    window 5;
};
```

## ICMP timestamp disclosure (CVE-1999-0524)

The host answers ICMP timestamp requests, revealing its system clock. This is
genuinely low impact — historically it assisted attacks on predictable sequence
numbers and could help defeat time-based authentication, but neither is a
practical concern on current systems.

Most scanners still flag it, so it is often remediated for report cleanliness
rather than real risk.

**Linux (iptables):**
```
iptables -A INPUT -p icmp --icmp-type timestamp-request -j DROP
iptables -A OUTPUT -p icmp --icmp-type timestamp-reply -j DROP
```

**Windows:** blocked by the built-in firewall's default rules in most
configurations; confirm the "File and Printer Sharing (Echo Request)" rules and
any custom ICMP allowances.

Do not block ICMP wholesale. Type 3 (destination unreachable) in particular is
required for path MTU discovery, and dropping it causes intermittent, hard to
diagnose connection hangs.

## General principle

Most findings in this category are not vulnerabilities in the sense of a code
flaw — they are services being reachable by people who have no need to reach
them. Reducing exposure is usually a faster and more durable fix than patching
the service.

For each finding, ask first whether the service needs to be running at all, then
whether it needs to be reachable from where it currently is. Patching is the
third question, not the first.
