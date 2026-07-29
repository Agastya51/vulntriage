---
title: Windows Remote Desktop and Netlogon — BlueKeep and Zerologon
source: Microsoft Security Response Center guidance
applies_to: CVE-2019-0708, CVE-2020-1472
keywords: rdp, remote desktop, bluekeep, nla, netlogon, zerologon, domain controller, port 3389
---

# Remote Desktop Services and Netlogon

## BlueKeep (CVE-2019-0708)

A pre-authentication remote code execution flaw in Remote Desktop Services.
Affects Windows 7, Server 2008, Server 2008 R2, XP and Server 2003. Windows 8
and later are not affected.

**Fix:** apply the May 2019 security update. Microsoft released patches for
out-of-support XP and Server 2003 as well, given the severity.

**Mitigations if patching is delayed:**

Enable Network Level Authentication. NLA forces the client to authenticate
before an RDP session is established, which blocks the unauthenticated path:

```
System Properties > Remote > "Allow connections only from computers running
Remote Desktop with Network Level Authentication"
```

NLA is a mitigation, not a fix — an attacker with valid credentials can still
reach the vulnerable code. Patch as well.

Disable Remote Desktop Services entirely on hosts that do not need it.

## RDP exposure generally

RDP should not be directly reachable from the internet under any circumstances.
Internet-facing 3389 is one of the most common initial-access vectors for
ransomware. Put it behind a VPN or an RD Gateway, enforce MFA, and apply account
lockout policies to blunt credential stuffing.

## Zerologon (CVE-2020-1472)

An elevation-of-privilege flaw in the Netlogon Remote Protocol that allows an
unauthenticated attacker with network access to a domain controller to take over
the domain.

Remediation is two-phase by design:

**Phase 1 — patch.** Apply the August 2020 or later cumulative update to all
domain controllers, including read-only DCs. After this update, DCs log events
when a device uses a vulnerable Netlogon connection.

**Phase 2 — enforce.** Review Event IDs 5827, 5828 and 5829 to identify devices
still using insecure RPC. Update or replace them, then enable enforcement mode.
Enforcement was made mandatory in the February 2021 update.

If a non-Windows device cannot support secure RPC, it can be added to the
`Domain controller: Allow vulnerable Netlogon secure channel connections` group
policy as a temporary exception. Treat any entry in that list as an open risk
and work to remove it — the exception reopens the vulnerability for that device.

## Verification

After enforcement, confirm no Event ID 5827 or 5828 entries are still appearing.
Their continued presence means a device is being denied, which is correct
behaviour but means something is now broken and needs attention.
