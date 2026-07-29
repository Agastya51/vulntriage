---
title: Windows SMB — MS17-010, SMBv1 removal, and message signing
source: Microsoft Security Response Center guidance
applies_to: CVE-2017-0144, CVE-2017-0145, CVE-2017-0143, CVE-2016-2115
keywords: smb, smbv1, ms17-010, eternalblue, signing, netbios, windows, port 445
---

# SMB hardening

## MS17-010 (CVE-2017-0143 through CVE-2017-0148)

Apply the MS17-010 security update. Microsoft released patches for supported
systems in March 2017 and issued out-of-band updates for Windows XP, Windows 8
and Server 2003 in May 2017 after WannaCry.

Patching alone is not the full fix. SMBv1 is a deprecated protocol with no
remaining legitimate use on a modern network, and it should be removed rather
than merely patched.

## Disabling SMBv1

Windows 8.1 / Server 2012 R2 and later:

```powershell
Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol
```

Server Manager can also remove the "SMB 1.0/CIFS File Sharing Support" feature.

Before disabling, check for dependencies. Older NAS appliances, some multifunction
printers, and Windows XP / Server 2003 clients require SMBv1 and will lose access.
Audit first with:

```powershell
Set-SmbServerConfiguration -AuditSmb1Access $true
```

Then review Event Viewer under
`Applications and Services Logs > Microsoft > Windows > SMBServer > Audit`.

## SMB signing (CVE-2016-2115 and related)

Without message signing, an attacker positioned between client and server can
relay or tamper with SMB traffic. Signing prevents this by authenticating each
packet.

On Windows, set the policy:

`Computer Configuration > Windows Settings > Security Settings > Local Policies >
Security Options > Microsoft network server: Digitally sign communications (always)`

Set it to **Enabled**. Set the matching client-side policy too.

Via PowerShell:

```powershell
Set-SmbServerConfiguration -RequireSecuritySignature $true
Set-SmbClientConfiguration -RequireSecuritySignature $true
```

On Samba, set in `smb.conf`:

```
server signing = mandatory
client signing = mandatory
```

Signing has a measurable throughput cost on high-volume file servers. Test
before rolling out broadly, but do not skip it on domain controllers — SMB relay
against a DC is a well-known privilege escalation path.

## Network-level control

TCP 445 and 139 should never be reachable from the internet. Block them at the
perimeter firewall. Internally, segment file servers so that workstation-to-
workstation SMB is not permitted — that lateral path is what ransomware uses to
spread.
