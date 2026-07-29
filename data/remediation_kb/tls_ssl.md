---
title: TLS and SSL hardening — weak ciphers, deprecated protocols, certificates
source: Mozilla Server Side TLS guidelines and OpenSSL advisories
applies_to: CVE-2016-2183, CVE-2014-3566, CVE-2011-3389, CVE-2015-0204, CVE-2014-0160
keywords: tls, ssl, cipher, sweet32, poodle, beast, freak, heartbleed, 3des, sslv3, certificate, self-signed, port 443
---

# TLS / SSL hardening

## Recommended baseline

Unless you have a documented reason to support older clients, configure services
to accept **TLS 1.2 and TLS 1.3 only**, with AEAD cipher suites. Disable SSLv2,
SSLv3, TLS 1.0 and TLS 1.1 entirely — all four are deprecated and each has known
practical attacks.

Mozilla publishes a configuration generator that produces correct config for
Apache, nginx, HAProxy and others at ssl-config.mozilla.org. Use the
"Intermediate" profile unless you specifically need legacy client support.

## SWEET32 (CVE-2016-2183)

A birthday attack against 64-bit block ciphers, principally 3DES and Blowfish.
Exploitation requires a very large volume of traffic over a long-lived
connection, which makes it impractical in many settings — but there is no reason
to keep 3DES enabled, so remove it.

**Apache:**
```
SSLCipherSuite HIGH:!aNULL:!MD5:!3DES:!DES:!RC4
SSLProtocol -all +TLSv1.2 +TLSv1.3
```

**nginx:**
```
ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:...;
ssl_protocols TLSv1.2 TLSv1.3;
```

**Windows / Schannel:** disable Triple DES 168 under
`HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\Triple DES 168`
by setting `Enabled` to `0`. A reboot is required. Note this also affects RDP on
3389, which uses Schannel.

## POODLE (CVE-2014-3566)

A padding oracle attack against SSL 3.0. The fix is to disable SSLv3 completely;
there is no configuration that makes SSL 3.0 safe.

Also disable the TLS renegotiation fallback (`TLS_FALLBACK_SCSV` support should
be enabled) so that a downgrade cannot be forced.

## BEAST (CVE-2011-3389)

Affects CBC cipher suites under TLS 1.0. Modern browsers mitigate it client-side
via record splitting, which is why this often shows up as Low severity. The
proper fix is still to disable TLS 1.0.

## Heartbleed (CVE-2014-0160)

A read overflow in OpenSSL's TLS heartbeat extension that leaks up to 64KB of
process memory per request — potentially including private keys and session
material.

**Fix:** upgrade OpenSSL to 1.0.1g or later, or rebuild with
`-DOPENSSL_NO_HEARTBEATS`.

**Critical follow-up:** patching alone is not sufficient. Assume any private key
on an affected host was exposed. Generate new key pairs, reissue certificates,
revoke the old ones, and force a password reset for users of the affected
service. Skipping the reissue step is the most common mistake with this CVE.

## Certificate problems

**Self-signed certificate:** acceptable for internal-only services where clients
explicitly trust the certificate, but it provides no protection against an
active attacker on a public service, because a client cannot distinguish the
real certificate from an attacker's. Obtain a certificate from a trusted CA —
Let's Encrypt issues them free via ACME with automated renewal.

**Certificate cannot be trusted:** usually means an intermediate certificate is
missing from the chain the server sends. Confirm with an external checker rather
than a browser, since browsers cache intermediates and will often show a chain
as valid when other clients cannot build it. Concatenate the intermediate onto
the leaf certificate in the file the server presents.

**Expired certificate:** automate renewal. Manual renewal reliably fails
eventually.
