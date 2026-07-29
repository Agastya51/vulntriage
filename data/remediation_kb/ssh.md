---
title: OpenSSH hardening — Terrapin, username enumeration, weak key exchange
source: OpenSSH release notes and RFC 9142
applies_to: CVE-2023-48795, CVE-2018-15473, CVE-2022-28622
keywords: ssh, openssh, terrapin, key exchange, kex, sha1, diffie-hellman, username enumeration, port 22
---

# OpenSSH hardening

## Terrapin (CVE-2023-48795)

A prefix truncation weakness in the SSH binary packet protocol that lets an
attacker who can intercept the connection silently delete messages from the
start of the secure channel. In practice this can downgrade the negotiated
security, for example by stripping the extension negotiation that enables
stronger client authentication.

**Fix:** upgrade to OpenSSH 9.6 or later on both client and server. 9.6
introduced a strict key exchange mode that both ends negotiate automatically —
it takes effect only when both sides are patched, so patching one side is not
enough.

**If you cannot upgrade,** disable the affected modes in `sshd_config`. The
attack applies to `chacha20-poly1305@openssh.com` and any CBC cipher in
Encrypt-then-MAC mode:

```
Ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr
MACs hmac-sha2-256,hmac-sha2-512
```

## Weak key exchange algorithms (RFC 9142)

RFC 9142 lists key exchange methods that should no longer be enabled. The
SHA-1-based ones are the usual finding:

- `diffie-hellman-group-exchange-sha1`
- `diffie-hellman-group1-sha1`
- `gss-gex-sha1-*`, `gss-group1-sha1-*`, `gss-group14-sha1-*`
- `rsa1024-sha1`

Set an explicit allow-list in `sshd_config`:

```
KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group-exchange-sha256
```

Also regenerate host keys if the existing ones are small. Remove DSA host keys
entirely; 1024-bit RSA host keys should be replaced with Ed25519 or 3072-bit RSA
or larger.

Restart `sshd` after changes. Keep an existing session open while you test a new
one — a syntax error in `sshd_config` will lock you out otherwise. Validate the
file first with `sshd -t`.

## Username enumeration (CVE-2018-15473)

A timing difference let an attacker determine whether a username exists. Fixed
in OpenSSH 7.8. Upgrade.

This is low impact on its own — it does not grant access — but it makes
credential attacks meaningfully more efficient by letting an attacker discard
invalid usernames before spending attempts on them.

## General SSH configuration

Regardless of specific CVEs, these settings materially reduce exposure:

```
PermitRootLogin no
PasswordAuthentication no      # key-based auth only
PubkeyAuthentication yes
MaxAuthTries 3
LoginGraceTime 30
AllowUsers alice bob           # explicit allow-list
```

Disabling password authentication is the single highest-value change, as it
removes brute force and credential stuffing as attack paths entirely. Ensure key
distribution works before making the change.

Do not expose SSH to the internet unless necessary. Where it must be exposed,
restrict source addresses at the firewall and consider a bastion host so only
one system is reachable rather than every server.
