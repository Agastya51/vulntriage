---
title: Web servers and application frameworks — Spring4Shell, Exchange, directory listing
source: VMware Spring, Microsoft Exchange, and web server vendor advisories
applies_to: CVE-2022-22965, CVE-2021-26855, CVE-2001-0731
keywords: spring, spring4shell, exchange, proxylogon, owa, apache, nginx, directory listing, multiviews, indexes, web server, port 80, port 8080
---

# Web server and framework remediation

## Spring4Shell (CVE-2022-22965)

A data-binding flaw in Spring Framework that allows remote code execution.
Exploitation requires a specific combination: JDK 9 or later, Spring Framework
below the fixed versions, deployment as a WAR on a servlet container such as
Tomcat, and the `spring-webmvc` or `spring-webflux` dependency present. Spring
Boot applications running as executable JARs are not affected by the default
configuration.

**Fix:** upgrade Spring Framework to **5.3.18** or **5.2.20** or later. If you
use Spring Boot, upgrade to 2.6.6 or 2.5.12 or later, which pull in the fixed
framework version.

Check the actual resolved dependency version rather than what your build file
declares — transitive dependencies frequently pin an older Spring than expected.
For Maven, `mvn dependency:tree | grep spring`.

## Exchange ProxyLogon (CVE-2021-26855 and chain)

A server-side request forgery flaw allowing authentication bypass, typically
chained with CVE-2021-27065 to write files and achieve code execution.

**Fix:** apply the March 2021 Exchange cumulative update or later.

**Critical follow-up:** this was mass-exploited before and during patch release.
Patching does not remove a web shell an attacker already placed. After patching,
hunt for compromise:

- Run Microsoft's Exchange On-premises Mitigation Tool or the Health Checker
  script, which scan for known indicators.
- Review `aspnet_client` directories and Exchange virtual directory paths for
  unexpected `.aspx` files.
- Check IIS logs for POST requests to `/owa/auth/` paths with unusual
  parameters.

If you find evidence of compromise, treat it as an incident rather than a
patching task — credential rotation and forensic review are needed.

Exchange OWA should sit behind a reverse proxy or VPN where practical rather
than being directly internet-facing.

## Directory listing enabled

When a web server has no index file in a directory and directory indexing is on,
it returns a browsable file list. This is an information disclosure issue —
it exposes file names, backup files, and structure that assist further attacks.

**Apache** — in the relevant `<Directory>` block, remove `Indexes`:

```apache
<Directory /var/www/html>
    Options -Indexes -MultiViews
    AllowOverride None
</Directory>
```

`MultiViews` is worth disabling alongside it. Content negotiation via MultiViews
can be used to enumerate files even where indexing is off.

**nginx** — indexing is off by default. If it was enabled, remove or set:

```nginx
autoindex off;
```

**IIS** — Directory Browsing feature, set to Disabled.

Placing an empty `index.html` in each directory works but is fragile; fix the
configuration instead.

## Unsupported operating systems and software

Software past end of life receives no security updates, so every subsequently
discovered vulnerability in it stays open permanently. No configuration change
mitigates this.

The only real remediation is to upgrade to a supported release. Where a system
genuinely cannot be upgraded — an appliance tied to hardware, a vendor
application with no supported path — compensating controls are needed:

- Isolate the host on its own network segment with strict ingress and egress
  filtering
- Remove internet access entirely
- Restrict which internal systems may reach it to the minimum set required
- Increase monitoring on that segment

Document any such system on the risk register with a named owner and a target
date, so it stays visible rather than quietly becoming permanent.
