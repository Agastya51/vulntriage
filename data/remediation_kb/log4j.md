---
title: Apache Log4j 2 — remediation for JNDI lookup RCE
source: Apache Logging Services security advisory
applies_to: CVE-2021-44228, CVE-2021-45046, CVE-2021-45105, CVE-2021-44832
keywords: log4j, log4shell, jndi, ldap, java, logging, rce
---

# Apache Log4j 2 remediation

## Affected versions

Log4j 2.0-beta9 through 2.14.1 are affected by the original JNDI lookup flaw
(CVE-2021-44228). Several follow-up issues were found in the patches themselves,
so the version you upgrade to matters.

## Fixed versions

Upgrade to the latest 2.x release. As a minimum:

- Java 8 and later: Log4j **2.17.1** or later
- Java 7: Log4j **2.12.4** or later
- Java 6: Log4j **2.3.2** or later

Upgrading only to 2.15.0 is not sufficient — that release was found to still be
vulnerable in certain non-default configurations (CVE-2021-45046). 2.16.0
removed message lookups entirely but remained vulnerable to a denial of service
via recursive lookups (CVE-2021-45105). 2.17.1 addresses all of these.

## If you cannot upgrade immediately

Removing the vulnerable class from the JAR is the only reliable mitigation for
older versions:

```
zip -q -d log4j-core-*.jar org/apache/logging/log4j/core/lookup/JndiLookup.class
```

Setting `log4j2.formatMsgNoLookups=true` or the `LOG4J_FORMAT_MSG_NO_LOOKUPS`
environment variable was widely circulated early on, but it does not protect
2.15.0 and earlier in all configurations. Treat it as a stopgap only, not a fix.

## Finding affected components

Log4j is very commonly bundled inside other products rather than installed
directly, so a filesystem search is more reliable than a package manager query.
Check application server lib directories, fat JARs, and vendor appliances.
Search for files matching `log4j-core-*.jar` and check the embedded version in
`META-INF/MANIFEST.MF`.

## Verification

After patching, confirm the version actually loaded at runtime rather than the
version on disk — applications sometimes ship more than one copy. Restart the
service; class removal and JAR replacement do not take effect until the JVM
reloads.
