# Errata for RFC 6188

Applies to [rfc6188.txt](rfc6188.txt). Snapshot of the RFC Editor errata
database (<https://www.rfc-editor.org/errata/rfc6188>) as of 2026-12-31.
Sorted by status (Verified first), then Technical before Editorial.

| Status | Count |
|---|---|
| Reported | 1 |

---

## Erratum 8394 — Technical, Reported

Section 4, tables 1-4; reported by Daniel Frużyński on 2025-04-26.

**Original text:**

```
   | Default key lifetime         | 2^31 packets                       |
```

**Corrected text:**

```
   | Maximum key lifetime (SRTP)  | 2^48 packets                       |
   | Maximum key lifetime (SRTCP) | 2^31 packets                       |
```

**Notes:**

```
RFC 3711 and RFC 7714 specifies different maximum key lifetime values for SRTP and SRTCP (2^48 and 2^31). Additionally word "Default" suggests that higher values are also allowed, what may lead to two-time pad vulnerability for a very long streams.
```
