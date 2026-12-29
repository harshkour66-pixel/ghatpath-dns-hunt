# DNS Threat Hunt Report — Ghatpath Coach Lines (16–22 Nov 2026)

**Prepared by:** Harshdeep Kour Raina · **Window:** Mon 16 Nov 2026 00:00 IST – Sun 22 Nov 2026 23:59 IST  
**Scope:** `dns-hq.jsonl.gz` + `dns-depots.log.gz` (**120,605** clean records, 87 assets, 100% mapped to hostnames via DHCP lease history and static asset records)

---

## 1. Executive Summary

We hunted **120,605 deduplicated, normalised DNS queries** across both resolvers against four hypotheses (`H1`–`H4`) and **confirmed three compromised devices**: **`BGM-CTR-02`** (phishing/download → 5-min C2 beaconing to `cdn-mirror-sync.example`, explaining ticket `INC-2307`), **`HQ-LT-ACC07`** (lure download → 3 days of DGA bursts, explaining the 19 Nov ISP threat-list notice), and **`HQ-SRV-RPT01`** (Base32 DNS tunnelling exfiltrating **72,657 bytes / 1,200 booking rows** of `bookings_nov2026.csv` to `cloudsync-backup.example`). All 7 benign look-alikes were explained using `known_services.csv` and `change_log.csv`. Immediate action: isolate all three devices, preserve forensic images, apply the 8-domain [blocklist.txt](blocklist.txt), and re-image `HQ-LT-ACC07` (which missed `CHG-2026-119`).

---

## 2. Hypothesis Results

### H1 — Beaconing (**Confirmed**)

We measured `(hostname, domain)` query counts (`NOERROR`), distinct hours, overnight counts (`00:00–04:59 IST`), median gap, and coefficient of variation (`CV = stdev / mean`).

| Hostname | Domain | Queries | Median Gap | CV | Hours | Night (00–04) | Verdict |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| `BGM-CTR-02` | `cdn-mirror-sync.example` | **1,562** | **297.1 s** | **0.091** | 24 | **302** | **malicious (`H-01`)** |
| `*-KSK-01` (4 kiosks) | `api.ghatpath.example` | 6,216 | 300.0 s | 0.000 (day) | 19 | 0 | benign (`H-09`) |
| `*-NVR-01` (4 NVRs) | `camvault.example` | 1,456 | 1,800.1 s | 0.055 | 24 | yes | benign (`H-10`) |
| `HQ-SRV-FILE01` | `vaultbox.example` | 574 | 206.4 s | 1.425 | 24 | yes | benign (`H-11`) |

`BGM-CTR-02` sent **1,562** identical `A` queries to `status.cdn-mirror-sync.example` from **17 Nov 14:25:07** to **22 Nov 23:59:12 IST**. Restarting the PC on Friday morning (`CHG-2026-121`) only changed its DHCP IP (`10.23.0.42` → `10.23.0.57`); beaconing resumed within ~10.8 minutes (persistence installed).

### H2 — Domain Generation Algorithm (**Confirmed**)

We grouped `NXDOMAIN` responses into 10-minute tumbling windows per hostname and measured distinct registered domains and mean Shannon entropy.

| Date (IST) | Hostname | IP (DHCP) | Bursts | NX/Burst | Total NX | Resolved Domain | Resolved IP |
| --- | --- | --- | ---: | ---: | ---: | --- | --- |
| 2026-11-19 | `HQ-LT-ACC07` | `10.10.1.37` | 25 | 23 | 575 | `bzd4oepvbncride.example` (25×) | `198.51.100.201` |
| 2026-11-20 | `HQ-LT-ACC07` | `10.10.1.112` | 27 | 31 | 837 | `vxecauqwrzert.example` (27×) | `198.51.100.202` |
| 2026-11-21 | `HQ-LT-ACC07` | `10.10.1.64` | 13 | 17 | 221 | `ijskfrgluefp.example` (13×) | `198.51.100.203` |

Bursts fired every **~20 minutes** (`median ~1,200 s`), label lengths **10–16 chars**, mean Shannon entropy **3.30–3.34**. Without lease-aware attribution, `10.10.1.112` could have been misattributed to `HQ-LT-FIN16` (which held it on 19 Nov, the day *before* `HQ-LT-ACC07` received it on 20 Nov). This confirms the **19 Nov ISP threat-list notice**.

### H3 — DNS Tunnelling (**Confirmed**)

We measured unique full `qname`s, `TXT` query counts, maximum `qname` length, and subdomain Shannon entropy per `(hostname, domain)`.

| Hostname | Domain | TXT Queries | Unique Qnames | Max Len | Mean Sub Ent | Verdict |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `HQ-SRV-RPT01` | `cloudsync-backup.example` | **1,062** (+1 `A`) | **1,040** | **151** | **4.69** | **malicious (`H-05`)** |
| ALL (66 PCs) | `avshield.example` | 8,996 | 8,996 | 53 | ~4.05 | benign (`H-13`) |
| ALL (66 browsers) | `fastcdn.example` | 0 | 11,179 | 28 | ~3.46 | benign (`H-14`) |

### H4 — Rare & New Domains (**Confirmed**)

We filtered for non-`known_services.csv` domains seen by **only 1 host** (or 2 for changes), checking edit distance to `ghatpath.example` and timing right before `H1`/`H2`/`H3` activity:

- **`ghatpaht-refunds.example` (`H-06`, malicious)** — Typosquat of `ghatpath.example`, seen only on `BGM-CTR-02` at `2026-11-17 14:18:52–14:18:53 IST` (2 `A` queries), **7 min before beaconing began**.
- **`quickfile-share.example` (`H-07`, malicious)** — Download host `dl.quickfile-share.example`, seen only on `BGM-CTR-02` at `2026-11-17 14:20:31 IST` (1 `A` query), **5 min before beaconing began**.
- **`invoice-viewer-pro.example` (`H-08`, malicious)** — Lure/download domain seen only on `HQ-LT-ACC07` at `2026-11-19 09:58:14 IST` (2 `A` queries: apex + `cdn.`), **4 min before DGA bursts began**.
- **`sahyapay.example` (`H-15`, benign)** — Queried only by `HQ-SRV-BKG01` (388) and `HQ-SRV-BKG02` (356) starting `2026-11-18 11:20:04 IST`; matches `CHG-2026-118` (SahyaPay launch at 11:00 IST).

---

## 3. Compromised Device Timelines (IST)

### `BGM-CTR-02` (Belagavi Depot Counter PC)
- `2026-11-17 14:18:52–14:18:53` (`10.23.0.42`) — Queries `ghatpaht-refunds.example` and `www.ghatpaht-refunds.example` (typosquat lure).
- `2026-11-17 14:20:31` (`10.23.0.42`) — Queries `dl.quickfile-share.example` (payload download).
- `2026-11-17 14:25:07` (`10.23.0.42`) — First beacon to `status.cdn-mirror-sync.example` (770 queries on `.42`).
- `2026-11-20 06:05:10` (`10.23.0.42`) — Last beacon before depot restart (`CHG-2026-121` at `06:10 IST`).
- `2026-11-20 06:13:55` — Renews DHCP lease with **new IP `10.23.0.57`**. (`10.23.0.42` is later reused by `BGM-OFF-01` starting `08:52:55 IST` — clean host, 273 benign queries.)
- `2026-11-20 06:15:55` – `2026-11-22 23:59:12` (`10.23.0.57`) — Beaconing continues uninterrupted (792 more queries; **1,562 total**).

### `HQ-LT-ACC07` (Head-Office Accounts Laptop)
- `2026-11-16` – `2026-11-18` (`10.10.1.189`) — Normal Accounts laptop traffic.
- `2026-11-19 09:00:00` — `CHG-2026-119` re-images `HQ-LT-ACC01/02/03`; **`HQ-LT-ACC07` deferred to next week**.
- `2026-11-19 09:36:12` — Obtains DHCP IP `10.10.1.37`.
- `2026-11-19 09:58:14` (`10.10.1.37`) — Queries `invoice-viewer-pro.example` and `cdn.invoice-viewer-pro.example`.
- `2026-11-19 10:02:03` – `18:01:50` (`10.10.1.37`) — 25 DGA bursts (23 NX + `bzd4oepvbncride.example` → `198.51.100.201`).
- `2026-11-20 09:49:00` – `18:28:19` (`10.10.1.112`) — 27 DGA bursts (31 NX + `vxecauqwrzert.example` → `198.51.100.202`).
- `2026-11-21 09:53:48` – `13:55:35` (`10.10.1.64`) — 13 DGA bursts (17 NX + `ijskfrgluefp.example` → `198.51.100.203`).

### `HQ-SRV-RPT01` (Head-Office Reporting Server, static `10.10.5.21`)
- `2026-11-21 00:30:00–00:58:00` — Monthly server patching window (`CHG-2026-123`).
- `2026-11-21 01:11:41` — Single `A` lookup for `cloudsync-backup.example` (`203.0.113.90`).
- `2026-11-21 01:12:03` – `02:35:17` — **1,062 `TXT` queries** (`1,040` unique + `22` retransmits, median gap **4.73 s**) sending Base32-encoded chunks to `<b32>.<seq>.k7q2.t.cloudsync-backup.example`, terminating with `end.01038.k7q2.t.cloudsync-backup.example`.

---

## 4. Data That Left the Network (Decoded Offline in Memory)

- **Source device:** `HQ-SRV-RPT01` (`10.10.5.21`, Reporting server)
- **Window:** `2026-11-21 01:11:41` to `2026-11-21 02:35:17 IST` (~83.6 minutes)
- **Encoding & structure:** RFC 4648 Base32 (lower-case, split into 56-char DNS labels) formatted as `<data>.<5-digit seq>.k7q2.t.cloudsync-backup.example`. Chunk `00000` holds the filename (`bookings_nov2026.csv`); chunks `00001`–`01038` (**1,038 data chunks**, 0 missing) hold the CSV payload; `end.01038` marks completion.
- **Volume:** **`72,657` bytes** (~71.0 KiB), **1,201 lines** (**1 header + 1,200 booking records**, `GB-2611001` to `GB-2612200`).
- **Sample (first 3 lines only, per rules of engagement; full decoded file NOT committed):**
  ```csv
  booking_id,travel_date,route,coach,seat,fare_inr,channel,passenger_ref
  GB-2611001,2026-11-02,KLP-BGM,GC-120,L6,990,callcentre,P-348759
  GB-2611002,2026-11-09,KLP-BOM,GC-111,U2,799,web,P-142804
  ```

---

## 5. Benign Look-Alikes Ruled Out

1. **`*-KSK-01` → `api.ghatpath.example` (`H-09`, 6,216 queries):** Exact 5-min heartbeat from 05:00–23:25 IST (0 overnight) — expected per `known_services.csv` and `CHG-2026-109` (kiosk v4.2 rollout).
2. **`*-NVR-01` → `camvault.example` (`H-10`, 1,456 queries):** 30-min check-ins (`cloud.`) + 6-hour NTP (`time.`) 24/7 — expected per `known_services.csv`.
3. **`HQ-SRV-FILE01` → `vaultbox.example` (`H-11`, 574 queries):** Hourly `:05` check + nightly 01:00–04:00 IST backup window — expected per `known_services.csv`.
4. **`*-PRN-*` → `wpad.gcl.internal` (`H-12`, 4,698 `NXDOMAIN`s):** All 7 printers query 1 misconfigured name every 15 min — documented ticket `INC-2291`.
5. **PCs → `*.rep.avshield.example` (`H-13`, 8,996 `TXT` queries):** Antivirus hash lookups, uniform 53-char length across 66 Windows PCs — expected per `known_services.csv`.
6. **Browsers → `*.img.fastcdn.example` (`H-14`, 11,179 queries):** Short 28-char `A`/`AAAA` image CDN names across 66 hosts — expected per `known_services.csv`.
7. **`HQ-SRV-BKG01/02` → `sahyapay.example` (`H-15`, 744 queries):** New payment gateway launched `18 Nov 11:00 IST` (`CHG-2026-118`); add to `known_services.csv`.

---

## 6. Log Quality Problems & Handling

1. **Mixed time zones:** `dns-hq.jsonl.gz` uses **UTC** (`Z`); `dns-depots.log.gz` uses **IST** without a timezone suffix; `dhcp_leases.csv` uses **UTC**. Attached explicit `tzinfo` in `starter/dnshunt.py` so every timestamp compares accurately.
2. **Damaged lines (5 dropped):** 3 truncated JSON lines in `dns-hq.jsonl.gz` (lines `30789`, `30790`, `34498`) and 2 incomplete/empty-field lines in `dns-depots.log.gz` (lines `17123`, `32521`). Logged and skipped cleanly (`read_log()`).
3. **Exact duplicate lines (57 removed):** `dns-depots.log.gz` contained **57 exact duplicate lines** between `2026-11-19 11:00:00` and `11:09:53 IST` (incl. 2 duplicates of `cdn-mirror-sync.example`). Removed before counting (`120,662 → 120,605`).
4. **HQ logging gap:** One **25.7-minute gap** in `dns-hq.jsonl.gz` on `2026-11-20 01:59:48 → 02:25:29 IST` (noted as blind spot; no depot gap ≥ 10 min).
5. **Case & trailing-dot inconsistency:** `dns-depots.log.gz` contained **5,060 mixed-case** and **1,353 trailing-dot** `qname`s; normalised via `normalise_qname()`.
6. **DHCP IP churn & reuse:** Compromised hosts changed IPs mid-week (`10.23.0.42 → 10.23.0.57` on `BGM-CTR-02`; `10.10.1.37 → .112 → .64` on `HQ-LT-ACC07`), and `10.23.0.42`, `10.10.1.37`, `10.10.1.112` were held by other clean hosts (`BGM-OFF-01`, `HQ-LT-OPE05`, `HQ-LT-FIN16`) at different times. Resolved 100% accurately via `Leases.host_at()` (**0 unmapped records**).

---

## 7. Recommendations

1. **Immediate containment (today):** Isolate `BGM-CTR-02`, `HQ-LT-ACC07`, and `HQ-SRV-RPT01` from the network (keep powered on / take memory & disk images before re-imaging).
2. **Block indicators:** Apply all 8 registered domains in [blocklist.txt](blocklist.txt) at both `dns-hq` and `dns-depots`, and alert on any new query to them or IPs `198.51.100.201–203` and `203.0.113.90`.
3. **Incident investigation on `HQ-SRV-RPT01`:** Audit how `bookings_nov2026.csv` was staged and executed right after `CHG-2026-123` (check SSH/RDP logins, scheduled tasks, patch script integrity, and credentials).
4. **Prevent recurrence:** Re-image `HQ-LT-ACC07` promptly; deploy basic EDR/AV reporting on PCs and servers; log `answers` on `dns-depots`; restrict outbound server DNS to internal resolvers only and alert on high-entropy `TXT` lookups; fix `wpad.gcl.internal` (`INC-2291`); add `sahyapay.example` to `known_services.csv`; fix the 19 Nov depot log-forwarder duplication bug and investigate the 20 Nov HQ 25.7-min log gap.
