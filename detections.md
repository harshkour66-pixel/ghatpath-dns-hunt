# Daily DNS Detection Rules — Ghatpath Coach Lines

All three rules below operate on **normalised, deduplicated, hostname-attributed** DNS records produced by `starter/dnshunt.py` (`Leases.host_at()` with UTC-aware timestamps). Every rule was executed against the full hunt week (**Monday 16 November 2026 00:00 IST to Sunday 22 November 2026 23:59 IST**, **120,605 clean records**) via `python run_hunt.py`.

---

## Rule 1 — H1: Beaconing (Periodic C2 Check-ins)

**Plain-word logic:** Alert when a single device repeatedly queries the same resolved (`NOERROR`) registered domain at nearly equal intervals across at least 12 distinct hours of the day, including overnight hours (`00:00–04:59 IST`), where the domain is not on the expected-services allow-list.

- **Thresholds:**
  - `query_count >= 100`
  - `distinct_hours_ist >= 12`
  - `night_queries (00:00–04:59 IST) >= 20`
  - Gap coefficient of variation `CV = stdev(gaps) / mean(gaps) <= 0.25` (with `len(gaps) >= 50`)
- **Allow-list:** Registered domains in `network/known_services.csv` (and, going forward, approved additions from `change_log.csv` such as `sahyapay.example`).
- **Python logic:**
  ```python
  for (host, domain), ts_list in noerror_by_host_domain.items():
      if domain in KNOWN_SERVICES or len(ts_list) < 100:
          continue
      ts_list.sort()
      gaps = [(b - a).total_seconds() for a, b in zip(ts_list, ts_list[1:]) if b > a]
      if len(gaps) < 50:
          continue
      cv = statistics.pstdev(gaps) / statistics.mean(gaps)
      hours = {t.astimezone(IST).hour for t in ts_list}
      night = sum(1 for t in ts_list if 0 <= t.astimezone(IST).hour < 5)
      if len(hours) >= 12 and night >= 20 and cv <= 0.25:
          alert("H1", host, domain, len(ts_list), statistics.median(gaps), cv)
  ```
- **Results on 16–22 Nov 2026:**
  - **Without allow-list:** **5 alerts** — `BGM-CTR-02` → `cdn-mirror-sync.example` (TRUE POSITIVE, 1,562 queries, median gap 297.1s, CV=0.091) plus **4 false alarms** on `BGM-NVR-01`, `GOA-NVR-01`, `KLP-NVR-01`, `PUN-NVR-01` → `camvault.example` (364 queries each, expected 30-min CCTV check-in).
  - **With allow-list:** **1 alert, 0 false alarms** — `BGM-CTR-02` → `cdn-mirror-sync.example`.
  - *(Note: `*-KSK-01` → `api.ghatpath.example` produces 0 alerts even without the allow-list because kiosks run 05:00–23:25 IST and have 0 overnight queries.)*

---

## Rule 2 — H2: Domain Generation Algorithm (DGA)

**Plain-word logic:** Group `NXDOMAIN` queries into 10-minute tumbling windows per device. Alert when a single device hits 10 or more *distinct* registered domains that do not exist within one 10-minute window, and those domain stems look random (high Shannon entropy).

- **Thresholds:**
  - Window size: **10 minutes** (tumbling, IST)
  - `distinct_nx_registered_domains >= 10` per `(hostname, 10-min window)`
  - `mean_shannon_entropy(domain_stem) >= 3.0` bits/char
- **Allow-list:** Registered domains in `network/known_services.csv` (notably filters out `gcl.internal`, preventing noise if a device ever emits multiple internal `NXDOMAIN`s).
- **Python logic:**
  ```python
  for (host, window_10m), domains in nxdomain_domains_by_host_window.items():
      domains = {d for d in domains if d not in KNOWN_SERVICES}
      if len(domains) >= 10:
          mean_ent = statistics.mean(shannon_entropy(d.split(".")[0]) for d in domains)
          if mean_ent >= 3.0:
              alert("H2", host, window_10m, len(domains), mean_ent)
  ```
- **Results on 16–22 Nov 2026:**
  - **Without allow-list:** **65 burst alerts (3 host-days), 0 false alarms** — all on **`HQ-LT-ACC07`** (`2026-11-19`: 25 bursts, `2026-11-20`: 27 bursts, `2026-11-21`: 13 bursts).
  - **With allow-list:** **65 burst alerts (3 host-days), 0 false alarms** — all on **`HQ-LT-ACC07`**.
  - *(Note: The 7 printers querying `wpad.gcl.internal` produce 0 alerts even without the allow-list because they query only **1** distinct domain per window, not ≥ 10.)*

---

## Rule 3 — H3: DNS Tunnelling / Exfiltration

**Plain-word logic:** Alert when a single device sends a high volume of unique, long, high-entropy `TXT` queries under the same non-allow-listed registered domain. Combining query count, uniqueness, length, and entropy separates true exfiltration from antivirus reputation lookups (`avshield.example`).

- **Thresholds:**
  - `txt_query_count >= 50` per `(hostname, domain)`
  - `unique_qnames >= 50`
  - `max_qname_length >= 60` characters
  - `mean_subdomain_shannon_entropy >= 3.5` bits/char (after stripping the registered domain and dots)
- **Allow-list:** Registered domains in `network/known_services.csv` (and verify that any approved vendor domain matching `TXT` patterns matches its expected length/pattern, e.g., `avshield.example` is strictly 53 chars).
- **Python logic:**
  ```python
  for (host, domain), records in txt_records_by_host_domain.items():
      if domain in KNOWN_SERVICES:
          continue
      uniq = {r["qname"] for r in records}
      max_len = max(len(r["qname"]) for r in records)
      if len(records) >= 50 and len(uniq) >= 50 and max_len >= 60:
          subs = [q[: -(len(domain) + 1)].replace(".", "") for q in uniq if q.endswith("." + domain)]
          mean_ent = statistics.mean(shannon_entropy(s) for s in subs)
          if mean_ent >= 3.5:
              alert("H3", host, domain, len(records), len(uniq), max_len, mean_ent)
  ```
- **Results on 16–22 Nov 2026:**
  - **Naive rule (`TXT >= 50` and `unique >= 50` only, no length/entropy/allow-list):** **67 alerts** — 1 true positive (`HQ-SRV-RPT01` → `cloudsync-backup.example`) and **66 false alarms** (every Windows PC querying `<32-hex>.rep.avshield.example`, max length 53 chars).
  - **Full rule (without allow-list):** **1 alert, 0 false alarms** — `HQ-SRV-RPT01` → `cloudsync-backup.example` (1,062 TXT queries, 1,040 unique, max length 151 chars, mean subdomain entropy 4.69).
  - **Full rule (with allow-list):** **1 alert, 0 false alarms** — `HQ-SRV-RPT01` → `cloudsync-backup.example`.

---

## Summary Table

| Rule | Alerts (No Allow-list / Naive) | Alerts (With Allow-list / Full) | Devices Triggered (Full) | False Alarms (Full) |
| --- | ---: | ---: | --- | ---: |
| **H1 (Beaconing)** | 5 | **1** | `BGM-CTR-02` | **0** |
| **H2 (DGA)** | 65 bursts (3 host-days) | **65 bursts (3 host-days)** | `HQ-LT-ACC07` | **0** |
| **H3 (DNS Tunnelling)** | 67 *(naive)* / 1 *(full)* | **1** | `HQ-SRV-RPT01` | **0** |
