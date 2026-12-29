# Task 3: Threat Hunt in DNS Logs

**Prepared by:** Harshdeep Kour Raina · **Company:** Ghatpath Coach Lines Pvt Ltd (fictional) · **Hunt Window:** Monday 16 Nov 2026 00:00 IST – Sunday 22 Nov 2026 23:59 IST

---

## 1. Overview & First Look (Steps 1–2)

DNS logs record every time a device asks a resolver to translate a domain name into an IP address—so even without endpoint security tools, malware still reveals itself through DNS queries (beaconing, random DGA lookups, DNS tunnelling, or rare initial-access lures).

**One-line summary from `starter/first_look.py`:** Across 16–22 Nov 2026, the two logs hold **120,662 valid queries** (`82,834` HQ + `37,828` depots, plus `5` damaged lines) peaking during office hours (10:00–17:00 IST), with `ghatpath.example` and `gcl.internal` dominating traffic. After removing **57 exact duplicate lines** from `dns-depots.log.gz` (all on 19 Nov 11:00–11:09 IST), **120,605 clean records** remained—all **100% mapped** to hostnames via `network/assets.csv` and `network/dhcp_leases.csv`.

---

## 2. Top 20 Domains & Top 10 Devices (Steps 3–4)

### Top 20 Domains *After* Removing `network/known_services.csv`

| # | Unknown Domain | Queries | Notes |
| ---: | --- | ---: | --- |
| 1 | `jobsbatmya360.example` | 4,232 | General staff browsing (66 hosts) |
| 2 | `gaonportal.example` | 2,000 | General staff browsing (66 hosts) |
| 3 | **`cdn-mirror-sync.example`** | **1,562** | **Suspicious — only `BGM-CTR-02` (H1 beacon!)** |
| 4 | `hoteltools.example` | 1,351 | General staff browsing (66 hosts) |
| 5 | **`cloudsync-backup.example`** | **1,063** | **Suspicious — only `HQ-SRV-RPT01` (H3 DNS tunnel!)** |
| 6 | `lodgestore.example` | 991 | General staff browsing (65 hosts) |
| 7 | `rasoi-club.example` | 782 | General staff browsing (66 hosts) |
| 8 | `sahyapay.example` | 744 | Benign — new payment partner (`CHG-2026-118`) |
| 9 | `yogakatta.example` | 661 | General staff browsing (66 hosts) |
| 10 | `tax-world.example` | 535 | General staff browsing (65 hosts) |
| 11 | `print-duniya.example` | 490 | General staff browsing (65 hosts) |
| 12 | `pravasinfo.example` | 403 | General staff browsing (63 hosts) |
| 13 | `metrohub.example` | 388 | General staff browsing (64 hosts) |
| 14 | `dieselduniya.example` | 328 | General staff browsing (63 hosts) |
| 15 | `pravas-today.example` | 320 | General staff browsing (61 hosts) |
| 16 | `bankkattamh.example` | 311 | General staff browsing (64 hosts) |
| 17 | `recipeduniya.example` | 251 | General staff browsing (58 hosts) |
| 18 | `jobs-bazar.example` | 243 | General staff browsing (56 hosts) |
| 19 | `phone-net.example` | 231 | General staff browsing (60 hosts) |
| 20 | `fitnessguide.example` | 215 | General staff browsing (54 hosts) |

### Top 10 Most Active Devices (Clean, Mapped to Hostname)

| # | Hostname | Device Type | Queries | Notes |
| ---: | --- | --- | ---: | --- |
| 1 | **`BGM-CTR-02`** | Ticket counter PC | **3,123** | **#1 due to 1,562 beacon queries!** |
| 2 | **`HQ-LT-ACC07`** | Staff laptop | **2,812** | **#2 due to 1,698 DGA queries!** |
| 3 | `HQ-CC-11` | Call centre PC | 2,121 | Normal call-centre browsing |
| 4 | `HQ-SRV-BKG01` | Server | 2,118 | Normal booking server traffic |
| 5 | `HQ-SRV-BKG02` | Server | 2,108 | Normal booking server traffic |
| 6 | `HQ-CC-20` | Call centre PC | 2,060 | Normal call-centre browsing |
| 7 | `HQ-CC-17` | Call centre PC | 2,035 | Normal call-centre browsing |
| 8 | `HQ-CC-13` | Call centre PC | 2,021 | Normal call-centre browsing |
| 9 | `HQ-CC-08` | Call centre PC | 1,995 | Normal call-centre browsing |
| 10 | `HQ-CC-02` | Call centre PC | 1,994 | Normal call-centre browsing |

---

## 3. Finding Summary (Step 6 — 7 Sentences)

Between **17 November 2026 at 14:25:07 IST** and **22 November 2026 at 23:59:12 IST**, the Belagavi depot counter PC **`BGM-CTR-02`** (DHCP IP `10.23.0.42`, then `10.23.0.57` after Friday's restart) sent **1,562 `A` queries** to **`status.cdn-mirror-sync.example`**, a domain not in `network/known_services.csv` and never contacted by any other device. Just before beaconing began, the same PC visited the typosquat look-alike **`ghatpaht-refunds.example`** (`14:18:52 IST`) and the download site **`dl.quickfile-share.example`** (`14:20:31 IST`). This behaviour is highly suspicious because the queries arrive like clockwork every **~5 minutes** (median gap `297.1 s`, CV `0.091`) across all **24 hours of the day**, including **302 overnight queries** between 00:00 and 05:00 IST when a ticket counter PC should be idle, and they persisted right through the Friday morning restart (`CHG-2026-121`). This matches **H1 (C2 malware beaconing)** and explains why depot staff reported the PC as "very slow since Tuesday" (`INC-2307`). Note that after `BGM-CTR-02` switched to `10.23.0.57`, its old IP `10.23.0.42` was later leased to `BGM-OFF-01`, so lease history (`dhcp_leases.csv`) was essential to avoid blaming the wrong PC. Next, IT should **isolate `BGM-CTR-02` from the network immediately**, preserve disk/memory evidence before re-imaging, block `cdn-mirror-sync.example`, `ghatpaht-refunds.example`, and `quickfile-share.example` at both resolvers, and check for lateral movement across the Belagavi depot subnet. *(In the full hunt below, we also confirmed DGA malware on **`HQ-LT-ACC07`** and Base32 DNS data exfiltration of `bookings_nov2026.csv` — 72,657 bytes, 1,200 rows — from **`HQ-SRV-RPT01`** to **`cloudsync-backup.example`**.)*

---

## 4. Full Threat Hunt Deliverables

| File | Description |
| --- | --- |
| [`findings.csv`](findings.csv) | 15 findings (`H-01`–`H-15`): 8 malicious across H1–H4 + 7 benign look-alikes. |
| [`blocklist.txt`](blocklist.txt) | 8 malicious registered domains recommended for blocking (0 company/vendor domains). |
| [`detections.md`](detections.md) | Daily detection rules for H1, H2, and H3 with exact alert & false-alarm counts on this week's logs. |
| [`HUNT-REPORT.md`](HUNT-REPORT.md) | Complete report: H1–H4 evidence, IST timelines, exfiltrated data summary, benign look-alikes, log issues, and recommendations. |
| [`starter/dnshunt.py`](starter/dnshunt.py) | Completed helper module (`parse_depot_line`, `normalise_qname`, `Leases.host_at`) — all 8 unit tests passing. |
| [`run_hunt.py`](run_hunt.py) | Offline script (standard library only) that reproduces every metric, `findings.csv`, `blocklist.txt`, and detection evaluation. |

*(Original kit instructions preserved in [`KIT-README.md`](KIT-README.md).)*

---

## 5. How to Repeat This Hunt

```powershell
python starter/test_dnshunt.py -v
python run_hunt.py
python tools/check_hunt.py findings.csv blocklist.txt
```

### Output of `python starter/test_dnshunt.py -v`

```text
test_entropy (__main__.TestComplete.test_entropy) ... ok
test_parse_hq_damaged (__main__.TestComplete.test_parse_hq_damaged) ... ok
test_parse_hq_ok (__main__.TestComplete.test_parse_hq_ok) ... ok
test_registered_domain (__main__.TestComplete.test_registered_domain) ... ok
test_host_at (__main__.TestYours.test_host_at) ... ok
test_normalise (__main__.TestYours.test_normalise) ... ok
test_parse_depot_damaged (__main__.TestYours.test_parse_depot_damaged) ... ok
test_parse_depot_ok (__main__.TestYours.test_parse_depot_ok) ... ok

----------------------------------------------------------------------
Ran 8 tests in 0.026s

OK
```

### Output of `python tools/check_hunt.py findings.csv blocklist.txt`

```text
PASS  findings.csv header is exactly: finding_id,hypothesis,verdict,hostname,domain,first_seen_ist,last_seen_ist,query_count,key_metric,evidence
PASS  every row has 10 columns
PASS  finding_id values look like H-01 and are unique
PASS  hypothesis is H1, H2, H3 or H4
PASS  every hypothesis has at least one row
PASS  verdict is malicious, benign or needs_follow_up
PASS  at least four benign rows (you have 7)
PASS  every hostname is in assets.csv (or a pattern/ALL that matches one)
PASS  domain is a registered domain such as fastcdn.example
PASS  first/last seen are YYYY-MM-DD HH:MM:SS, inside the hunt window, first <= last
PASS  query_count is a whole number above 0
PASS  key_metric looks like name=value
PASS  every row has evidence (20+ characters)
PASS  blocklist.txt has domains (8)
PASS  blocklist lines are lower-case registered domains ending in .example, no wildcards
PASS  blocklist has no duplicates
PASS  blocklist does not block a company or known-vendor domain
PASS  every blocked domain appears in the logs

18 PASS, 0 FAIL
```
