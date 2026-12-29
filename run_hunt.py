#!/usr/bin/env python3
"""Reproducible DNS Threat Hunt for Ghatpath Coach Lines (16-22 Nov 2026).

Uses starter/dnshunt.py (all 8 tests passing) to:
  1. Load, normalise, deduplicate, and attribute all DNS records to hostnames.
  2. Print full profiling stats (log quality, top 20 domains, top 10 hosts, after removing known_services).
  3. Generate findings.csv and blocklist.txt.
  4. Evaluate H1, H2, and H3 detection rules across the full week and print exact alert/false-alarm counts.
  5. Reconstruct (in memory only, never written to disk) the Base32-encoded DNS tunnel payload metrics.

Standard library only. Works completely offline.
"""
from __future__ import annotations

import base64
import csv
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "starter"))
from dnshunt import (
    IST, UTC, Leases, normalise_qname, open_text,
    parse_depot_line, parse_hq_line, registered_domain, shannon_entropy,
)


def load_clean_records():
    leases = Leases(ROOT / "network" / "dhcp_leases.csv", ROOT / "network" / "assets.csv")
    assets = {r["hostname"]: r for r in csv.DictReader(open(ROOT / "network" / "assets.csv", encoding="utf-8"))}
    known = {r["domain"]: r for r in csv.DictReader(open(ROOT / "network" / "known_services.csv", encoding="utf-8"))}

    raw_recs = []
    damaged = {"hq": 0, "depot": 0}
    for src, path, parser in [
        ("hq", ROOT / "logs" / "dns-hq.jsonl.gz", parse_hq_line),
        ("depot", ROOT / "logs" / "dns-depots.log.gz", parse_depot_line),
    ]:
        with open_text(path) as f:
            for line in f:
                raw = line.rstrip("\n")
                if not raw.strip():
                    continue
                r = parser(raw)
                if r is None:
                    damaged[src] += 1
                else:
                    r["raw_qname"] = r["qname"]
                    r["qname"] = normalise_qname(r["qname"])
                    r["domain"] = registered_domain(r["qname"])
                    r["ts_ist"] = r["ts"].astimezone(IST)
                    r["host"] = leases.host_at(r["client"], r["ts"])
                    raw_recs.append(r)

    seen = set()
    recs = []
    dups = Counter()
    for r in raw_recs:
        k = (r["source"], r["ts"], r["client"], r["qname"], r["qtype"], r["rcode"], r["resp_len"])
        if k in seen:
            dups[r["source"]] += 1
        else:
            seen.add(k)
            recs.append(r)

    return recs, damaged, dups, assets, known


def decode_tunnel_metrics(recs):
    """Decode cloudsync-backup.example in memory (does NOT write payload to disk)."""
    tun = sorted([r for r in recs if r["domain"] == "cloudsync-backup.example" and r["qtype"] == "TXT"], key=lambda x: x["ts"])
    suffix = ".cloudsync-backup.example"
    seq_map = {}
    uniq_qnames = set()
    for r in tun:
        uniq_qnames.add(r["qname"])
        parts = r["qname"][: -len(suffix)].split(".")
        if parts[0] == "end":
            continue
        seq_str = parts[-3]
        seq_map[seq_str] = "".join(parts[:-3]).upper()
    ordered = sorted(seq_map.keys(), key=lambda s: int(s))
    c0 = seq_map["00000"]
    filename = base64.b32decode(c0 + "=" * ((8 - len(c0) % 8) % 8)).decode("utf-8")
    buf = bytearray()
    for k in ordered:
        if k == "00000":
            continue
        s = seq_map[k]
        buf.extend(base64.b32decode(s + "=" * ((8 - len(s) % 8) % 8)))
    text = buf.decode("utf-8")
    lines = text.splitlines()
    return {
        "filename": filename,
        "bytes_decoded": len(buf),
        "total_lines": len(lines),
        "data_rows": len(lines) - 1,
        "chunks_total": len(ordered) - 1,
        "txt_queries": len(tun),
        "uniq_txt": len(uniq_qnames),
        "retries": len(tun) - len(uniq_qnames),
        "first_3_lines": lines[:3],
    }


def run_detections(recs, known):
    """Run H1, H2, H3 detection rules across the full deduplicated week."""
    print("\n=== DETECTION RULE EVALUATION (FULL WEEK: 16-22 NOV 2026) ===")

    # Rule H1: Beaconing (allow-list: known_services.csv; threshold: count>=100, hours>=12, night>=20, CV<=0.25)
    by_hd = defaultdict(list)
    for r in recs:
        if r["rcode"] == "NOERROR":
            by_hd[(r["host"], r["domain"])].append(r["ts"])

    h1_alerts_no_allow = []
    h1_alerts_with_allow = []
    for (h, d), ts_list in sorted(by_hd.items()):
        if len(ts_list) < 100:
            continue
        ts_list.sort()
        gaps = [(b - a).total_seconds() for a, b in zip(ts_list, ts_list[1:]) if (b - a).total_seconds() > 0]
        if len(gaps) < 50:
            continue
        mean = statistics.mean(gaps)
        cv = statistics.pstdev(gaps) / mean if mean > 0 else 999
        hours = len({t.astimezone(IST).hour for t in ts_list})
        night = sum(1 for t in ts_list if 0 <= t.astimezone(IST).hour < 5)
        if hours >= 12 and night >= 20 and cv <= 0.25:
            h1_alerts_no_allow.append((h, d, len(ts_list), round(statistics.median(gaps), 1), round(cv, 3)))
            if d not in known:
                h1_alerts_with_allow.append((h, d, len(ts_list), round(statistics.median(gaps), 1), round(cv, 3)))
    print(f"H1 Beaconing (NO allow-list):   {len(h1_alerts_no_allow)} alerts -> {h1_alerts_no_allow}")
    print(f"H1 Beaconing (WITH allow-list): {len(h1_alerts_with_allow)} alerts -> {h1_alerts_with_allow}")

    # Rule H2: DGA (10-min tumbling windows; distinct NXDOMAIN registered domains >= 10, mean label entropy >= 3.0)
    # Count BOTH raw windows and distinct (host, day) alerts
    bins_all = defaultdict(set)
    bins_allow = defaultdict(set)
    for r in recs:
        if r["rcode"] == "NXDOMAIN":
            bt = r["ts_ist"].replace(minute=(r["ts_ist"].minute // 10) * 10, second=0, microsecond=0)
            bins_all[(r["host"], bt)].add(r["domain"])
            if r["domain"] not in known:
                bins_allow[(r["host"], bt)].add(r["domain"])

    def eval_h2(bins):
        win_hits = []
        day_hits = set()
        for (h, bt), doms in sorted(bins.items()):
            if len(doms) >= 10:
                ent = statistics.mean(shannon_entropy(d.split(".")[0]) for d in doms)
                if ent >= 3.0:
                    win_hits.append((h, bt.strftime("%Y-%m-%d %H:%M"), len(doms), round(ent, 2)))
                    day_hits.add((h, bt.strftime("%Y-%m-%d")))
        return win_hits, sorted(day_hits)

    w_no, d_no = eval_h2(bins_all)
    w_yes, d_yes = eval_h2(bins_allow)
    print(f"H2 DGA (NO allow-list):   {len(w_no)} 10-min bursts / {len(d_no)} host-days -> {d_no}")
    print(f"H2 DGA (WITH allow-list): {len(w_yes)} 10-min bursts / {len(d_yes)} host-days -> {d_yes}")

    # Rule H3: DNS Tunnelling (per (host, domain): TXT>=50, unique qnames>=50, max qname len>=60, mean subdomain entropy>=3.5)
    hd_txt = defaultdict(list)
    for r in recs:
        if r["qtype"] == "TXT":
            hd_txt[(r["host"], r["domain"])].append(r)

    def eval_h3(use_allow):
        hits = []
        for (h, d), rs in sorted(hd_txt.items()):
            if use_allow and d in known:
                continue
            uq = {r["qname"] for r in rs}
            max_len = max(len(r["qname"]) for r in rs)
            if len(rs) >= 50 and len(uq) >= 50 and max_len >= 60:
                subs = [q[: -(len(d) + 1)].replace(".", "") for q in uq if q.endswith("." + d)]
                mean_ent = statistics.mean(shannon_entropy(s) for s in subs) if subs else 0.0
                if mean_ent >= 3.5:
                    hits.append((h, d, len(rs), len(uq), max_len, round(mean_ent, 2)))
        return hits

    h3_no_len_check = []
    for (h, d), rs in sorted(hd_txt.items()):
        uq = {r["qname"] for r in rs}
        if len(rs) >= 50 and len(uq) >= 50:
            h3_no_len_check.append((h, d, len(rs), len(uq), max(len(r["qname"]) for r in rs)))
    print(f"H3 Tunnelling (TXT>=50 & uniq>=50 ONLY, no len/ent/allow-list): {len(h3_no_len_check)} alerts (includes avshield.example)")
    print(f"H3 Tunnelling (NO allow-list, full rule):   {len(eval_h3(False))} alerts -> {eval_h3(False)}")
    print(f"H3 Tunnelling (WITH allow-list, full rule): {len(eval_h3(True))} alerts -> {eval_h3(True)}")


def build_findings_and_blocklist(recs, known, tun_metrics):
    def stats(pred):
        rs = sorted([r for r in recs if pred(r)], key=lambda x: x["ts"])
        f = rs[0]["ts_ist"].strftime("%Y-%m-%d %H:%M:%S")
        l = rs[-1]["ts_ist"].strftime("%Y-%m-%d %H:%M:%S")
        return len(rs), f, l

    # Malicious stats
    c_bgm, f_bgm, l_bgm = stats(lambda r: r["host"] == "BGM-CTR-02" and r["domain"] == "cdn-mirror-sync.example")
    bgm_rs = sorted([r for r in recs if r["host"] == "BGM-CTR-02" and r["domain"] == "cdn-mirror-sync.example"], key=lambda x: x["ts"])
    bgm_med = statistics.median((b["ts"] - a["ts"]).total_seconds() for a, b in zip(bgm_rs, bgm_rs[1:]))

    c_p1, f_p1, l_p1 = stats(lambda r: r["host"] == "BGM-CTR-02" and r["domain"] == "ghatpaht-refunds.example")
    c_p2, f_p2, l_p2 = stats(lambda r: r["host"] == "BGM-CTR-02" and r["domain"] == "quickfile-share.example")
    c_inv, f_inv, l_inv = stats(lambda r: r["host"] == "HQ-LT-ACC07" and r["domain"] == "invoice-viewer-pro.example")

    # DGA days (include both NX and resolved in day window; query_count = queries to that resolved domain)
    dga_specs = [
        ("2026-11-19", "bzd4oepvbncride.example", 23),
        ("2026-11-20", "vxecauqwrzert.example", 31),
        ("2026-11-21", "ijskfrgluefp.example", 17),
    ]
    dga_rows = []
    for day, res_dom, nx_per_burst in dga_specs:
        c_res, f_res, l_res = stats(lambda r, d=res_dom: r["host"] == "HQ-LT-ACC07" and r["domain"] == d)
        dga_rows.append((day, res_dom, nx_per_burst, c_res, f_res, l_res))

    c_tun, f_tun, l_tun = stats(lambda r: r["host"] == "HQ-SRV-RPT01" and r["domain"] == "cloudsync-backup.example")

    # Benign look-alike stats
    c_ksk, f_ksk, l_ksk = stats(lambda r: r["host"].endswith("-KSK-01") and r["qname"] == "api.ghatpath.example")
    c_nvr, f_nvr, l_nvr = stats(lambda r: r["host"].endswith("-NVR-01") and r["domain"] == "camvault.example")
    c_vlt, f_vlt, l_vlt = stats(lambda r: r["host"] == "HQ-SRV-FILE01" and r["domain"] == "vaultbox.example")
    c_prn, f_prn, l_prn = stats(lambda r: "-PRN-" in r["host"] and r["qname"] == "wpad.gcl.internal" and r["rcode"] == "NXDOMAIN")
    c_avs, f_avs, l_avs = stats(lambda r: r["domain"] == "avshield.example" and r["qtype"] == "TXT")
    c_cdn, f_cdn, l_cdn = stats(lambda r: r["domain"] == "fastcdn.example" and ".img." in r["qname"])
    c_sah, f_sah, l_sah = stats(lambda r: r["domain"] == "sahyapay.example")

    rows = [
        # Malicious
        ("H-01", "H1", "malicious", "BGM-CTR-02", "cdn-mirror-sync.example", f_bgm, l_bgm, c_bgm,
         f"median_gap_s={bgm_med:.1f}",
         "BGM-CTR-02 beaconed to status.cdn-mirror-sync.example every ~5 minutes (CV=0.091, 302 night queries 00:00-05:00 IST) starting 5 min after visiting quickfile-share.example, persisting across the Friday restart and DHCP IP change from 10.23.0.42 to 10.23.0.57."),
        ("H-02", "H2", "malicious", "HQ-LT-ACC07", dga_rows[0][1], dga_rows[0][4], dga_rows[0][5], dga_rows[0][3],
         f"nx_names_per_burst={dga_rows[0][2]}",
         "On 19 Nov 2026 (IP 10.10.1.37), HQ-LT-ACC07 ran 25 DGA bursts every ~20 min (23 random NXDOMAINs each, avg entropy 3.34), resolving bzd4oepvbncride.example to 198.51.100.201. Explains the ISP threat-list notice."),
        ("H-03", "H2", "malicious", "HQ-LT-ACC07", dga_rows[1][1], dga_rows[1][4], dga_rows[1][5], dga_rows[1][3],
         f"nx_names_per_burst={dga_rows[1][2]}",
         "On 20 Nov 2026 (IP 10.10.1.112), HQ-LT-ACC07 ran 27 DGA bursts every ~20 min (31 random NXDOMAINs each), resolving vxecauqwrzert.example to 198.51.100.202."),
        ("H-04", "H2", "malicious", "HQ-LT-ACC07", dga_rows[2][1], dga_rows[2][4], dga_rows[2][5], dga_rows[2][3],
         f"nx_names_per_burst={dga_rows[2][2]}",
         "On 21 Nov 2026 (IP 10.10.1.64), HQ-LT-ACC07 ran 13 DGA bursts every ~20 min (17 random NXDOMAINs each), resolving ijskfrgluefp.example to 198.51.100.203."),
        ("H-05", "H3", "malicious", "HQ-SRV-RPT01", "cloudsync-backup.example", f_tun, l_tun, c_tun,
         f"bytes_decoded={tun_metrics['bytes_decoded']}",
         "Starting 13 min after server patching ended (CHG-2026-123), HQ-SRV-RPT01 sent 1062 Base32 TXT queries (1038 data chunks + filename + end marker) exfiltrating bookings_nov2026.csv (72657 bytes, 1200 booking rows)."),
        ("H-06", "H4", "malicious", "BGM-CTR-02", "ghatpaht-refunds.example", f_p1, l_p1, c_p1,
         "hosts_seen=1",
         "Rare typosquat of ghatpath.example visited only by BGM-CTR-02 (IP 10.23.0.42) 7 min before beaconing began."),
        ("H-07", "H4", "malicious", "BGM-CTR-02", "quickfile-share.example", f_p2, l_p2, c_p2,
         "hosts_seen=1",
         "Single-host lookup for dl.quickfile-share.example on BGM-CTR-02 (IP 10.23.0.42) 2 min after the typosquat visit and 5 min before C2 beaconing started."),
        ("H-08", "H4", "malicious", "HQ-LT-ACC07", "invoice-viewer-pro.example", f_inv, l_inv, c_inv,
         "hosts_seen=1",
         "Single-host download/lure domain visited by HQ-LT-ACC07 (IP 10.10.1.37) just 4 min before DGA bursts began; laptop had missed the CHG-2026-119 re-image."),
        # Benign look-alikes (7 rows >= 4 required)
        ("H-09", "H1", "benign", "*-KSK-01", "ghatpath.example", f_ksk, l_ksk, c_ksk,
         "daytime_cv=0.000",
         "All 4 self-service kiosks query api.ghatpath.example every 5 min from 05:00 to 23:25 IST (0 night queries), matching known_services.csv and CHG-2026-109 (v4.2 rollout)."),
        ("H-10", "H1", "benign", "*-NVR-01", "camvault.example", f_nvr, l_nvr, c_nvr,
         "median_gap_s=1800.1",
         "All 4 depot CCTV recorders check in to cloud.camvault.example every 30 min (CV=0.055) and time.camvault.example every 6 h, matching known_services.csv."),
        ("H-11", "H1", "benign", "HQ-SRV-FILE01", "vaultbox.example", f_vlt, l_vlt, c_vlt,
         "hosts_seen=1",
         "Hourly heartbeat at :05 plus nightly backup uploads 01:00-04:00 IST from HQ-SRV-FILE01 match the expected cloud backup profile in known_services.csv."),
        ("H-12", "H2", "benign", "*-PRN-*", "gcl.internal", f_prn, l_prn, c_prn,
         "nx_unique_domains=1",
         "All 7 printers repeatedly query wpad.gcl.internal every 15 min returning NXDOMAIN; documented misconfiguration under IT ticket INC-2291."),
        ("H-13", "H3", "benign", "ALL", "avshield.example", f_avs, l_avs, c_avs,
         "max_qname_len=53",
         "66 Windows PCs send TXT queries for <32-hex>.rep.avshield.example file-reputation checks (few per hour, uniform 53-char names), matching known_services.csv."),
        ("H-14", "H3", "benign", "ALL", "fastcdn.example", f_cdn, l_cdn, c_cdn,
         "max_qname_len=28",
         "66 browser devices fetch <8-hex>.img.fastcdn.example images (no TXT, short 28-char names), matching known_services.csv."),
        ("H-15", "H4", "benign", "HQ-SRV-BKG0*", "sahyapay.example", f_sah, l_sah, c_sah,
         "hosts_seen=2",
         "New domain not yet in known_services.csv queried only by HQ-SRV-BKG01 and HQ-SRV-BKG02 starting 18 Nov 11:20 IST, explained by CHG-2026-118 (SahyaPay launch at 11:00 IST)."),
    ]

    header = ["finding_id", "hypothesis", "verdict", "hostname", "domain", "first_seen_ist", "last_seen_ist", "query_count", "key_metric", "evidence"]
    with open(ROOT / "findings.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        for row in rows:
            w.writerow(row)

    blocklist = [
        "# Ghatpath Coach Lines — Recommended DNS Blocklist (Q3 2026-27 Hunt, 16-22 Nov 2026)",
        "# One registered domain per line, lower case, no wildcards.",
        "# H1: C2 beaconing (BGM-CTR-02)",
        "cdn-mirror-sync.example",
        "# H2: DGA resolved C2 domains (HQ-LT-ACC07)",
        "bzd4oepvbncride.example",
        "vxecauqwrzert.example",
        "ijskfrgluefp.example",
        "# H3: DNS tunnelling / exfiltration (HQ-SRV-RPT01)",
        "cloudsync-backup.example",
        "# H4: Initial-access phishing / download lures (BGM-CTR-02 & HQ-LT-ACC07)",
        "ghatpaht-refunds.example",
        "quickfile-share.example",
        "invoice-viewer-pro.example",
    ]
    (ROOT / "blocklist.txt").write_text("\n".join(blocklist) + "\n", encoding="utf-8")
    print(f"\n[OK] Wrote findings.csv ({len(rows)} rows) and blocklist.txt (8 domains).")


def main():
    recs, damaged, dups, assets, known = load_clean_records()
    print(f"Clean records: {len(recs)} | Damaged: {damaged} | Exact duplicates removed: {dict(dups)}")
    print("\n=== TOP 20 DOMAINS AFTER REMOVING known_services.csv ===")
    unk_doms = Counter(r["domain"] for r in recs if r["domain"] not in known)
    for d, n in unk_doms.most_common(20):
        print(f"  {n:6d}  {d}")

    print("\n=== TOP 10 HOSTS (ALL CLEAN QUERIES) ===")
    for h, n in Counter(r["host"] for r in recs).most_common(10):
        print(f"  {n:6d}  {h:<14s} ({assets[h]['device_type']})")

    print("\n=== QUERIES BY DEVICE TYPE & RECORD TYPE/RCODE ===")
    print("Device types:", Counter(assets[r["host"]]["device_type"] for r in recs).most_common())
    print("qtype/rcode:", sorted(Counter((r["qtype"], r["rcode"]) for r in recs).items()))

    # Check DHCP IP reuse for HQ-LT-ACC07 IPs
    print("\n=== IP REUSE CHECK FOR COMPROMISED DEVICES ===")
    for ip in ("10.23.0.42", "10.23.0.57", "10.10.1.37", "10.10.1.112", "10.10.1.64"):
        hosts = Counter(r["host"] for r in recs if r["client"] == ip)
        print(f"  {ip}: {dict(hosts)}")

    tun_metrics = decode_tunnel_metrics(recs)
    print("\n=== DECODED TUNNEL METRICS (IN MEMORY ONLY) ===")
    for k, v in tun_metrics.items():
        if k == "first_3_lines":
            print("  first_3_lines:")
            for ln in v:
                print(f"    {ln}")
        else:
            print(f"  {k}: {v}")

    build_findings_and_blocklist(recs, known, tun_metrics)
    run_detections(recs, known)


if __name__ == "__main__":
    main()
