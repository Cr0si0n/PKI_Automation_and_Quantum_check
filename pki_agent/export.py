"""Write the prioritized PKI readiness workbook (.xlsx).

Sheets: Summary (live COUNTIFS over Priorities), Priorities (every endpoint),
Quick wins, Long term, Method (the rules).
"""
from collections import Counter

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.table import Table, TableStyleInfo

from . import analysis as A
from . import priority as P
from .playbook import PLAYBOOK, steps_text

COLS = [  # (header, key, width)
    ("Risk level", "risk_level", 12), ("Horizon", "horizon", 12),
    ("Asset", "asset", 30), ("Port", "port", 7),
    ("Why", "why", 38), ("Recommended action", "recommended_action", 60),
    ("PQC readiness", "pqc_readiness", 34), ("CA type", "ca_type", 14),
    ("Issuer", "issuer", 26), ("Cert CN", "subject_cn", 28), ("Key", "key", 12),
    ("Sig hash", "sig_hash", 9), ("TLS versions", "tls_versions", 22),
    ("OpenSSL", "openssl", 10), ("Automation", "automation", 24),
    ("Expires", "not_after", 11), ("Days left", "days_left", 9),
    ("Last seen", "last_seen", 11), ("Days since seen", "days_since_seen", 9),
    ("IP", "ip", 15), ("Bucket", "bucket", 20),
]
RISK_FILL = {P.P1: "F4C7C3", P.P2: "FCE8B2", P.P3: "FFF7CC", P.P4: "D9EAD3"}
HZ_FILL = {P.QUICK: "D9EAD3", P.LONG: "D0E0F5", P.VERIFY: "EEEEEE"}
HDR_FILL = PatternFill("solid", fgColor="F3F3F3")
BOLD = Font(bold=True)


def _cell(v):
    if isinstance(v, list):
        return "; ".join(map(str, v))
    return v


def _rows(endpoints):
    return sorted(endpoints, key=lambda e: (e["priority_rank"],
                                            {P.QUICK: 0, P.LONG: 1, P.VERIFY: 2}[e["horizon"]],
                                            e["days_left"], e["asset"] or ""))


def _table_sheet(wb, name, rows, first=False):
    ws = wb.active if first else wb.create_sheet(name)
    ws.title = name
    ws.append([h for h, _, _ in COLS])
    for e in rows:
        ws.append([_cell(e.get(k)) for _, k, _ in COLS])
    for i, (_, _, w) in enumerate(COLS, 1):
        ws.column_dimensions[get_column_letter(i)].width = w
    for c in ws[1]:
        c.fill = HDR_FILL
        c.font = BOLD
    for r in range(2, len(rows) + 2):
        lv, hz = ws.cell(r, 1), ws.cell(r, 2)
        if lv.value in RISK_FILL:
            lv.fill = PatternFill("solid", fgColor=RISK_FILL[lv.value])
        if hz.value in HZ_FILL:
            hz.fill = PatternFill("solid", fgColor=HZ_FILL[hz.value])
        for c in (5, 6):
            ws.cell(r, c).alignment = Alignment(wrap_text=True, vertical="top")
    ws.freeze_panes = "C2"
    if rows:
        ref = f"A1:{get_column_letter(len(COLS))}{len(rows) + 1}"
        t = Table(displayName=name.replace(" ", "_"), ref=ref)
        t.tableStyleInfo = TableStyleInfo(name="TableStyleLight1", showRowStripes=False)
        ws.add_table(t)
    return ws


def _plan_sheet(wb, quick):
    """One row per quick-win action: live counts, steps, verification, effort."""
    ws = wb.create_sheet("Quick-win plan")
    n = len(quick) + 1
    act = f"'Quick wins'!$F$2:$F${n}"
    lvl = f"'Quick wins'!$A$2:$A${n}"
    ws.append(["Quick-win plan: what to fix and how"])
    ws["A1"].font = Font(bold=True, size=14)
    ws.append(["Counts are live from the Quick wins tab. One endpoint can need several fixes. "
               "To see the endpoints for a row, filter Quick wins by Recommended action "
               "containing the phrase in the last column."])
    ws.append([])
    hdr = ["#", "Quick win", "Endpoints", "P1", "P2", "Why it matters", "How to do it",
           "How to verify", "Effort and watch-outs", "Filter phrase"]
    ws.append(hdr)
    for c in ws[4]:
        c.fill = HDR_FILL
        c.font = BOLD
    for i, item in enumerate(PLAYBOOK, 1):
        cnt = "+".join(f'COUNTIF({act},"*{m}*")' for m in item["match"])
        p1 = "+".join(f'COUNTIFS({act},"*{m}*",{lvl},"{P.P1}")' for m in item["match"])
        p2 = "+".join(f'COUNTIFS({act},"*{m}*",{lvl},"{P.P2}")' for m in item["match"])
        ws.append([i, item["title"], f"={cnt}", f"={p1}", f"={p2}", item["why"],
                   steps_text(item), item["verify"], item["effort"], " / ".join(item["match"])])
    r = ws.max_row
    for row in ws.iter_rows(min_row=5, max_row=r):
        for c in row:
            c.alignment = Alignment(wrap_text=True, vertical="top")
    for col, w in zip("ABCDEFGHIJ", (4, 34, 10, 6, 6, 36, 80, 50, 32, 26)):
        ws.column_dimensions[col].width = w
    ws.freeze_panes = "C5"
    t = Table(displayName="Quick_win_plan", ref=f"A4:J{r}")
    t.tableStyleInfo = TableStyleInfo(name="TableStyleLight1", showRowStripes=False)
    ws.add_table(t)
    ws.append([])
    ws.append(["", "Also on many quick-win rows: 'Plan OpenSSL 3.5+ upgrade for PQC'. That is a "
               "planning item for the Long term roadmap, not a quick fix."])
    return ws


INFRA_COLS = [("Severity", "severity", 9), ("Platform", "platform", 18),
              ("Component", "component", 34), ("Automation", "automation", 30),
              ("What to change for automation", "automation_detail", 60),
              ("Quantum-safe status", "pqc", 28), ("Quantum-safe detail", "pqc_detail", 60),
              ("Hostnames", "hostnames", 28), ("Tenable endpoints", "tenable", 30),
              ("File", "file", 34), ("Line", "line", 6)]
SEV_FILL = {"critical": "F4C7C3", "high": "FCE8B2", "medium": "FFF7CC", "low": "D9EAD3"}


def _infra_sheet(wb, findings, links):
    ws = wb.create_sheet("Infra code")
    linked = {}
    for f, e in links:
        linked.setdefault(id(f), set()).add(f"{e['asset']}:{e['port']}")
    ws.append([h for h, _, _ in INFRA_COLS])
    for f in findings:
        r = f.row()
        r["tenable"] = ", ".join(sorted(linked.get(id(f), [])))
        ws.append([r.get(k) for _, k, _ in INFRA_COLS])
    for i, (_, _, w) in enumerate(INFRA_COLS, 1):
        ws.column_dimensions[get_column_letter(i)].width = w
    for c in ws[1]:
        c.fill = HDR_FILL
        c.font = BOLD
    for r in range(2, len(findings) + 2):
        sv = ws.cell(r, 1)
        if sv.value in SEV_FILL:
            sv.fill = PatternFill("solid", fgColor=SEV_FILL[sv.value])
        for c in (5, 7):
            ws.cell(r, c).alignment = Alignment(wrap_text=True, vertical="top")
    ws.freeze_panes = "D2"
    if findings:
        t = Table(displayName="Infra_code", ref=f"A1:{get_column_letter(len(INFRA_COLS))}{len(findings) + 1}")
        t.tableStyleInfo = TableStyleInfo(name="TableStyleLight1", showRowStripes=False)
        ws.add_table(t)
    return ws


def write(endpoints, meta, path, infra=None):
    P.apply(endpoints)
    rows = _rows(endpoints)
    wb = Workbook()
    ws = wb.active
    ws.title = "Summary"
    levels = [P.P1, P.P2, P.P3, P.P4]
    hzs = [P.QUICK, P.LONG, P.VERIFY]
    n = len(rows) + 1
    rng = lambda col: f"Priorities!${col}$2:${col}${n}"

    out = [["PKI readiness: prioritized remediation"],
           [f"Source: Tenable One test tenant, {meta['generated_at'][:10]}. "
            f"{len(rows)} certificate endpoints (asset + port). Test data, not production."],
           [],
           ["Risk level by horizon"] , ["Risk level"] + hzs + ["Total"]]
    top = len(out) + 1
    for i, lv in enumerate(levels):
        r = top + i
        out.append([lv] + [f'=COUNTIFS({rng("A")},$A{r},{rng("B")},{get_column_letter(j + 2)}${top - 1})'
                           for j in range(len(hzs))] + [f"=SUM(B{r}:D{r})"])
    tr = top + len(levels)
    out.append(["Total"] + [f"=SUM({c}{top}:{c}{tr - 1})" for c in "BCDE"])
    out += [[], ["PQC readiness"], ["Status", "Endpoints"]]
    for k, _ in Counter(e["pqc_readiness"] for e in rows).most_common():
        r = len(out) + 1
        out.append([k, f'=COUNTIF({rng("G")},A{r})'])
    out += [[], ["Certificate source"], ["CA type", "Endpoints"]]
    for k, _ in Counter(e["ca_type"] for e in rows).most_common():
        r = len(out) + 1
        out.append([k, f'=COUNTIF({rng("H")},A{r})'])
    s = A.summary(endpoints, meta)
    out += [[], ["Other metrics"], ["Metric", "Value"],
            ["Expired, confirmed at last scan", s["expired_confirmed_at_last_scan"]],
            ["Expired after last scan (rescan to confirm)", s["expired_after_last_scan"]],
            ["Expiring within 30 days", s["expiring_30d"]],
            ["Expiring within 90 days", s["expiring_90d"]],
            ["Not seen in 90+ days", s["not_seen_in_90_days"]],
            ["Renewal likely automated", s["by_automation"].get(A.AUTO_LIKELY, 0)],
            ["Ports offering PQC key exchange (of scanned)",
             f"{meta['pqc_offering_ports']} of {meta['pqc_scanned_ports']}"],
            ["Endpoints with RSA < 2048", sum(1 for e in rows if any(p.startswith("RSA-") for p in e["problems"]))],
            ["Endpoints with SHA-1/MD5 signature", sum(1 for e in rows if any(p.startswith(("SHA1", "MD5")) for p in e["problems"]))],
            ["TLS 1.0/1.1 still enabled", sum(1 for e in rows if any(v in (e["tls_versions"] or "") for v in ("TLSv1.0", "TLSv1.1")))],
            ["No TLS 1.3", sum(1 for e in rows if e["tls_versions"] and "TLSv1.3" not in e["tls_versions"])]]
    for row in out:
        ws.append(row)
    ws["A1"].font = Font(bold=True, size=14)
    for r in range(1, ws.max_row + 1):
        a = ws.cell(r, 1)
        if a.value in ("Risk level by horizon", "PQC readiness", "Certificate source", "Other metrics"):
            a.font = BOLD
        if a.value in ("Risk level", "Status", "CA type", "Metric"):
            for c in ws[r]:
                if c.value is not None:
                    c.fill = HDR_FILL
                    c.font = BOLD
        if a.value in RISK_FILL:
            a.fill = PatternFill("solid", fgColor=RISK_FILL[a.value])
    ws.column_dimensions["A"].width = 46
    for c in "BCDE":
        ws.column_dimensions[c].width = 14

    _plan_sheet(wb, [e for e in rows if e["horizon"] == P.QUICK])
    _table_sheet(wb, "Priorities", rows)
    _table_sheet(wb, "Quick wins", [e for e in rows if e["horizon"] == P.QUICK])
    _table_sheet(wb, "Long term", [e for e in rows if e["horizon"] == P.LONG])
    if infra is not None:
        from .infra_scan import join_endpoints
        _infra_sheet(wb, infra, join_endpoints(infra, endpoints))

    m = wb.create_sheet("Method")
    m.append(["How rows are classified"])
    m["A1"].font = Font(bold=True, size=14)
    m.append([])
    m.append(["Category", "Rule"])
    for c in m[3]:
        c.fill = HDR_FILL
        c.font = BOLD
    for lv in levels:
        for rule in P.RULES[lv]:
            m.append([lv, rule])
    for hz in hzs:
        m.append([hz, P.RULES[hz]])
    m.append([])
    m.append(["Caveats", "Automation is inferred from issuer, validity and replacement history, not read from a CLM."])
    m.append(["", "PQC plugins (277650/277653) show key exchange only, not whether the app can install a PQC-signed (ML-DSA) cert."])
    m.append(["", "OpenSSL version is the newest found on the host; the port may use another library."])
    m.append(["", "Levels are evaluated top-down: the first rule that matches sets the level."])
    m.column_dimensions["A"].width = 16
    m.column_dimensions["B"].width = 110
    wb.save(path)
    return {"rows": len(rows),
            "by_level": dict(Counter(e["risk_level"] for e in rows)),
            "by_horizon": dict(Counter(e["horizon"] for e in rows))}
