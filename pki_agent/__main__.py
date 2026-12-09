"""CLI.

  python3 -m pki_agent report            # readiness summary, no Claude needed
  python3 -m pki_agent report --csv out.csv
  python3 -m pki_agent export priorities.xlsx   # prioritized workbook
  python3 -m pki_agent scan-code ./infra-repo     # infra code: automation + PQC (no Tenable needed)
  python3 -m pki_agent scan-code ./infra-repo --with-tenable --xlsx infra.xlsx
  python3 -m pki_agent export priorities.xlsx --code ./infra-repo
  python3 -m pki_agent ask "Which manual certs expire first?"
  python3 -m pki_agent chat              # interactive
"""
import argparse
import csv
import json
import sys

from . import analysis as A
from .tenable_client import TenableClient, TenableError


def report(args):
    eps, meta = A.build(TenableClient())
    s = A.summary(eps, meta)
    print(f"PKI readiness — {s['endpoints']} certificate endpoints "
          f"(generated {meta['generated_at']})\n")
    print(f"{'Bucket':<22}{'Count':>6}  Meaning")
    for b, v in s["by_bucket"].items():
        print(f"{b:<22}{v['count']:>6}  {v['meaning']}")
    for title, key in [("Automation", "by_automation"), ("Platform", "by_platform"),
                       ("CA type", "by_ca_type"), ("Key", "by_key")]:
        print(f"\n{title}:")
        for k, n in s[key].items():
            print(f"  {n:>6}  {k}")
    print(f"\nExpired, confirmed at last scan: {s['expired_confirmed_at_last_scan']}")
    print(f"Expired after last scan (rescan): {s['expired_after_last_scan']}")
    print(f"Expiring in 30 / 90 days: {s['expiring_30d']} / {s['expiring_90d']}")
    print(f"Not seen in 90+ days: {s['not_seen_in_90_days']}")
    print(f"PQC key exchange offered on {meta['pqc_offering_ports']} of "
          f"{meta['pqc_scanned_ports']} scanned TLS/SSH ports")
    if args.csv:
        cols = [k for k in eps[0].keys() if k not in ("asset_id",)] if eps else []
        with open(args.csv, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
            w.writeheader()
            for e in eps:
                row = dict(e)
                for k in ("sans", "pqc_kex", "problems"):
                    row[k] = "; ".join(row[k])
                w.writerow(row)
        print(f"\nWrote {len(eps)} rows to {args.csv}")


def scan_code(args):
    from .infra_scan import scan_path, summarize, join_endpoints
    findings, stats = scan_path(args.dir)
    s = summarize(findings)
    print(f"Scanned {stats['files_scanned']} files in {stats['root']}: {s['findings']} findings\n")
    for title, key in [("Certificate automation", "automation"), ("Quantum-safe status", "pqc"),
                       ("Severity", "by_severity")]:
        print(f"{title}:")
        for k, n in s[key].items():
            print(f"  {n:>5}  {k}")
        print()
    links = []
    if args.with_tenable:
        eps, _ = A.build(TenableClient())
        links = join_endpoints(findings, eps)
        print(f"Linked {len({id(f) for f, _ in links})} findings to Tenable endpoints by hostname.\n")
    print(f"{'Sev':<9}{'Platform':<20}{'Component':<36}{'Automation':<44}Quantum-safe")
    for f in findings[:args.limit]:
        print(f"{f.severity:<9}{f.platform[:19]:<20}{f.component[:35]:<36}{f.automation[:43]:<44}{f.pqc}")
    if len(findings) > args.limit:
        print(f"... {len(findings) - args.limit} more (use --csv or --xlsx for all)")
    if args.csv:
        rows = [f.row() for f in findings]
        with open(args.csv, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()) if rows else ["file"])
            w.writeheader()
            w.writerows(rows)
        print(f"\nWrote {len(rows)} findings to {args.csv}")
    if args.xlsx:
        from openpyxl import Workbook
        from .export import _infra_sheet
        wb = Workbook()
        wb.remove(wb.active)
        _infra_sheet(wb, findings, links)
        wb.save(args.xlsx)
        print(f"Wrote {args.xlsx}")


def main():
    p = argparse.ArgumentParser(prog="pki_agent")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("report")
    r.add_argument("--csv", help="also write every endpoint to this CSV file")
    x = sub.add_parser("export")
    x.add_argument("path", help="output .xlsx path")
    x.add_argument("--code", help="also scan this infra-code folder and add an Infra code tab")
    sc = sub.add_parser("scan-code", help="scan infrastructure code (read-only)")
    sc.add_argument("dir", help="folder or repo checkout to scan")
    sc.add_argument("--with-tenable", action="store_true",
                    help="link findings to Tenable endpoints by hostname (needs Tenable keys)")
    sc.add_argument("--csv", help="write findings to this CSV")
    sc.add_argument("--xlsx", help="write findings to this .xlsx")
    sc.add_argument("-n", "--limit", type=int, default=25, help="rows to print (default 25)")
    a = sub.add_parser("ask")
    a.add_argument("question")
    a.add_argument("--code", help="also scan this infra-code folder for the agent to use")
    a.add_argument("-v", "--verbose", action="store_true", help="show tool calls")
    c = sub.add_parser("chat")
    c.add_argument("-v", "--verbose", action="store_true")
    c.add_argument("--code", help="also scan this infra-code folder for the agent to use")
    args = p.parse_args()
    try:
        if args.cmd == "report":
            return report(args)
        if args.cmd == "export":
            from .export import write
            infra = None
            if args.code:
                from .infra_scan import scan_path
                infra, _ = scan_path(args.code)
            eps, meta = A.build(TenableClient())
            print(write(eps, meta, args.path, infra=infra))
            return
        if args.cmd == "scan-code":
            return scan_code(args)
        a_dir = getattr(args, "code", None)
        from .agent import Agent
        agent = Agent(verbose=args.verbose, code_dir=a_dir)
        if args.cmd == "ask":
            print(agent.ask(args.question))
            return
        print("PKI readiness agent. Ask a question, or 'quit'.")
        while True:
            try:
                q = input("\n> ").strip()
            except EOFError:
                break
            if q.lower() in ("quit", "exit", "q"):
                break
            if q:
                print("\n" + agent.ask(q))
    except (TenableError, RuntimeError) as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
