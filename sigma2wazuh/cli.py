"""sigma2wazuh command line.

  sigma2wazuh convert rules/ -o out/sigma_rules.xml [--start-id 100500] [--report report.md]
  sigma2wazuh test rules/ [--samples tests/samples] [--container NAME] [--keep] [--dry-run]
"""
from __future__ import annotations

import argparse
import json
import os
import os
import sys
from pathlib import Path

from .convert import convert_all, load_sigma
from .harness import Docker, load_samples, run_sample
from .mapping import default_mapping_paths, load_mappings

ROOT = Path(__file__).resolve().parent.parent


def _setup(args):
    maps = load_mappings([Path(p) for p in args.mapping] if args.mapping else default_mapping_paths())
    rules = load_sigma(args.paths)
    if not rules:
        sys.exit("no Sigma rules found")
    return convert_all(rules, maps, args.start_id, args.max_rules)


def _report(results) -> str:
    ok = [r for r in results if r.ok]
    lines = [f"Converted {len(ok)}/{len(results)} Sigma rules into "
             f"{sum(len(r.wazuh_ids) for r in ok)} Wazuh rules.", "",
             "| Sigma rule | Wazuh ids | Result |", "|---|---|---|"]
    for r in results:
        ids = ", ".join(map(str, r.wazuh_ids)) or "-"
        note = "converted" + "".join(f" (note: {w})" for w in r.warnings) if r.ok else "skipped: " + r.reason
        lines.append(f"| {r.rule.title} | {ids} | {note} |")
    return "\n".join(lines)


def cmd_convert(args):
    results, xml = _setup(args)
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(xml, encoding="utf-8", newline="\n")
    idmap = {r.rule.id: {"title": r.rule.title, "file": Path(os.path.relpath(r.rule.path)).as_posix(), "wazuh_ids": r.wazuh_ids,
                         "skipped": r.reason or None} for r in results}
    out.with_suffix(".map.json").write_text(json.dumps(idmap, indent=2), encoding="utf-8")
    rep = _report(results)
    if args.report:
        Path(args.report).write_text(rep + "\n", encoding="utf-8")
    print(rep)
    print(f"\nWrote {out} and {out.with_suffix('.map.json')}")
    return 0


def _short(s, n=70):
    return s if len(s) <= n else s[: n - 1] + "â€¦"


def cmd_test(args):
    results, xml = _setup(args)
    samples = load_samples(Path(args.samples))
    convert_only = [r for r in results if r.ok and not r.testable]
    converted = [r for r in results if r.ok and r.testable]
    missing = [r for r in converted if r.rule.id not in samples]
    for r in convert_only:
        print(f"Not replayed (logsource cannot go through wazuh-logtest): {r.rule.title}")
    print(_report(results))
    print()
    if args.dry_run:
        print("Dry run: rules converted, nothing sent to Wazuh.")
        for r in converted:
            s = samples.get(r.rule.id)
            n = f"{len(s.match)} match / {len(s.no_match)} no_match lines" if s else "NO SAMPLES"
            print(f"  {r.rule.title}: ids {r.wazuh_ids}, {n}")
        return 1 if missing else 0

    docker = Docker(args.container)
    docker.install_rules(xml)
    rows, failed = [], 0
    try:
        for r in converted:
            s = samples.get(r.rule.id)
            if not s:
                rows.append((r.rule.title, "-", "no samples", "FAIL"))
                failed += 1
                continue
            for lr in run_sample(docker, s, r.wazuh_ids):
                want = "fires" if lr.expect else "silent"
                got = f"{lr.fired} (lvl {lr.level})" if lr.fired else "no rule"
                rows.append((r.rule.title, want, got, "pass" if lr.ok else "FAIL"))
                failed += not lr.ok
                if args.verbose or not lr.ok:
                    print(f"  [{'pass' if lr.ok else 'FAIL'}] {_short(lr.line, 110)}")
    finally:
        if not args.keep:
            docker.remove_rules()

    w = max(len(x[0]) for x in rows)
    print(f"\n{'Sigma rule':<{w}}  {'expect':<6}  {'logtest result':<18}  result")
    for t, want, got, res in rows:
        print(f"{t:<{w}}  {want:<6}  {got:<18}  {res}")
    fired = sum(1 for r in converted if r.rule.id in samples and all(
        x[3] == "pass" for x in rows if x[0] == r.rule.title))
    print(f"\n{len(rows) - failed}/{len(rows)} sample lines passed; "
          f"{fired}/{len(converted)} converted rules proven (fire on every positive, silent on every negative).")
    if args.keep:
        print(f"Rules left in place on {args.container} (the running manager has not loaded them).")
    return 1 if failed else 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="sigma2wazuh", description="Convert Sigma rules to Wazuh rules and prove they fire.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("convert", "test"):
        p = sub.add_parser(name)
        p.add_argument("paths", nargs="+", help="Sigma rule files or folders")
        p.add_argument("--mapping", action="append", help="mapping YAML (repeatable; default: mappings/*.yml)")
        p.add_argument("--start-id", type=int, default=100500)
        p.add_argument("--max-rules", type=int, default=16, help="max Wazuh rules per Sigma rule")
    sub.choices["convert"].add_argument("-o", "--output", default="out/sigma_rules.xml")
    sub.choices["convert"].add_argument("--report", help="write the conversion table as Markdown")
    t = sub.choices["test"]
    t.add_argument("--samples", default=str(ROOT / "tests" / "samples"))
    t.add_argument("--container", default="single-node-wazuh.manager-1")
    t.add_argument("--keep", action="store_true", help="leave sigma_rules.xml on the manager")
    t.add_argument("--dry-run", action="store_true", help="convert and check samples exist; no Docker")
    t.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    return {"convert": cmd_convert, "test": cmd_test}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
