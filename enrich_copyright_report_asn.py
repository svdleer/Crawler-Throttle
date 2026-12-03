#!/usr/bin/env python3
"""Add RDAP/RIPEstat ASN groups to an existing copyright URL report."""
from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path


def load_analyzer(path: Path):
    spec = importlib.util.spec_from_file_location("copyright_overlap", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load analyzer: {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="Existing JSON report from analyze_copyright_url_overlap.py")
    parser.add_argument("output", type=Path, help="Output JSON report with ASN groups")
    parser.add_argument("--cache", type=Path, help="Optional ASN lookup cache")
    parser.add_argument("--analyzer", type=Path, default=Path(__file__), help="Analyzer script containing ASN lookup logic")
    parser.add_argument("--timeout", type=float, default=10, help="Timeout per ASN lookup")
    args = parser.parse_args()
    report = json.loads(args.input.read_text())
    analyzer = load_analyzer(args.analyzer)
    analyzer.enrich_asn(report, args.cache, args.timeout)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True) + "\n")
    print(json.dumps({"asn_groups": len(report.get("asn_overlap", [])), "ips": len(report.get("asn_lookup", {}))}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
