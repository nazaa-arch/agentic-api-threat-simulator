"""CLI entrypoint for Agentic Threat & Anomaly Simulator."""

from __future__ import annotations

import argparse
import json
from typing import Optional

from .mock_target import start_sandbox_target
from .scenarios import build_default_scenarios
from .simulator import run_simulation


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="threat-sim",
        description="Simulate coordinated autonomous threat patterns against authorized APIs.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sim_p = sub.add_parser("simulate", help="Run simulation against a local or explicitly authorized API target.")
    sim_p.add_argument("target_url", help="Target base URL (e.g., http://127.0.0.1:8000)")
    sim_p.add_argument("--allow-external", action="store_true", help="Explicitly authorize non-localhost targets")
    sim_p.add_argument("--concurrency", type=int, default=4)
    sim_p.add_argument("--format", choices=["text", "json"], default="text")

    lab_p = sub.add_parser("lab", help="Run built-in local sandbox target & simulation suite.")
    lab_p.add_argument("--profile", choices=["hardened", "vulnerable"], default="hardened")
    lab_p.add_argument("--format", choices=["text", "json"], default="text")

    sub.add_parser("list-scenarios", help="List available agentic threat simulation scenarios.")
    return parser


def _print_report(report, fmt: str) -> None:
    if fmt == "json":
        print(json.dumps(report.to_dict(), indent=2))
        return
    print(f"Target: {report.target_url} | Score: {report.resilience_score}/100 | Posture: {report.overall_posture}")
    for r in report.results:
        badge = "PASS" if r.passed else "FAIL"
        print(f"  [{badge}] {r.name} ({r.category}): {r.finding} | statuses={r.status_counts}")


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "list-scenarios":
        for sc in build_default_scenarios():
            print(f"{sc.id:<28} [{sc.category}] {sc.name}")
        return 0

    if args.command == "lab":
        with start_sandbox_target(profile=args.profile) as (url, _):
            report = run_simulation(url, allow_external=False)
        _print_report(report, args.format)
        return 0 if report.scenarios_failed == 0 else 1

    report = run_simulation(
        args.target_url,
        allow_external=args.allow_external,
        concurrency=args.concurrency,
    )
    _print_report(report, args.format)
    return 0 if report.scenarios_failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
