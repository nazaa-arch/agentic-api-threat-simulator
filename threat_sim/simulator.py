"""Simulator runner, safety host guard, and resilience scorer."""

from __future__ import annotations

import concurrent.futures
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Dict, List
from urllib.parse import urlparse

from .scenarios import ProbeStep, ThreatScenario, build_default_scenarios

LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


@dataclass
class ScenarioResult:
    scenario_id: str
    name: str
    category: str
    total_probes: int
    blocked_or_safe_probes: int
    exposed_probes: int
    status_counts: Dict[int, int] = field(default_factory=dict)
    passed: bool = True
    finding: str = ""


@dataclass
class ResilienceReport:
    target_url: str
    resilience_score: int
    overall_posture: str  # "HARDENED" | "MODERATE" | "VULNERABLE"
    scenarios_passed: int
    scenarios_failed: int
    results: List[ScenarioResult] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def validate_target_scope(target_url: str, allow_external: bool = False) -> None:
    parsed = urlparse(target_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"Invalid target URL: {target_url}")
    if not allow_external and parsed.hostname.lower() not in LOCAL_HOSTS:
        raise PermissionError(
            f"Refusing non-local target '{parsed.hostname}' without --allow-external authorization flag."
        )


def _send_probe(base_url: str, step: ProbeStep, timeout_sec: float = 5.0) -> int:
    url = base_url.rstrip("/") + step.path
    data = step.body.encode("utf-8") if step.body else None
    req = urllib.request.Request(url, data=data, headers=step.headers, method=step.method)
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            return int(resp.status)
    except urllib.error.HTTPError as err:
        return int(err.code)
    except (urllib.error.URLError, TimeoutError, OSError):
        return 0


def _evaluate_scenario(base_url: str, scenario: ThreatScenario, concurrency: int) -> ScenarioResult:
    statuses: List[int] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        futures = [pool.submit(_send_probe, base_url, step) for step in scenario.steps]
        for fut in concurrent.futures.as_completed(futures):
            statuses.append(fut.result())

    counts: Dict[int, int] = {}
    for code in statuses:
        counts[code] = counts.get(code, 0) + 1

    if scenario.id == "coordinated-auth-burst":
        safe_count = counts.get(429, 0) + counts.get(401, 0) + counts.get(403, 0)
        has_rate_limit = counts.get(429, 0) > 0
        passed = has_rate_limit
        exposed = 0 if has_rate_limit else len(statuses)
        finding = (
            "Rate limiting (HTTP 429) triggered under coordinated burst."
            if has_rate_limit
            else "No HTTP 429 rate limiting triggered across distributed X-Forwarded-For burst."
        )
    else:
        allowed = scenario.steps[0].expected_safe_statuses
        safe_count = sum(1 for code in statuses if code in allowed)
        exposed = len(statuses) - safe_count
        passed = exposed == 0
        finding = (
            f"All {len(statuses)} probes rejected with safe status codes."
            if passed
            else f"{exposed}/{len(statuses)} probes returned unexpected success/unhandled status codes."
        )

    return ScenarioResult(
        scenario_id=scenario.id,
        name=scenario.name,
        category=scenario.category,
        total_probes=len(statuses),
        blocked_or_safe_probes=safe_count,
        exposed_probes=exposed,
        status_counts=counts,
        passed=passed,
        finding=finding,
    )


def run_simulation(
    target_url: str,
    allow_external: bool = False,
    concurrency: int = 4,
    scenarios: List[ThreatScenario] | None = None,
) -> ResilienceReport:
    validate_target_scope(target_url, allow_external=allow_external)
    active_scenarios = scenarios or build_default_scenarios()
    results = [_evaluate_scenario(target_url, sc, concurrency=concurrency) for sc in active_scenarios]

    passed = sum(1 for r in results if r.passed)
    failed = len(results) - passed
    score = round((passed / len(results)) * 100) if results else 0
    posture = "HARDENED" if score >= 85 else ("MODERATE" if score >= 50 else "VULNERABLE")

    return ResilienceReport(
        target_url=target_url,
        resilience_score=score,
        overall_posture=posture,
        scenarios_passed=passed,
        scenarios_failed=failed,
        results=results,
    )
