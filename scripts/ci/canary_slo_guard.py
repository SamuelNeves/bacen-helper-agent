#!/usr/bin/env python3
"""Production canary bake SLO & security guard with automated rollback trigger.

Implements SPEC-06 CICD-CD-06 & INFRA-AC-10:
Monitors a progressive Cloud Run canary revision during its bake window and triggers
an automated rollback (exit code 2) if ANY of the following thresholds breach:
- Cloud Run 5xx error ratio > 1.0% for 3 consecutive 1-minute windows (>= 10 requests).
- Cloud Run P95 latency > 8,000 ms (or configured route cap) for 3 consecutive 1-minute windows.
- Container startup/crash-loop failure count >= 2.
- Model Armor unhandled fail-open exception count >= 1 (fail-closed invariant).
- Synthetic authenticated canary health check fails 2 consecutive polls.
"""

from __future__ import annotations

import argparse
import datetime as dt
import http.client
import json
import os
import ssl
import sys
import time
from dataclasses import dataclass
from urllib.parse import urlencode, urlsplit

MAX_5XX_ERROR_RATIO = 0.01
MIN_REQUESTS_FOR_RATIO = 10
CONSECUTIVE_SLO_BREACH_LIMIT = 3
CONSECUTIVE_HEALTH_FAIL_LIMIT = 2
MAX_CRASH_LOOP_FAILURES = 2
MAX_MODEL_ARMOR_FAIL_OPEN = 1


@dataclass(frozen=True)
class SloSnapshot:
    """Single 1-minute observation of canary SLO and security telemetry."""

    total_requests: int
    error_5xx_count: int
    p95_latency_ms: float
    startup_crash_count: int
    model_armor_fail_open_count: int
    health_check_ok: bool


@dataclass
class BakeState:
    """Tracks consecutive breach counters across polling windows."""

    consecutive_5xx_breaches: int = 0
    consecutive_latency_breaches: int = 0
    consecutive_health_failures: int = 0


def evaluate_slo_snapshot(
    snapshot: SloSnapshot,
    state: BakeState,
    p95_threshold_ms: float = 8000.0,
) -> list[str]:
    """Evaluate a 1-minute snapshot, mutating BakeState and returning rollback reasons."""
    reasons: list[str] = []

    if snapshot.total_requests >= MIN_REQUESTS_FOR_RATIO:
        ratio = snapshot.error_5xx_count / snapshot.total_requests
        if ratio > MAX_5XX_ERROR_RATIO:
            state.consecutive_5xx_breaches += 1
        else:
            state.consecutive_5xx_breaches = 0
    else:
        state.consecutive_5xx_breaches = 0

    if state.consecutive_5xx_breaches >= CONSECUTIVE_SLO_BREACH_LIMIT:
        reasons.append(
            f"5xx error ratio exceeded {MAX_5XX_ERROR_RATIO:.1%} for "
            f"{state.consecutive_5xx_breaches} consecutive windows."
        )

    if snapshot.p95_latency_ms > p95_threshold_ms:
        state.consecutive_latency_breaches += 1
    else:
        state.consecutive_latency_breaches = 0

    if state.consecutive_latency_breaches >= CONSECUTIVE_SLO_BREACH_LIMIT:
        reasons.append(
            f"P95 latency ({snapshot.p95_latency_ms:.1f}ms) exceeded {p95_threshold_ms:.0f}ms "
            f"for {state.consecutive_latency_breaches} consecutive windows."
        )

    if snapshot.startup_crash_count >= MAX_CRASH_LOOP_FAILURES:
        reasons.append(
            f"Container crash/startup failure count ({snapshot.startup_crash_count}) "
            f">= {MAX_CRASH_LOOP_FAILURES}."
        )

    if snapshot.model_armor_fail_open_count >= MAX_MODEL_ARMOR_FAIL_OPEN:
        reasons.append(
            f"Model Armor fail-open violation count ({snapshot.model_armor_fail_open_count}) "
            f">= {MAX_MODEL_ARMOR_FAIL_OPEN} (system MUST fail closed)."
        )

    if snapshot.health_check_ok:
        state.consecutive_health_failures = 0
    else:
        state.consecutive_health_failures += 1

    if state.consecutive_health_failures >= CONSECUTIVE_HEALTH_FAIL_LIMIT:
        reasons.append(
            f"Synthetic canary health probe failed {state.consecutive_health_failures} "
            "consecutive checks."
        )

    return reasons


def _monitoring_get(
    project_id: str,
    access_token: str,
    params: dict[str, str],
) -> dict[str, object]:
    """Query Cloud Monitoring v3 timeSeries API over verified HTTPS."""
    query = urlencode(params)
    path = f"/v3/projects/{project_id}/timeSeries?{query}"
    context = ssl.create_default_context()
    conn = http.client.HTTPSConnection(
        "monitoring.googleapis.com",
        443,
        timeout=15,
        context=context,
    )
    try:
        conn.request(
            "GET",
            path,
            headers={
                "Authorization": f"Bearer {access_token}",
                "Accept": "application/json",
            },
        )
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        if resp.status >= 400:
            raise RuntimeError(f"Cloud Monitoring API returned HTTP {resp.status}: {body[:200]}")
        parsed = json.loads(body) if body.strip() else {}
        return parsed if isinstance(parsed, dict) else {}
    finally:
        conn.close()


def _sum_int_points(payload: dict[str, object]) -> int:
    total = 0
    series_list = payload.get("timeSeries", [])
    if not isinstance(series_list, list):
        return 0
    for series in series_list:
        if not isinstance(series, dict):
            continue
        for point in series.get("points", []):
            if not isinstance(point, dict):
                continue
            val = point.get("value", {})
            if isinstance(val, dict):
                if "int64Value" in val:
                    total += int(val["int64Value"])
                elif "doubleValue" in val:
                    total += int(round(float(val["doubleValue"])))
    return total


def _max_double_points(payload: dict[str, object]) -> float:
    maximum = 0.0
    series_list = payload.get("timeSeries", [])
    if not isinstance(series_list, list):
        return 0.0
    for series in series_list:
        if not isinstance(series, dict):
            continue
        for point in series.get("points", []):
            if not isinstance(point, dict):
                continue
            val = point.get("value", {})
            if isinstance(val, dict) and "doubleValue" in val:
                maximum = max(maximum, float(val["doubleValue"]))
    return maximum


def _check_synthetic_health(canary_url: str, oidc_token: str) -> bool:
    parsed = urlsplit(canary_url)
    if parsed.scheme != "https" or not parsed.hostname:
        return False
    context = ssl.create_default_context()
    conn = http.client.HTTPSConnection(
        parsed.hostname,
        parsed.port or 443,
        timeout=10,
        context=context,
    )
    try:
        headers = {"User-Agent": "bacen-helper-canary-slo-guard/1.0"}
        if oidc_token:
            headers["Authorization"] = f"Bearer {oidc_token}"
        conn.request("GET", "/healthz", headers=headers)
        resp = conn.getresponse()
        resp.read()
        return resp.status == 200
    except OSError:
        return False
    finally:
        conn.close()


def fetch_slo_snapshot(
    project_id: str,
    service_name: str,
    revision_name: str,
    access_token: str,
    canary_url: str,
    oidc_token: str,
) -> SloSnapshot:
    """Fetch 1-minute Cloud Monitoring metrics and synthetic health status for a revision."""
    now = dt.datetime.now(tz=dt.UTC)
    start = now - dt.timedelta(minutes=2)
    base_params = {
        "interval.startTime": start.isoformat().replace("+00:00", "Z"),
        "interval.endTime": now.isoformat().replace("+00:00", "Z"),
        "aggregation.alignmentPeriod": "60s",
    }
    rev_filter = (
        f'resource.type="cloud_run_revision" '
        f'AND resource.labels.service_name="{service_name}" '
        f'AND resource.labels.revision_name="{revision_name}"'
    )

    total_req_resp = _monitoring_get(
        project_id,
        access_token,
        {
            **base_params,
            "filter": f'{rev_filter} AND metric.type="run.googleapis.com/request_count"',
            "aggregation.perSeriesAligner": "ALIGN_SUM",
        },
    )
    err_5xx_resp = _monitoring_get(
        project_id,
        access_token,
        {
            **base_params,
            "filter": (
                f'{rev_filter} AND metric.type="run.googleapis.com/request_count" '
                'AND metric.labels.response_code_class="5xx"'
            ),
            "aggregation.perSeriesAligner": "ALIGN_SUM",
        },
    )
    p95_resp = _monitoring_get(
        project_id,
        access_token,
        {
            **base_params,
            "filter": f'{rev_filter} AND metric.type="run.googleapis.com/request_latencies"',
            "aggregation.perSeriesAligner": "ALIGN_PERCENTILE_95",
        },
    )
    fail_open_resp = _monitoring_get(
        project_id,
        access_token,
        {
            **base_params,
            "filter": (
                f'{rev_filter} '
                'AND metric.type="logging.googleapis.com/user/model_armor_fail_open"'
            ),
            "aggregation.perSeriesAligner": "ALIGN_SUM",
        },
    )
    crash_resp = _monitoring_get(
        project_id,
        access_token,
        {
            **base_params,
            "filter": (
                f'{rev_filter} '
                'AND metric.type="run.googleapis.com/container/startup_latencies"'
            ),
            "aggregation.perSeriesAligner": "ALIGN_COUNT",
        },
    )

    startup_restarts = max(0, _sum_int_points(crash_resp) - 1)
    return SloSnapshot(
        total_requests=_sum_int_points(total_req_resp),
        error_5xx_count=_sum_int_points(err_5xx_resp),
        p95_latency_ms=_max_double_points(p95_resp),
        startup_crash_count=startup_restarts,
        model_armor_fail_open_count=_sum_int_points(fail_open_resp),
        health_check_ok=_check_synthetic_health(canary_url, oidc_token),
    )


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for Cloud Run canary bake monitoring."""
    parser = argparse.ArgumentParser(description="Guard Cloud Run canary rollout SLO metrics.")
    parser.add_argument("--project-id", required=True, help="Target GCP project ID.")
    parser.add_argument("--service-name", required=True, help="Cloud Run v2 service name.")
    parser.add_argument("--revision-name", required=True, help="Canary revision under bake.")
    parser.add_argument("--canary-url", required=True, help="HTTPS URL for synthetic health check.")
    parser.add_argument(
        "--bake-minutes",
        type=int,
        default=10,
        help="Total canary bake duration in minutes (10 for 10%% stage, 15 for 50%% stage).",
    )
    parser.add_argument(
        "--poll-interval-seconds",
        type=int,
        default=60,
        help="Polling cadence in seconds during bake window.",
    )
    parser.add_argument(
        "--p95-threshold-ms",
        type=float,
        default=8000.0,
        help="P95 latency rollback threshold in milliseconds (8000 Q&A, 22000 matrix).",
    )
    parser.add_argument(
        "--access-token",
        default=os.environ.get("GOOGLE_OAUTH_ACCESS_TOKEN", ""),
        help="GCP OAuth2 access token for Cloud Monitoring API queries.",
    )
    parser.add_argument(
        "--oidc-token",
        default=os.environ.get("IAP_OIDC_TOKEN", ""),
        help="IAP OIDC identity token for authenticated synthetic /healthz checks.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Verify configuration and SLO evaluation logic without live API calls.",
    )
    args = parser.parse_args(argv)

    if args.dry_run:
        sample = SloSnapshot(
            total_requests=100,
            error_5xx_count=0,
            p95_latency_ms=1200.0,
            startup_crash_count=0,
            model_armor_fail_open_count=0,
            health_check_ok=True,
        )
        reasons = evaluate_slo_snapshot(sample, BakeState(), args.p95_threshold_ms)
        if reasons:
            print(f"Dry-run unexpectedly failed: {reasons}", file=sys.stderr)
            return 2
        print(
            f"Canary SLO guard dry-run PASSED (service={args.service_name}, "
            f"revision={args.revision_name}, bake={args.bake_minutes}m)."
        )
        return 0

    if not args.access_token:
        print(
            "ERROR: Missing GCP access token (--access-token or GOOGLE_OAUTH_ACCESS_TOKEN).",
            file=sys.stderr,
        )
        return 1

    total_polls = max(1, (args.bake_minutes * 60) // max(1, args.poll_interval_seconds))
    state = BakeState()

    for poll_idx in range(1, total_polls + 1):
        snapshot = fetch_slo_snapshot(
            project_id=args.project_id,
            service_name=args.service_name,
            revision_name=args.revision_name,
            access_token=args.access_token,
            canary_url=args.canary_url,
            oidc_token=args.oidc_token,
        )
        reasons = evaluate_slo_snapshot(snapshot, state, args.p95_threshold_ms)
        print(
            f"[poll {poll_idx}/{total_polls}] reqs={snapshot.total_requests} "
            f"5xx={snapshot.error_5xx_count} p95={snapshot.p95_latency_ms:.1f}ms "
            f"fail_open={snapshot.model_armor_fail_open_count} health={snapshot.health_check_ok}"
        )
        if reasons:
            print("ROLLBACK TRIGGERED:", file=sys.stderr)
            for reason in reasons:
                print(f"  - {reason}", file=sys.stderr)
            return 2

        if poll_idx < total_polls:
            time.sleep(args.poll_interval_seconds)

    print(
        f"Canary bake PASSED ({args.bake_minutes}m clean across {total_polls} polls) "
        f"for revision '{args.revision_name}'."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
