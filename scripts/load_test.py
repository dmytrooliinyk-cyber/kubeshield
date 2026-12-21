if __package__:
    from .http_client import open_http
else:
    from http_client import open_http

import argparse
import json
import math
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean
from urllib.error import HTTPError

def send_request(url):
    start = time.perf_counter()

    try:
        with open_http(url, timeout=5) as response:
            data = json.loads(response.read())
            return {
                "success": 200 <= response.status < 300,
                "status": response.status,
                "latency": (
                    time.perf_counter() - start
                ) * 1000,
                "hostname": data.get(
                    "hostname", "unknown"
                )
            }

    except HTTPError as error:
        return {
            "success": False,
            "status": error.code,
            "latency": (
                time.perf_counter() - start
            ) * 1000,
            "hostname": None
        }

    except Exception as error:
        return {
            "success": False,
            "status": 0,
            "latency": (
                time.perf_counter() - start
            ) * 1000,
            "hostname": None,
            "error": str(error)
        }


def percentile(values, percentage):

    if not values:
        return 0

    ordered = sorted(values)

    index = math.ceil(
        len(ordered) * percentage / 100
    ) - 1

    return ordered[max(0, index)]


def worker(url, deadline):

    results = []

    while time.perf_counter() < deadline:
        results.append(send_request(url))

    return results


def run_load_test(url, workers, duration):

    print("\nKubeShield Load Testing Tool")
    print("-" * 50)

    print(f"Target: {url}")
    print(f"Workers: {workers}")
    print(f"Duration: {duration} seconds")

    start = time.perf_counter()
    deadline = start + duration

    results = []

    with ThreadPoolExecutor(
        max_workers=workers
    ) as executor:

        futures = [
            executor.submit(worker, url, deadline)
            for _ in range(workers)
        ]

        for future in futures:
            results.extend(future.result())

    elapsed = time.perf_counter() - start

    successful = [
        item for item in results
        if item["success"]
    ]

    failed = [
        item for item in results
        if not item["success"]
    ]

    latencies = [
        item["latency"]
        for item in successful
    ]

    pods = Counter(
        item["hostname"]
        for item in successful
    )

    status_codes = Counter(
        str(item["status"])
        for item in results
    )

    total = len(results)

    report = {
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "target": url,
        "workers": workers,
        "duration_seconds": round(elapsed, 2),

        "total_requests": total,
        "successful_requests": len(successful),
        "failed_requests": len(failed),

        "success_rate": round(
            len(successful) / total * 100, 2
        ) if total else 0,

        "requests_per_second": round(
            total / elapsed, 2
        ),

        "latency_ms": {
            "minimum": round(
                min(latencies), 2
            ) if latencies else 0,

            "average": round(
                mean(latencies), 2
            ) if latencies else 0,

            "maximum": round(
                max(latencies), 2
            ) if latencies else 0,

            "p50": round(
                percentile(latencies, 50), 2
            ),

            "p95": round(
                percentile(latencies, 95), 2
            ),

            "p99": round(
                percentile(latencies, 99), 2
            )
        },

        "status_codes": dict(status_codes),
        "pod_distribution": dict(pods)
    }

    return report


def print_report(report):

    print("\n--- LOAD TEST RESULTS ---")

    print(
        f"Total requests: "
        f"{report['total_requests']}"
    )

    print(
        f"Successful: "
        f"{report['successful_requests']}"
    )

    print(
        f"Failed: "
        f"{report['failed_requests']}"
    )

    print(
        f"Success rate: "
        f"{report['success_rate']}%"
    )

    print(
        f"RPS: "
        f"{report['requests_per_second']}"
    )

    print("\nLatency:")

    for name, value in report["latency_ms"].items():
        print(f"  {name.upper()}: {value} ms")

    print("\nPod distribution:")

    for pod, count in report[
        "pod_distribution"
    ].items():

        print(f"  {pod}: {count}")

    print("\nHTTP status codes:")

    for status, count in report[
        "status_codes"
    ].items():

        print(f"  {status}: {count}")


def save_report(report, output):

    path = Path(output)

    path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    path.write_text(
        json.dumps(report, indent=4),
        encoding="utf-8"
    )

    print(f"\nReport saved: {path}")


if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="KubeShield Load Tester"
    )

    parser.add_argument(
        "--url",
        default="http://localhost:9090/info"
    )

    parser.add_argument(
        "--workers",
        type=int,
        default=10
    )

    parser.add_argument(
        "--duration",
        type=int,
        default=30
    )

    parser.add_argument(
        "--output",
        default="reports/load_test.json"
    )

    args = parser.parse_args()

    if not 1 <= args.workers <= 50:
        parser.error(
            "Workers must be between 1 and 50"
        )

    if not 1 <= args.duration <= 180:
        parser.error(
            "Duration must be between 1 and 180"
        )

    report = run_load_test(
        args.url,
        args.workers,
        args.duration
    )

    print_report(report)

    save_report(
        report,
        args.output
    )
    raise SystemExit(
        0 if report["failed_requests"] == 0 else 1
    )