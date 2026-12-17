import argparse
import json
import subprocess
import time

from datetime import datetime, timezone
from pathlib import Path


NAMESPACE = "kubeshield"


def execute_pod(pod, code):

    return subprocess.run(
        [
            "kubectl", "exec",
            "-n", NAMESPACE,
            pod,
            "--", "python", "-c", code
        ],
        capture_output=True,
        text=True,
        timeout=20
    )


def evaluate_result(expected, actual):

    return expected == actual


def check_tcp(source, host, port, expected):

    code = f"""
import socket

try:
    with socket.create_connection(
        ({host!r}, {port}),
        timeout=4
    ):
        print("ALLOW")

except socket.gaierror:
    print("DNS_ERROR")

except TimeoutError:
    print("DENY")

except ConnectionRefusedError:
    print("REFUSED")

except OSError:
    print("NETWORK_ERROR")
"""

    start = time.perf_counter()

    try:

        result = execute_pod(source, code)

        if result.returncode == 0:
            actual = result.stdout.strip()
        else:
            actual = "ERROR"

    except (OSError, subprocess.TimeoutExpired):

        actual = "ERROR"

    elapsed = round(
        (time.perf_counter() - start) * 1000,
        2
    )

    return {
        "source": source,
        "destination": host,
        "port": port,
        "expected": expected,
        "actual": actual,
        "passed": evaluate_result(expected, actual),
        "duration_ms": elapsed
    }


def check_dns(source, host):

    code = f"""
import socket

socket.getaddrinfo({host!r}, 80)
print("DNS_OK")
"""

    try:

        result = execute_pod(source, code)

        passed = (
            result.returncode == 0
            and result.stdout.strip() == "DNS_OK"
        )

    except (OSError, subprocess.TimeoutExpired):

        passed = False

    return {
        "source": source,
        "destination": host,
        "check": "DNS resolution",
        "expected": "DNS_OK",
        "actual": "DNS_OK" if passed else "DNS_ERROR",
        "passed": passed
    }


def run_tests(baseline=False):

    blocked = "ALLOW" if baseline else "DENY"

    tests = [
        (
            "trusted-client",
            "kubeshield-service",
            80,
            "ALLOW"
        ),
        (
            "trusted-client",
            "postgres",
            5432,
            blocked
        ),
        (
            "untrusted-client",
            "kubeshield-service",
            80,
            blocked
        ),
        (
            "untrusted-client",
            "postgres",
            5432,
            blocked
        ),
        (
            "deployment/kubeshield-api",
            "postgres",
            5432,
            "ALLOW"
        )
    ]

    results = [
        check_tcp(*test)
        for test in tests
    ]

    results.append(
        check_dns("trusted-client", "kubeshield-service")
    )

    results.append(
        check_dns("untrusted-client", "postgres")
    )

    passed = sum(
        item["passed"]
        for item in results
    )

    return {
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "mode": "baseline" if baseline else "protected",
        "total_tests": len(results),
        "passed": passed,
        "failed": len(results) - passed,
        "results": results
    }


def print_report(report):

    print("\nKubeShield Network Isolation Tester")
    print("=" * 60)

    print(f"Mode: {report['mode']}")

    for result in report["results"]:

        status = "PASS" if result["passed"] else "FAIL"

        print(
            f"[{status}] "
            f"{result['source']} -> "
            f"{result['destination']} | "
            f"Expected: {result['expected']} | "
            f"Actual: {result['actual']}"
        )

    print("=" * 60)

    print(
        f"Passed: {report['passed']}/"
        f"{report['total_tests']}"
    )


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


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--baseline",
        action="store_true"
    )

    parser.add_argument(
        "--output",
        default="reports/network_isolation.json"
    )

    args = parser.parse_args()

    report = run_tests(args.baseline)

    print_report(report)
    save_report(report, args.output)

    raise SystemExit(
        0 if report["failed"] == 0 else 1
    )