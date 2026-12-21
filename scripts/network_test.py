if __package__:
    from .http_client import open_http
else:
    from http_client import open_http

import argparse
import json
import time
from collections import Counter


def test_network(url, requests_count):
    successful = 0
    failed = 0
    response_times = []
    pods = Counter()

    print("\nKubeShield Network Tester")
    print(f"Target: {url}")
    print("-" * 50)
    for i in range(requests_count):
        try:
            start = time.perf_counter()

            with open_http(url, timeout=5) as response:
                data = json.loads(response.read())
                status = response.status

            elapsed = (time.perf_counter() - start) * 1000
            hostname = data.get("hostname", "unknown")
            successful += 1
            response_times.append(elapsed)
            pods[hostname] += 1

            print(
                f"[{i + 1}] "
                f"HTTP {status} | "
                f"{elapsed:.2f} ms | "
                f"Pod: {hostname}"
            )

        except Exception as error:
            failed += 1
            print(f"[{i + 1}] FAILED: {error}")

    print("\n--- Network Test Results ---")
    print(f"Total requests: {requests_count}")
    print(f"Successful: {successful}")
    print(f"Failed: {failed}")

    if response_times:
        average = sum(response_times) / len(response_times)
        print(f"Average latency: {average:.2f} ms")
        print(f"Minimum latency: {min(response_times):.2f} ms")
        print(f"Maximum latency: {max(response_times):.2f} ms")

    print("\nPod distribution:")

    for pod, count in pods.items():
        percentage = count / successful * 100

        print(
            f"{pod}: {count} requests "
            f"({percentage:.1f}%)"
        )

    return failed == 0




if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="KubeShield Network Testing Tool"
    )
    parser.add_argument("--url", required=True)
    parser.add_argument("--requests", type=int, default=20)

    args = parser.parse_args()

    if not 1 <= args.requests <= 1000:
        parser.error("--requests must be between 1 and 1000")
    success = test_network(args.url, args.requests)


    raise SystemExit(0 if success else 1)