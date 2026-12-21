if __package__:
    from .http_client import open_http
else:
    from http_client import open_http

import argparse
import json

from urllib.request import Request


INCIDENTS = [
    {
        "title": "SSH Brute Force Attempt",
        "description": "Multiple failed SSH authentication attempts.",
        "severity": "high",
        "source": "SSH Server"
    },
    {
        "title": "Suspicious Container Activity",
        "description": "Unexpected process detected inside a container.",
        "severity": "critical",
        "source": "Kubernetes"
    },
    {
        "title": "Unauthorized Network Connection",
        "description": "Unexpected outbound network connection.",
        "severity": "medium",
        "source": "Network Monitor"
    },
    {
        "title": "Outdated Container Image",
        "description": "Container image requires a security update.",
        "severity": "low",
        "source": "Container Scanner"
    },
    {
        "title": "Suspicious DNS Activity",
        "description": "Unusual DNS request pattern detected.",
        "severity": "high",
        "source": "DNS Monitor"
    },
    {
        "title": "Excessive Resource Usage",
        "description": "Container resource consumption exceeded baseline.",
        "severity": "medium",
        "source": "Resource Monitor"
    }
]


def seed_incidents(base_url):

    successful = 0

    for incident in INCIDENTS:

        try:
            request = Request(
                base_url + "/incidents",
                data=json.dumps(incident).encode("utf-8"),
                headers={
                    "Content-Type": "application/json"
                },
                method="POST"
            )

            with open_http(request, timeout=10) as response:
                result = json.loads(response.read())

            successful += 1

            print(
                f"CREATED: {incident['title']} "
                f"| ID: {result['id']}"
            )

        except Exception as error:

            print(f"FAILED: {error}")

    print(f"\nCreated: {successful}/{len(INCIDENTS)}")

    return successful == len(INCIDENTS)


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--url",
        default="http://localhost:9090"
    )

    args = parser.parse_args()

    success = seed_incidents(args.url.rstrip("/"))

    raise SystemExit(0 if success else 1)