if __package__:
    from .http_client import open_http
else:
    from http_client import open_http

import argparse
import json

from urllib.request import Request
from urllib.error import HTTPError


def request(base_url, path, method="GET", data=None):

    body = None

    if data is not None:
        body = json.dumps(data).encode("utf-8")

    req = Request(
        base_url + path,
        data=body,
        method=method,
        headers={
            "Content-Type": "application/json"
        }
    )

    try:
        with open_http(req, timeout=10) as response:

            return (
                response.status,
                json.loads(response.read())
            )

    except HTTPError as error:

        return error.code, error.read().decode()


def check(name, condition):

    if not condition:
        raise RuntimeError(f"FAILED: {name}")

    print(f"PASS: {name}")


def run_tests(base_url):

    incident_id = None

    print("\nKubeShield API Integration Tests")
    print("-" * 50)

    try:

        status, data = request(base_url, "/health")

        check("API Health", status == 200)


        status, data = request(base_url, "/ready")

        check("API Readiness", status == 200)


        status, data = request(
            base_url, "/database/health"
        )

        check("Database Connection", status == 200)


        status, data = request(
            base_url,
            "/incidents",
            "POST",
            {
                "title": "Automated Integration Test",
                "description": "Testing CRUD functionality",
                "severity": "medium",
                "source": "API Tester"
            }
        )

        check("Create Incident", status == 201)

        incident_id = data["id"]


        status, data = request(
            base_url,
            f"/incidents/{incident_id}"
        )

        check(
            "Read Incident",
            status == 200 and data["id"] == incident_id
        )


        status, data = request(
            base_url,
            f"/incidents/{incident_id}",
            "PATCH",
            {
                "status": "resolved"
            }
        )

        check(
            "Update Incident",
            status == 200 and data["status"] == "resolved"
        )


        status, data = request(
            base_url,
            "/incidents?severity=invalid"
        )

        check("Input Validation", status == 422)


        status, data = request(
            base_url,
            "/incidents/stats"
        )

        check("Incident Statistics", status == 200)


        status, data = request(
            base_url,
            f"/incidents/{incident_id}",
            "DELETE"
        )

        check("Delete Incident", status == 200)


        status, data = request(
            base_url,
            f"/incidents/{incident_id}"
        )

        check("Deleted Incident Returns 404", status == 404)

        incident_id = None

        print("-" * 50)
        print("ALL TESTS PASSED: 10/10")

    finally:

        if incident_id is not None:

            try:
                request(
                    base_url,
                    f"/incidents/{incident_id}",
                    "DELETE"
                )

            except Exception:
                print("Warning: cleanup failed")


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--url",
        default="http://localhost:9090"
    )

    args = parser.parse_args()

    try:
        run_tests(args.url.rstrip("/"))

    except Exception as error:
        print(f"TEST ERROR: {error}")
        raise SystemExit(1)