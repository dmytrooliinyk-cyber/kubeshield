import argparse
import json
import subprocess

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


SEVERITY = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1
}


def create_finding(
    rule,
    severity,
    category,
    resource,
    message,
    recommendation
):
    return {
        "rule": rule,
        "severity": severity,
        "category": category,
        "resource": resource,
        "message": message,
        "recommendation": recommendation
    }

def analyze_events(events):

    findings = []

    for event in events:

        metadata = event.get("metadata", {})

        resource = event.get(
            "involvedObject",
            event.get("regarding", {})
        )

        namespace = metadata.get("namespace", "unknown")
        name = resource.get("name", "unknown")
        kind = resource.get("kind", "Unknown")

        target = f"{namespace}/{kind}/{name}"

        reason = event.get("reason", "")
        message = event.get(
            "message",
            event.get("note", "")
        )

        message_lower = message.lower()

        if reason == "FailedCreate" and (
            "forbidden" in message_lower
            or "violates podsecurity" in message_lower
        ):

            findings.append(
                create_finding(
                    "RT001",
                    "high",
                    "security",
                    target,
                    message,
                    "Review admission policies and permissions"
                )
            )

        elif reason == "FailedCreatePodSandBox":

            findings.append(
                create_finding(
                    "RT002",
                    "medium",
                    "availability",
                    target,
                    message,
                    "Inspect CNI and container runtime"
                )
            )

        elif reason == "FailedMount":

            findings.append(
                create_finding(
                    "RT003",
                    "medium",
                    "availability",
                    target,
                    message,
                    "Inspect volume configuration and permissions"
                )
            )

        elif reason == "Evicted":

            findings.append(
                create_finding(
                    "RT004",
                    "medium",
                    "availability",
                    target,
                    message,
                    "Inspect node resource pressure"
                )
            )

    return findings

def analyze_pods(pods):

    findings = []

    for pod in pods:

        metadata = pod.get("metadata", {})
        status = pod.get("status", {})

        namespace = metadata.get("namespace", "unknown")
        name = metadata.get("name", "unknown")

        containers = (
            status.get("containerStatuses", [])
            + status.get("initContainerStatuses", [])
            + status.get("ephemeralContainerStatuses", [])
        )

        for container in containers:

            container_name = container.get("name", "unknown")

            target = (
                f"{namespace}/Pod/"
                f"{name}/{container_name}"
            )

            state = container.get("state", {})
            last_state = container.get("lastState", {})

            waiting = state.get("waiting", {})
            terminated = state.get("terminated", {})

            previous_termination = last_state.get(
                "terminated", {}
            )

            reason = waiting.get("reason", "")
            restarts = container.get("restartCount", 0)

            if reason == "CrashLoopBackOff":

                findings.append(
                    create_finding(
                        "RT005",
                        "high",
                        "availability",
                        target,
                        "Container repeatedly crashes",
                        "Inspect container logs and configuration"
                    )
                )

            if (
                terminated.get("reason") == "OOMKilled"
                or previous_termination.get("reason") == "OOMKilled"
            ):

                findings.append(
                    create_finding(
                        "RT006",
                        "high",
                        "availability",
                        target,
                        "Container was terminated due to memory pressure",
                        "Review memory limits and resource consumption"
                    )
                )

            if restarts >= 5:

                findings.append(
                    create_finding(
                        "RT007",
                        "medium",
                        "availability",
                        target,
                        f"Container restarted {restarts} times",
                        "Investigate repeated container restarts"
                    )
                )

            if reason in (
                "ImagePullBackOff",
                "ErrImagePull",
                "ErrImageNeverPull"
            ):

                findings.append(
                    create_finding(
                        "RT008",
                        "medium",
                        "availability",
                        target,
                        f"Container image unavailable: {reason}",
                        "Verify image name, registry and pull policy"
                    )
                )

    return findings


def collect_resource(resource, context, namespace):

    command = [
        "kubectl",
        "--context", context,
        "get", resource,
        "-n", namespace,
        "-o", "json",
        "--request-timeout=10s"
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=20
    )

    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip())

    return json.loads(result.stdout)["items"]


def collect_snapshot(context, namespace):

    return {
        "events": collect_resource(
            "events", context, namespace
        ),
        "pods": collect_resource(
            "pods", context, namespace
        )
    }


def scan(snapshot, mode):

    events = snapshot["events"]
    pods = snapshot["pods"]

    if not isinstance(events, list) or not isinstance(pods, list):
        raise ValueError("Invalid snapshot format")

    findings = analyze_events(events)
    findings.extend(analyze_pods(pods))

    findings.sort(
        key=lambda item: SEVERITY[item["severity"]],
        reverse=True
    )

    counts = Counter(
        item["severity"] for item in findings
    )

    return {
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "mode": mode,
        "events_scanned": len(events),
        "pods_scanned": len(pods),
        "total_findings": len(findings),

        "summary": {
            level: counts[level]
            for level in SEVERITY
        },

        "findings": findings
    }


def print_report(report):

    print("\nKubeShield Runtime Security")
    print("=" * 60)

    print(f"Mode: {report['mode']}")
    print(f"Events scanned: {report['events_scanned']}")
    print(f"Pods scanned: {report['pods_scanned']}")

    for finding in report["findings"]:

        print(
            f"[{finding['severity'].upper()}] "
            f"{finding['rule']} | "
            f"{finding['resource']}"
        )

        print(f"  {finding['message']}")

    print("=" * 60)

    print(f"Total findings: {report['total_findings']}")

    for severity, count in report["summary"].items():
        print(f"{severity.upper()}: {count}")


def main():

    parser = argparse.ArgumentParser()

    source = parser.add_mutually_exclusive_group(
        required=True
    )

    source.add_argument("--input")
    source.add_argument("--context")

    parser.add_argument(
        "--namespace",
        default="kubeshield"
    )

    parser.add_argument(
        "--output",
        default="reports/runtime_security.json"
    )

    args = parser.parse_args()

    try:

        if args.input:

            snapshot = json.loads(
                Path(args.input).read_text(
                    encoding="utf-8"
                )
            )

            mode = "offline"

        else:

            snapshot = collect_snapshot(
                args.context,
                args.namespace
            )

            mode = "live"

        report = scan(snapshot, mode)

        print_report(report)

        output = Path(args.output)

        output.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        output.write_text(
            json.dumps(report, indent=4),
            encoding="utf-8"
        )

    except (
        OSError,
        RuntimeError,
        ValueError,
        KeyError,
        subprocess.TimeoutExpired
    ) as error:

        parser.exit(
            1,
            f"Runtime scan failed: {error}\n"
        )


if __name__ == "__main__":
    main()