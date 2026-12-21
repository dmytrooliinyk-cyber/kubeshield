import argparse
import json

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import yaml


SEVERITY_WEIGHTS = {
    "critical": 25,
    "high": 15,
    "medium": 7,
    "low": 3
}


def create_finding(rule, severity, resource,
                   container, message, recommendation):

    return {
        "rule": rule,
        "severity": severity,
        "resource": resource,
        "container": container,
        "message": message,
        "recommendation": recommendation
    }


def extract_pod_spec(document):

    kind = document.get("kind", "")
    spec = document.get("spec", {})

    if kind == "Pod":
        return spec

    if kind in [
        "Deployment",
        "StatefulSet",
        "DaemonSet",
        "ReplicaSet",
        "Job"
    ]:
        return spec.get("template", {}).get("spec")

    if kind == "CronJob":
        return (
            spec.get("jobTemplate", {})
            .get("spec", {})
            .get("template", {})
            .get("spec")
        )

    return None


def audit_container(resource, container, pod_spec):

    findings = []

    name = container.get("name", "unknown")

    pod_security = pod_spec.get(
        "securityContext", {}
    )

    security = container.get(
        "securityContext", {}
    )

    def add(rule, severity, message, recommendation):

        findings.append(
            create_finding(
                rule,
                severity,
                resource,
                name,
                message,
                recommendation
            )
        )

    run_as_non_root = security.get(
        "runAsNonRoot",
        pod_security.get("runAsNonRoot", False)
    )

    run_as_user = security.get(
        "runAsUser",
        pod_security.get("runAsUser")
    )

    if run_as_user == 0 or run_as_non_root is not True:
        add(
            "KS001",
            "high",
            "Non-root execution is not enforced",
            "Set runAsNonRoot: true and use a non-root UID"
        )

    if security.get("privileged", False):

        add(
            "KS002",
            "critical",
            "Container runs in privileged mode",
            "Set privileged: false"
        )

    if security.get(
        "allowPrivilegeEscalation", True
    ):

        add(
            "KS003",
            "high",
            "Privilege escalation is allowed",
            "Set allowPrivilegeEscalation: false"
        )

    if not security.get(
        "readOnlyRootFilesystem", False
    ):

        add(
            "KS004",
            "medium",
            "Root filesystem is writable",
            "Set readOnlyRootFilesystem: true"
        )

    capabilities = security.get(
        "capabilities", {}
    )

    dropped = capabilities.get("drop", [])

    added = capabilities.get("add", [])

    if "ALL" not in dropped:

        add(
            "KS005",
            "high",
            "Default Linux capabilities are retained",
            "Drop ALL unnecessary capabilities"
        )

    if added:

        add(
            "KS006",
            "high",
            f"Additional capabilities requested: {added}",
            "Remove unnecessary added capabilities"
        )

    seccomp = security.get(
        "seccompProfile",
        pod_security.get("seccompProfile", {})
    )

    if seccomp.get("type") not in [
        "RuntimeDefault",
        "Localhost"
    ]:

        add(
            "KS007",
            "high",
            "Secure seccomp profile is not configured",
            "Set seccompProfile.type: RuntimeDefault"
        )

    resources = container.get("resources", {})

    resource_requests = resources.get("requests", {})
    limits = resources.get("limits", {})

    if not resource_requests.get("cpu") or not resource_requests.get("memory"):

        add(
            "KS008",
            "medium",
            "CPU or memory requests are missing",
            "Configure CPU and memory requests"
        )

    if not limits.get("cpu") or not limits.get("memory"):

        add(
            "KS009",
            "medium",
            "CPU or memory limits are missing",
            "Configure CPU and memory limits"
        )

    image = container.get("image", "")

    image_name = image.rsplit("/", 1)[-1]

    if "@sha256:" not in image and (
        ":" not in image_name
        or image_name.endswith(":latest")
    ):

        add(
            "KS010",
            "medium",
            "Image uses an implicit or explicit latest tag",
            "Use a specific image version or digest"
        )

    return findings


def audit_document(document):

    findings = []

    if not isinstance(document, dict):
        return findings

    pod_spec = extract_pod_spec(document)

    if pod_spec is None:
        return findings

    kind = document.get("kind", "Unknown")

    metadata = document.get("metadata", {})

    name = metadata.get("name", "unknown")

    resource = f"{kind}/{name}"

    def add(rule, severity, message, recommendation):

        findings.append(
            create_finding(
                rule,
                severity,
                resource,
                None,
                message,
                recommendation
            )
        )

    if pod_spec.get("hostNetwork", False):

        add(
            "KS011",
            "high",
            "Pod shares the host network namespace",
            "Disable hostNetwork unless strictly required"
        )

    if pod_spec.get("hostPID", False):

        add(
            "KS012",
            "high",
            "Pod shares the host PID namespace",
            "Set hostPID: false"
        )

    if pod_spec.get("hostIPC", False):

        add(
            "KS013",
            "high",
            "Pod shares the host IPC namespace",
            "Set hostIPC: false"
        )

    if pod_spec.get(
        "automountServiceAccountToken", True
    ):

        add(
            "KS014",
            "medium",
            "Service account token mount is not explicitly disabled",
            "Disable token automount when Kubernetes API access is unnecessary"
        )

    for volume in pod_spec.get("volumes", []):

        if "hostPath" in volume:

            add(
                "KS015",
                "high",
                f"HostPath volume detected: {volume.get('name')}",
                "Avoid direct host filesystem mounts"
            )

    containers = (
        pod_spec.get("containers", [])
        + pod_spec.get("initContainers", [])
        + pod_spec.get("ephemeralContainers", [])
    )

    for container in containers:

        findings.extend(
            audit_container(
                resource,
                container,
                pod_spec
            )
        )

    return findings


def discover_files(path):

    path = Path(path)

    if path.is_file():
        return [path]

    if not path.is_dir():
        raise FileNotFoundError(path)

    return sorted(
        list(path.rglob("*.yaml"))
        + list(path.rglob("*.yml"))
    )


def scan_path(path):

    findings = []
    errors = []

    scanned_resources = 0

    files = discover_files(path)

    for file in files:

        try:

            with file.open(
                encoding="utf-8-sig"
            ) as stream:

                documents = list(
                    yaml.safe_load_all(stream)
                )

            for document in documents:

                if not isinstance(document, dict):
                    continue

                if extract_pod_spec(document) is None:
                    continue

                scanned_resources += 1

                results = audit_document(document)

                for result in results:
                    result["file"] = str(file)

                findings.extend(results)

        except (OSError, yaml.YAMLError) as error:

            errors.append({
                "file": str(file),
                "error": str(error)
            })

    summary = Counter(
        finding["severity"]
        for finding in findings
    )

    penalty = sum(
        SEVERITY_WEIGHTS[finding["severity"]]
        for finding in findings
    )

    maximum = max(scanned_resources, 1) * 100

    score = round(
        max(0, 100 - penalty / maximum * 100),
        2
    ) if scanned_resources else None

    return {
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "target": str(path),

        "scanned_files": len(files),

        "scanned_resources": scanned_resources,

        "security_score": score,

        "total_findings": len(findings),

        "summary": {
            level: summary.get(level, 0)
            for level in SEVERITY_WEIGHTS
        },

        "findings": findings,

        "scan_errors": errors
    }


def print_report(report):

    print("\nKubeShield Security Auditor")
    print("=" * 60)

    print(f"Target: {report['target']}")

    print(f"Files: {report['scanned_files']}")

    print(f"Resources: {report['scanned_resources']}")

    print(f"Security score: {report['security_score']}")

    print(f"Findings: {report['total_findings']}")

    print("\nSeverity summary:")

    for severity, count in report["summary"].items():

        print(f"  {severity.upper()}: {count}")

    for finding in report["findings"]:

        print("\n" + "-" * 60)

        print(
            f"[{finding['severity'].upper()}] "
            f"{finding['rule']}"
        )

        print(f"Resource: {finding['resource']}")

        print(f"Container: {finding['container']}")

        print(f"Problem: {finding['message']}")

        print(
            f"Recommendation: "
            f"{finding['recommendation']}"
        )

    for error in report["scan_errors"]:

        print(f"SCAN ERROR: {error}")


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
        description="KubeShield Kubernetes Security Auditor"
    )

    parser.add_argument(
        "--path",
        default="kubernetes"
    )

    parser.add_argument(
        "--output",
        default="reports/security_audit.json"
    )

    parser.add_argument(
        "--fail-on",
        choices=[
            "critical",
            "high",
            "medium",
            "low",
            "none"
        ],
        default="none"
    )

    args = parser.parse_args()

    try:

        report = scan_path(args.path)

        print_report(report)

        save_report(report, args.output)

    except Exception as error:

        print(f"ERROR: {error}")

        raise SystemExit(2)

    if report["scan_errors"]:
        raise SystemExit(2)

    if report["scanned_resources"] == 0:
        raise SystemExit(2)

    if args.fail_on != "none":

        threshold = SEVERITY_WEIGHTS[args.fail_on]

        for finding in report["findings"]:

            weight = SEVERITY_WEIGHTS[
                finding["severity"]
            ]

            if weight >= threshold:
                raise SystemExit(1)

    raise SystemExit(0)