import argparse
import json
import time

from pathlib import Path

from prometheus_client import(
    CollectorRegistry,
    Gauge,
    start_http_server
)

from scripts import runtime_security

class RuntimeMetrics:
    def __init__(self, mode="offline"):

        self.mode = mode
        self.registry = CollectorRegistry()
        self.findings = Gauge(
            "kubeshield_runtime_findings",
            "Nuber of runtime findings by severity",
            ["severity", "mode"],
            registry=self.registry

        )
        self.events = Gauge(
            "kubeshield_runtime_events_scanned",
            "Number of events in the scanned snapshot",
            ["mode"],
            registry=self.registry
        )
        self.pods = Gauge(
            "kubeshield_runtime_pods_scanned",
            "Number of pods in the scanned snapshot",
            ["mode"],
            registry=self.registry
        )
        self.success = Gauge(
            "kubeshield_runtime_scan_success",
            "Whether the latest scan succeeded",
            ["mode"],
            registry=self.registry            
        )
        self.last_success = Gauge(
            "kubeshield_runtime_last_success_timestamp_seconds",
            "Timestamp of the latest successful scan",
            ["mode"],
            registry=self.registry
        )

        self.success.labels(mode=self.mode).set(0)

    def update(self, snapshot):
        report = runtime_security.scan(
            snapshot,
            self.mode
        )
        for severity, count in report["summary"].items():
            self.findings.labels(
                severity=severity,
                mode=self.mode
            ).set(count)

        self.events.labels(
            mode=self.mode
        ).set(report["events_scanned"])
        self.pods.labels(
            mode=self.mode
        ).set(report["pods_scanned"])
        self.last_success.labels(
            mode=self.mode
        ).set(time.time())
        self.success.labels(
            mode=self.mode
        ).set(1)
        return report
    def mark_failure(self):
        self.success.labels(
            mode=self.mode
        ).set(0)

def main():

    parser = argparse.ArgumentParser()

    source = parser.add_mutually_exclusive_group(required=True)

    source.add_argument("--input")
    source.add_argument("--context")

    parser.add_argument("--namespace", default="kubeshield")
    parser.add_argument("--port", type=int, default=9108)
    parser.add_argument("--listen", default="127.0.0.1")
    parser.add_argument("--interval", type=int, default=10)

    args = parser.parse_args()

    if args.interval <= 0:
        parser.error("Interval must be positive")

    mode = "offline" if args.input else "live"

    metrics = RuntimeMetrics(mode)

    start_http_server(
        args.port,
        addr=args.listen,
        registry=metrics.registry
    )

    print(f"KubeShield Metrics Exporter started: {mode}")

    while True:

        try:

            if args.input:
                snapshot = json.loads(
                    Path(args.input).read_text(encoding="utf-8")
                )
            else:
                snapshot = runtime_security.collect_snapshot(
                    args.context,
                    args.namespace
                )

            report = metrics.update(snapshot)

            print(f"Scan completed: {report['total_findings']} findings")

        except Exception as error:

            metrics.mark_failure()
            print(f"Scan failed: {error}")

        time.sleep(args.interval)


if __name__ == "__main__":
    main()
