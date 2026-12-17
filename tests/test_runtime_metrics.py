import json

from pathlib import Path

from scripts.runtime_metrics import RuntimeMetrics


def test_empty_snapshot():

    metrics = RuntimeMetrics()

    metrics.update({
        "events": [],
        "pods": []
    })

    value = metrics.registry.get_sample_value(
        "kubeshield_runtime_findings",
        {
            "severity": "high",
            "mode": "offline"
        }
    )

    assert value == 0


def test_sample_findings():

    metrics = RuntimeMetrics()

    snapshot = json.loads(
        Path("examples/runtime-sample.json").read_text(
            encoding="utf-8"
        )
    )

    metrics.update(snapshot)

    value = metrics.registry.get_sample_value(
        "kubeshield_runtime_findings",
        {
            "severity": "high",
            "mode": "offline"
        }
    )

    assert value == 3


def test_scan_success():

    metrics = RuntimeMetrics()

    metrics.update({
        "events": [],
        "pods": []
    })

    value = metrics.registry.get_sample_value(
        "kubeshield_runtime_scan_success",
        {"mode": "offline"}
    )

    assert value == 1


def test_failed_scan():

    metrics = RuntimeMetrics()

    metrics.mark_failure()

    value = metrics.registry.get_sample_value(
        "kubeshield_runtime_scan_success",
        {"mode": "offline"}
    )

    assert value == 0