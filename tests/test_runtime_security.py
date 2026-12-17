import json

from pathlib import Path

from scripts import runtime_security as detector


def test_empty_snapshot():

    result = detector.scan(
        {
            "events": [],
            "pods": []
        },
        "offline"
    )

    assert result["total_findings"] == 0


def test_policy_violation():

    events = [
        {
            "reason": "FailedCreate",
            "message": "Pod creation forbidden"
        }
    ]

    findings = detector.analyze_events(events)

    assert len(findings) == 1
    assert findings[0]["rule"] == "RT001"
    assert findings[0]["severity"] == "high"


def test_normal_event():

    events = [
        {
            "reason": "Scheduled",
            "message": "Pod successfully scheduled"
        }
    ]

    findings = detector.analyze_events(events)

    assert len(findings) == 0


def test_healthy_container():

    pods = [
        {
            "metadata": {
                "name": "healthy-pod"
            },
            "status": {
                "containerStatuses": [
                    {
                        "name": "api",
                        "restartCount": 0,
                        "state": {
                            "running": {}
                        }
                    }
                ]
            }
        }
    ]

    assert detector.analyze_pods(pods) == []


def test_oom_detection():

    pods = [
        {
            "status": {
                "containerStatuses": [
                    {
                        "name": "api",
                        "restartCount": 1,
                        "lastState": {
                            "terminated": {
                                "reason": "OOMKilled"
                            }
                        }
                    }
                ]
            }
        }
    ]

    findings = detector.analyze_pods(pods)

    assert len(findings) == 1
    assert findings[0]["rule"] == "RT006"


def test_sample_snapshot():

    snapshot = json.loads(
        Path("examples/runtime-sample.json").read_text(
            encoding="utf-8"
        )
    )

    result = detector.scan(snapshot, "offline")

    assert result["total_findings"] == 5

    assert result["summary"]["high"] == 3
    assert result["summary"]["medium"] == 2

    assert result["mode"] == "offline"