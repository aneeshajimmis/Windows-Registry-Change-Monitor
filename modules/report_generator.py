import json
from pathlib import Path
from datetime import datetime


def get_report_path():
    """
    Return the path where the registry security report
    will be stored.
    """

    return (
        Path(__file__).parent.parent
        / "data"
        / "registry_report.json"
    )


def load_existing_report():
    """
    Load the existing historical security report.

    Returns an empty report structure if the report
    does not exist or contains invalid JSON.
    """

    report_path = get_report_path()

    if not report_path.exists():

        return {
            "generated_at": None,
            "total_detections": 0,
            "summary": {
                "high": 0,
                "medium": 0,
                "low": 0,
                "detection_rules": {}
            },
            "detections": []
        }

    try:

        with open(
            report_path,
            "r",
            encoding="utf-8"
        ) as file:

            report = json.load(file)

        if not isinstance(report, dict):

            return {
                "generated_at": None,
                "total_detections": 0,
                "summary": {
                    "high": 0,
                    "medium": 0,
                    "low": 0,
                    "detection_rules": {}
                },
                "detections": []
            }

        return report

    except (
        json.JSONDecodeError,
        OSError
    ):

        print(
            "Warning: Existing report could not be loaded."
        )

        return {
            "generated_at": None,
            "total_detections": 0,
            "summary": {
                "high": 0,
                "medium": 0,
                "low": 0,
                "detection_rules": {}
            },
            "detections": []
        }


def build_summary(detections):
    """
    Build a summary of all historical detections.
    """

    summary = {
        "high": 0,
        "medium": 0,
        "low": 0,
        "detection_rules": {}
    }

    for detection in detections:

        severity = detection.get(
            "severity",
            "NONE"
        ).lower()

        if severity in [
            "high",
            "medium",
            "low"
        ]:

            summary[severity] += 1

        for finding in detection.get(
            "findings",
            []
        ):

            rule = finding.get(
                "rule",
                "Unknown"
            )

            summary["detection_rules"][rule] = (
                summary["detection_rules"].get(
                    rule,
                    0
                ) + 1
            )

    return summary


def generate_report(detections):
    """
    Add new detections to the historical registry
    security report.
    """

    existing_report = load_existing_report()

    historical_detections = existing_report.get(
        "detections",
        []
    )

    historical_detections.extend(
        detections
    )

    report = {
        "generated_at": datetime.now().isoformat(),

        "total_detections": len(
            historical_detections
        ),

        "summary": build_summary(
            historical_detections
        ),

        "detections": historical_detections
    }

    report_path = get_report_path()

    with open(
        report_path,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            report,
            file,
            indent=4
        )

    print("\n========================================")
    print("REGISTRY SECURITY REPORT")
    print("========================================")

    print(
        "Report generated successfully."
    )

    print(
        f"Location: {report_path}"
    )

    print(
        f"Total historical detections: "
        f"{report['total_detections']}"
    )

    summary = report["summary"]

    print(
        f"High Risk   : "
        f"{summary['high']}"
    )

    print(
        f"Medium Risk : "
        f"{summary['medium']}"
    )

    print(
        f"Low Risk    : "
        f"{summary['low']}"
    )


if __name__ == "__main__":

    print(
        "Report Generator module loaded successfully."
    )