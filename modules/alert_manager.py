from pathlib import Path
from datetime import datetime


def get_alert_log_path():
    """
    Return the path where security alerts are stored.
    """

    return (
        Path(__file__).parent.parent
        / "data"
        / "alerts.log"
    )


def log_alert(detection):
    """
    Write a security detection to the alert log.
    """

    alert_path = get_alert_log_path()

    timestamp = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    lines = []

    lines.append("=" * 60)
    lines.append("REGISTRY SECURITY ALERT")
    lines.append("=" * 60)

    lines.append(
        f"Timestamp   : {timestamp}"
    )

    lines.append(
        f"Severity    : {detection['severity']}"
    )

    lines.append(
        f"Risk Score  : {detection['risk_score']}"
    )

    lines.append(
        f"Change Type : {detection['change_type']}"
    )

    lines.append(
        f"Registry Key: {detection['key']}"
    )

    lines.append(
        f"Value Name  : {detection['value_name']}"
    )

    lines.append("")
    lines.append("Indicators:")

    for finding in detection["findings"]:

        lines.append(
            f"- {finding['rule']}"
        )

        lines.append(
            f"  Indicator: {finding['indicator']}"
        )

        lines.append(
            f"  Score: {finding['score']}"
        )

        lines.append(
            f"  Reason: {finding['reason']}"
        )

    lines.append("")

    with open(
        alert_path,
        "a",
        encoding="utf-8"
    ) as file:

        file.write(
            "\n".join(lines)
        )

        file.write("\n")


def log_all_alerts(detections):
    """
    Write all detected security events to the alert log.
    """

    for detection in detections:

        log_alert(detection)


if __name__ == "__main__":

    print(
        "Alert Manager module loaded successfully."
    )