import json
from pathlib import Path


def load_detection_rules():
    """
    Load detection rules from the JSON configuration file.
    """

    config_path = (
        Path(__file__).parent.parent
        / "config"
        / "detection_rules.json"
    )

    try:
        with open(
            config_path,
            "r",
            encoding="utf-8"
        ) as file:

            return json.load(file)

    except FileNotFoundError:
        print(f"Detection rules not found: {config_path}")
        return {}

    except json.JSONDecodeError as e:
        print(f"Invalid detection rules JSON: {e}")
        return {}


def calculate_severity(findings):
    """
    Calculate a risk score and severity based on
    detected suspicious indicators.
    """

    score = 0

    for finding in findings:
        score += finding.get("score", 0)

    if score >= 5:
        severity = "HIGH"

    elif score >= 3:
        severity = "MEDIUM"

    elif score >= 1:
        severity = "LOW"

    else:
        severity = "NONE"

    return score, severity


def analyze_registry_change(change, rules):
    """
    Analyze one registry change against detection rules.
    """

    findings = []

    # ----------------------------------------
    # Get registry value data
    # ----------------------------------------

    data = ""

    if "new_data" in change:
        data = str(change["new_data"])

    elif "old_data" in change:
        data = str(change["old_data"])

    data_lower = data.lower()

    key_lower = change["key"].lower()

    # ----------------------------------------
    # Build registry context
    # ----------------------------------------

    registry_context = (
        change["key"] + "\\" +
        change["value_name"]
    )

    registry_context_lower = registry_context.lower()

    # ----------------------------------------
    # Autorun registry location
    # ----------------------------------------

    if (
        "\\currentversion\\run" in key_lower
        or "\\currentversion\\runonce" in key_lower
    ):

        findings.append({
            "rule": "Autorun Registry Location",
            "indicator": change["key"],
            "reason": (
                "Registry modification affects an "
                "automatic startup location."
            ),
            "score": 1
        })

   

    # ----------------------------------------
    # Trusted application check
    # ----------------------------------------

    trusted_applications = rules.get(
        "trusted_applications",
        []
    )

    is_trusted_application = False

    for application in trusted_applications:

        if application.lower() in data_lower:

            is_trusted_application = True
            break


    # ----------------------------------------
    # Suspicious paths
    # ----------------------------------------

    if not is_trusted_application:

        for path_keyword in rules.get(
            "suspicious_path_keywords",
            []
        ):

            if path_keyword.lower() in data_lower:

                findings.append({
                    "rule": "Suspicious Path",
                    "indicator": path_keyword,
                    "reason": (
                        "Registry value references "
                        f"suspicious path pattern: "
                        f"{path_keyword}"
                    ),
                    "score": 3
                })

    # ----------------------------------------
    # Suspicious extensions
    # ----------------------------------------

    if (
        not is_trusted_application
        and not any(
            interpreter.lower() in data_lower
            for interpreter in rules.get(
                "suspicious_interpreters",
                []
            )
        )
    ):

        for extension in rules.get(
            "suspicious_extensions",
            []
        ):

            if extension.lower() in data_lower:

                findings.append({
                    "rule": "Suspicious Extension",
                    "indicator": extension,
                    "reason": (
                        f"Registry value references "
                        f"executable or script type: "
                        f"{extension}"
                    ),
                    "score": 1
                })

    # ----------------------------------------
    # Security-related registry changes
    # ----------------------------------------

    security_keyword_matches = []

    for keyword in rules.get(
        "sensitive_registry_keywords",
        []
    ):

        if keyword.lower() in registry_context_lower:

            security_keyword_matches.append(keyword)

    if security_keyword_matches:

        matched_keywords = ", ".join(
            security_keyword_matches
        )

        findings.append({
            "rule": "Security Configuration Change",
            "indicator": matched_keywords,
            "reason": (
                "Registry change references "
                "security-related component(s): "
                f"{matched_keywords}"
            ),
            "score": 3
        })

    # ----------------------------------------
    # Shell replacement detection
    # ----------------------------------------

    shell_keyword_matches = []

    for keyword in rules.get(
        "shell_replacement_keywords",
        []
    ):

        if keyword.lower() in registry_context_lower:

            shell_keyword_matches.append(
                keyword
            )

    if shell_keyword_matches:

        matched_keywords = ", ".join(
            shell_keyword_matches
        )

        findings.append({
            "rule": "Shell Replacement",
            "indicator": matched_keywords,
            "reason": (
                "Registry change references a "
                "Windows shell or user initialization "
                "location: "
                f"{matched_keywords}"
            ),
            "score": 3
        })

    # ----------------------------------------
    # Command interpreters
    # ----------------------------------------

    for interpreter in rules.get(
        "suspicious_interpreters",
        []
    ):

        if interpreter.lower() in data_lower:

            findings.append({
                "rule": "Command Interpreter",
                "indicator": interpreter,
                "reason": (
                    f"Registry value launches command "
                    f"interpreter: {interpreter}"
                ),
                "score": 3
            })

    return findings


def analyze_changes(changes, rules):
    """
    Analyze all registry changes.
    """

    detections = []

    for change_type in [
        "added",
        "modified",
        "deleted"
    ]:

        for change in changes.get(
            change_type,
            []
        ):

            findings = analyze_registry_change(
                change,
                rules
            )

            if findings:

                risk_score, severity = calculate_severity(
                    findings
                )

                detections.append({
                    "change_type": change_type.upper(),
                    "key": change["key"],
                    "value_name": change["value_name"],
                    "findings": findings,
                    "risk_score": risk_score,
                    "severity": severity
                })

    return detections


def display_detections(detections):
    """
    Display suspicious registry detections.
    """

    print("\n========================================")
    print("SECURITY DETECTION RESULTS")
    print("========================================")

    if not detections:

        print("\n✓ No suspicious registry changes detected.")

        return

    print(
        f"\n⚠ Suspicious changes detected: "
        f"{len(detections)}"
    )

    for detection in detections:

        print("\n----------------------------------------")

        print(
            f"Change Type : "
            f"{detection['change_type']}"
        )

        print(
            f"Key         : "
            f"{detection['key']}"
        )

        print(
            f"Value Name  : "
            f"{detection['value_name']}"
        )

        print(
            f"Severity    : "
            f"{detection['severity']}"
        )

        print(
            f"Risk Score  : "
            f"{detection['risk_score']}"
        )

        print("\nIndicators:")

        for finding in detection["findings"]:

            print(
                f"  - {finding['rule']}: "
                f"{finding['indicator']}"
            )

            print(
                f"    Score: "
                f"{finding['score']}"
            )

            print(
                f"    Reason: "
                f"{finding['reason']}"
            )


if __name__ == "__main__":

    rules = load_detection_rules()

    if not rules:
        exit()

    print("Detection rules loaded successfully.")

    test_change = {
        "key": (
            "HKLM\\Software\\Microsoft\\Windows Defender"
        ),
        "value_name": "SecurityTest",
        "new_data": "1"
    }

    findings = analyze_registry_change(
        test_change,
        rules
    )

    risk_score, severity = calculate_severity(
        findings
    )

    print("\n========================================")
    print("RISK SCORING TEST")
    print("========================================")

    print(f"\nRisk Score : {risk_score}")
    print(f"Severity   : {severity}")

    print("\nIndicators:")

    for finding in findings:

        print(
            f"- {finding['rule']}"
        )

        print(
            f"  Score: {finding['score']}"
        )

        print(
            f"  Reason: {finding['reason']}"
        )