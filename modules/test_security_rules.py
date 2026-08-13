from detection_engine import (
    load_detection_rules,
    analyze_registry_change,
    calculate_severity
)


rules = load_detection_rules()


print("========================================")
print("SECURITY CONFIGURATION TEST")
print("========================================")


change = {
    "key": r"HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System",
    "value_name": "UAC",
    "new_data": "0"
}


findings = analyze_registry_change(
    change,
    rules
)


risk_score, severity = calculate_severity(
    findings
)


print("\nFindings:")

for finding in findings:

    print(
        f"- {finding['rule']}"
    )

    print(
        f"  Indicator: "
        f"{finding['indicator']}"
    )

    print(
        f"  Score: "
        f"{finding['score']}"
    )

    print(
        f"  Reason: "
        f"{finding['reason']}"
    )


print("\nRisk Score :", risk_score)
print("Severity   :", severity)