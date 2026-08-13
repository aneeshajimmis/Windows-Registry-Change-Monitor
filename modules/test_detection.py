from detection_engine import (
    load_detection_rules,
    analyze_registry_change
)


rules = load_detection_rules()


change = {
    "key": r"HKLM\Software\Microsoft\Windows Defender",
    "value_name": "DisableAntiSpyware",
    "new_data": "1"
}


findings = analyze_registry_change(
    change,
    rules
)


print("========================================")
print("SECURITY CONFIGURATION TEST")
print("========================================")

print("\nFindings:")

if not findings:
    print("✓ No suspicious indicators detected.")

else:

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