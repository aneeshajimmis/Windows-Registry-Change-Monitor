from modules.baseline_manager import load_baseline


from modules.registry_monitor import (
    load_registry_configuration,
    collect_registry_data
)

from modules.detection_engine import (
    load_detection_rules,
    analyze_changes,
    display_detections
)

from modules.alert_manager import log_all_alerts
from modules.report_generator import generate_report



def compare_registry_states(previous_state, current_registry):
    """
    Compare two registry snapshots.

    The function supports both:

    1. The stored baseline format:
       {
           "created_at": "...",
           "registry": {...}
       }

    2. A raw registry snapshot:
       {
           "HKCU\\...": {...}
       }

    Detects:
        - Added values
        - Deleted values
        - Modified values
    """

    changes = {
        "added": [],
        "modified": [],
        "deleted": []
    }

    # ----------------------------------------
    # Get previous registry state
    # ----------------------------------------

    if "registry" in previous_state:

        previous_registry = previous_state.get(
            "registry",
            {}
        )

    else:

        previous_registry = previous_state

    # ----------------------------------------
    # Check current registry keys
    # ----------------------------------------

    for key_path, current_values in current_registry.items():

        previous_values = previous_registry.get(
            key_path,
            {}
        )

        # ------------------------------------
        # Check for added or modified values
        # ------------------------------------

        for value_name, current_info in current_values.items():

            if value_name not in previous_values:

                changes["added"].append({
                    "key": key_path,
                    "value_name": value_name,
                    "new_data": current_info["data"],
                    "type": current_info["type"]
                })

            else:

                previous_info = previous_values[
                    value_name
                ]

                # ----------------------------
                # Detect modified values
                # ----------------------------

                if (
                    current_info["data"]
                    != previous_info["data"]

                    or

                    current_info["type"]
                    != previous_info["type"]
                ):

                    changes["modified"].append({
                        "key": key_path,
                        "value_name": value_name,
                        "old_data": previous_info["data"],
                        "new_data": current_info["data"],
                        "old_type": previous_info["type"],
                        "new_type": current_info["type"]
                    })

        # ------------------------------------
        # Check for deleted values
        # ------------------------------------

        for value_name, previous_info in previous_values.items():

            if value_name not in current_values:

                changes["deleted"].append({
                    "key": key_path,
                    "value_name": value_name,
                    "old_data": previous_info["data"],
                    "type": previous_info["type"]
                })

    # ----------------------------------------
    # Check for completely deleted keys
    # ----------------------------------------

    for key_path, previous_values in previous_registry.items():

        if key_path not in current_registry:

            for value_name, previous_info in previous_values.items():

                changes["deleted"].append({
                    "key": key_path,
                    "value_name": value_name,
                    "old_data": previous_info["data"],
                    "type": previous_info["type"]
                })

    return changes


def display_changes(changes):
    """
    Display detected registry changes.
    """

    print("\n========================================")
    print("REGISTRY INTEGRITY CHECK")
    print("========================================")

    added = changes["added"]
    modified = changes["modified"]
    deleted = changes["deleted"]

    print(f"\nAdded    : {len(added)}")
    print(f"Modified : {len(modified)}")
    print(f"Deleted  : {len(deleted)}")

    if not added and not modified and not deleted:

        print("\n✓ No registry changes detected.")

        return

    if added:

        print("\n--- ADDED VALUES ---")

        for change in added:

            print(f"\nKey        : {change['key']}")
            print(f"Value Name : {change['value_name']}")
            print(f"New Data   : {change['new_data']}")

    if modified:

        print("\n--- MODIFIED VALUES ---")

        for change in modified:

            print(f"\nKey        : {change['key']}")
            print(f"Value Name : {change['value_name']}")
            print(f"Old Data   : {change['old_data']}")
            print(f"New Data   : {change['new_data']}")

    if deleted:

        print("\n--- DELETED VALUES ---")

        for change in deleted:

            print(f"\nKey        : {change['key']}")
            print(f"Value Name : {change['value_name']}")
            print(f"Old Data   : {change['old_data']}")


if __name__ == "__main__":

    # Load the baseline
    baseline = load_baseline()

    if baseline is None:
        exit()

    print("Baseline loaded successfully.")

    print(
        f"Baseline created at: "
        f"{baseline.get('created_at', 'Unknown')}"
    )

    # Load registry monitoring configuration
    configuration = load_registry_configuration()

    # Collect the current registry state
    current_registry = collect_registry_data(
        configuration
    )

    # Compare baseline with current registry
    changes = compare_registry_states(
        baseline,
        current_registry
    )

    # Display the results
    display_changes(changes)

    # Load security detection rules
    rules = load_detection_rules()

    # Analyze detected changes
    detections = analyze_changes(
        changes,
        rules
    )

    # Display security detections
    display_detections(detections)

    # Save security detections to the alert log
    log_all_alerts(detections)

    # Generate structured security report
    generate_report(detections)