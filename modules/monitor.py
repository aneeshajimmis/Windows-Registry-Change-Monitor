import json
import time
from pathlib import Path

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

from modules.integrity_checker import (
    load_baseline,
    compare_registry_states
)

from modules.change_logger import log_all_changes


# ----------------------------------------
# Monitoring settings
# ----------------------------------------

def load_monitor_interval():
    """
    Load the monitoring interval from configuration.
    """

    config_path = (
        Path(__file__).parent.parent
        / "config"
        / "monitor_config.json"
    )

    try:

        with open(
            config_path,
            "r",
            encoding="utf-8"
        ) as file:

            configuration = json.load(file)

        interval = configuration.get(
            "monitor_interval",
            10
        )

        if not isinstance(interval, int) or interval <= 0:

            print(
                "Invalid monitoring interval. "
                "Using 10 seconds."
            )

            return 10

        return interval

    except FileNotFoundError:

        print(
            "Monitoring configuration not found. "
            "Using 10 seconds."
        )

        return 10

    except json.JSONDecodeError:

        print(
            "Invalid monitoring configuration. "
            "Using 10 seconds."
        )

        return 10


# ----------------------------------------
# Continuous monitoring
# ----------------------------------------

def monitor_registry():
    """
    Continuously monitor registry changes.

    The original baseline is kept as the trusted
    reference for integrity checking.

    The previous registry scan is used to detect
    ADD, MODIFY and DELETE events accurately.
    """
    monitor_interval = load_monitor_interval()

    print("\n========================================")
    print("WINDOWS REGISTRY CONTINUOUS MONITOR")
    print("========================================")

    print(
        f"\nMonitoring interval: "
        f"{monitor_interval} seconds"
    )

    # ----------------------------------------
    # Load configuration
    # ----------------------------------------

    configuration = load_registry_configuration()

    # ----------------------------------------
    # Load trusted baseline
    # ----------------------------------------

    baseline = load_baseline()

    if not baseline:

        print(
            "\nERROR: Baseline could not be loaded."
        )

        return

    # ----------------------------------------
    # Load detection rules
    # ----------------------------------------

    rules = load_detection_rules()

    if not rules:

        print(
            "\nERROR: Detection rules could "
            "not be loaded."
        )

        return

    # ----------------------------------------
    # Capture initial registry state
    # ----------------------------------------

    previous_registry = collect_registry_data(
        configuration
    )

    print(
        "\nBaseline loaded successfully."
    )

    print(
        "Detection rules loaded successfully."
    )

    print(
        "Initial registry state captured."
    )

    print(
        "\nMonitoring started."
    )

    print(
        "\nPress CTRL+C to stop monitoring."
    )

    # ----------------------------------------
    # Continuous monitoring loop
    # ----------------------------------------

    try:

        while True:

            print(
                "\n----------------------------------------"
            )

            print(
                "Checking registry..."
            )

            # --------------------------------
            # Collect current registry state
            # --------------------------------

            current_registry = (
                collect_registry_data(
                    configuration
                )
            )

            # --------------------------------
            # Compare previous scan with
            # current scan
            # --------------------------------

            changes = compare_registry_states(
                previous_registry,
                current_registry
            )

            total_changes = (
                len(changes.get("added", []))
                + len(changes.get("modified", []))
                + len(changes.get("deleted", []))
            )

            # --------------------------------
            # No changes
            # --------------------------------

            if total_changes == 0:

                print(
                    "✓ No registry changes detected."
                )

            else:

                print(
                    f"⚠ Registry changes detected: "
                    f"{total_changes}"
                )

                # --------------------------------
                # Log ALL registry changes
                # --------------------------------

                log_all_changes(
                    changes
                )

                # --------------------------------
                # Analyze security significance
                # --------------------------------

                detections = analyze_changes(
                    changes,
                    rules
                )

                # --------------------------------
                # Display security detections
                # --------------------------------

                display_detections(
                    detections
                )

                # --------------------------------
                # Save security alerts
                # --------------------------------

                log_all_alerts(
                    detections
                )

                # --------------------------------
                # Generate security report
                # --------------------------------

                generate_report(
                    detections
                )

            # --------------------------------
            # Current state becomes the
            # previous state for next scan
            # --------------------------------

            previous_registry = (
                current_registry
            )

            print(
                f"\nNext check in "
                f"{monitor_interval} seconds..."
            )

            time.sleep(
                monitor_interval
            )

    except KeyboardInterrupt:

        print(
            "\n\nMonitoring stopped by user."
        )


# ----------------------------------------
# Main
# ----------------------------------------

if __name__ == "__main__":

    monitor_registry()