import json
import hashlib
from pathlib import Path
from datetime import datetime


def get_baseline_path():
    """
    Return the location where the registry baseline will be stored.
    """

    return (
        Path(__file__).parent.parent
        / "data"
        / "baseline.json"
    )


def calculate_registry_hash(registry_data):
    """
    Calculate a SHA-256 hash of the registry data.

    The registry data is serialized in a deterministic format
    so the same registry state produces the same hash.
    """

    registry_json = json.dumps(
        registry_data,
        sort_keys=True,
        separators=(",", ":")
    )

    return hashlib.sha256(
        registry_json.encode("utf-8")
    ).hexdigest()


def create_baseline(registry_data):
    """
    Save the current registry state as a baseline.

    A SHA-256 integrity hash is stored alongside
    the registry snapshot.

    Args:
        registry_data: Dictionary containing registry information.
    """

    integrity_hash = calculate_registry_hash(
        registry_data
    )

    baseline = {
        "created_at": datetime.now().isoformat(),
        "integrity_hash": integrity_hash,
        "registry": registry_data
    }

    baseline_path = get_baseline_path()

    with open(
        baseline_path,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            baseline,
            file,
            indent=4
        )

    print("\n========================================")
    print("BASELINE CREATED")
    print("========================================")

    print(
        f"Baseline saved to: {baseline_path}"
    )

    print(
        f"Integrity SHA-256: {integrity_hash}"
    )


def load_baseline():
    """
    Load the previously created registry baseline
    and verify its integrity hash.
    """

    baseline_path = get_baseline_path()

    if not baseline_path.exists():

        print("No baseline found.")

        return None

    try:

        with open(
            baseline_path,
            "r",
            encoding="utf-8"
        ) as file:

            baseline = json.load(file)

        registry_data = baseline.get(
            "registry",
            {}
        )

        stored_hash = baseline.get(
            "integrity_hash"
        )

        # ----------------------------------------
        # Verify baseline integrity
        # ----------------------------------------

        if stored_hash:

            calculated_hash = calculate_registry_hash(
                registry_data
            )

            if stored_hash != calculated_hash:

                print(
                    "\nWARNING: Baseline integrity "
                    "verification failed."
                )

                print(
                    f"Stored hash    : {stored_hash}"
                )

                print(
                    f"Calculated hash: {calculated_hash}"
                )

                return None

            print(
                "Baseline integrity verified."
            )

        else:

            print(
                "Warning: Baseline does not contain "
                "an integrity hash."
            )

        return baseline

    except json.JSONDecodeError as e:

        print(
            f"Invalid baseline file: {e}"
        )

        return None