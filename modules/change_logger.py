from pathlib import Path
from datetime import datetime


def get_change_log_path():
    """
    Return the path where registry changes are logged.
    """

    return (
        Path(__file__).parent.parent
        / "data"
        / "registry_changes.log"
    )


def log_change(change_type, change):
    """
    Log a registry change with timestamp,
    old value and new value.
    """

    log_path = get_change_log_path()

    timestamp = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    lines = []

    lines.append("=" * 60)
    lines.append("REGISTRY CHANGE")
    lines.append("=" * 60)

    lines.append(
        f"Timestamp   : {timestamp}"
    )

    lines.append(
        f"Change Type : {change_type.upper()}"
    )

    lines.append(
        f"Registry Key: {change.get('key', '')}"
    )

    lines.append(
        f"Value Name  : {change.get('value_name', '')}"
    )

    if change_type == "added":

        lines.append(
            f"Old Value   : <NOT PRESENT>"
        )

        lines.append(
            f"New Value   : {change.get('new_data', '')}"
        )

    elif change_type == "modified":

        lines.append(
            f"Old Value   : {change.get('old_data', '')}"
        )

        lines.append(
            f"New Value   : {change.get('new_data', '')}"
        )

    elif change_type == "deleted":

        lines.append(
            f"Old Value   : {change.get('old_data', '')}"
        )

        lines.append(
            f"New Value   : <DELETED>"
        )

    lines.append("")

    with open(
        log_path,
        "a",
        encoding="utf-8"
    ) as file:

        file.write(
            "\n".join(lines)
        )

        file.write("\n")


def log_all_changes(changes):
    """
    Log all added, modified and deleted registry changes.
    """

    for change_type in [
        "added",
        "modified",
        "deleted"
    ]:

        for change in changes.get(
            change_type,
            []
        ):

            log_change(
                change_type,
                change
            )


if __name__ == "__main__":

    print(
        "Change Logger module loaded successfully."
    )