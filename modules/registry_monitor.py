import winreg
import json
from pathlib import Path
from modules.baseline_manager import create_baseline


def load_registry_configuration():
    """
    Load registry monitoring paths from the JSON configuration file.
    """

    config_path = (
        Path(__file__).parent.parent
        / "config"
        / "registry_paths.json"
    )

    try:
        with open(config_path, "r", encoding="utf-8") as file:
            configuration = json.load(file)

        return configuration

    except FileNotFoundError:
        print(f"Configuration file not found: {config_path}")
        return {}

    except json.JSONDecodeError as e:
        print(f"Invalid JSON configuration: {e}")
        return {}


def get_root_key(root_name):
    """
    Convert a registry root name into the corresponding
    Windows Registry constant.
    """

    root_keys = {
        "HKCU": winreg.HKEY_CURRENT_USER,
        "HKLM": winreg.HKEY_LOCAL_MACHINE
    }

    return root_keys.get(root_name)


def get_registry_type_name(value_type):
    """
    Convert the numeric Windows Registry value type
    into a readable name.
    """

    type_names = {
        winreg.REG_NONE: "REG_NONE",
        winreg.REG_SZ: "REG_SZ",
        winreg.REG_EXPAND_SZ: "REG_EXPAND_SZ",
        winreg.REG_BINARY: "REG_BINARY",
        winreg.REG_DWORD: "REG_DWORD",
        winreg.REG_DWORD_LITTLE_ENDIAN: "REG_DWORD_LITTLE_ENDIAN",
        winreg.REG_DWORD_BIG_ENDIAN: "REG_DWORD_BIG_ENDIAN",
        winreg.REG_LINK: "REG_LINK",
        winreg.REG_MULTI_SZ: "REG_MULTI_SZ",
        winreg.REG_QWORD: "REG_QWORD"
    }

    return type_names.get(
        value_type,
        f"UNKNOWN ({value_type})"
    )


def enumerate_registry_values(root_key, sub_key):
    """
    Read all values from a Windows Registry key.
    """

    registry_values = {}

    try:
        key = winreg.OpenKey(
            root_key,
            sub_key,
            0,
            winreg.KEY_READ
        )

        # QueryInfoKey returns:
        # [0] number of subkeys
        # [1] number of values
        # [2] last modification time
        value_count = winreg.QueryInfoKey(key)[1]

        for index in range(value_count):

            value_name, value_data, value_type = winreg.EnumValue(
                key,
                index
            )

            registry_values[value_name] = {
                "data": value_data,
                "type": value_type
            }

        winreg.CloseKey(key)

    except FileNotFoundError:
        print("Registry key does not exist.")

    except PermissionError:
        print("Permission denied while accessing this registry key.")

    except Exception as e:
        print(f"Registry error: {e}")

    return registry_values


def display_registry_values(registry_values, key_path):
    """
    Display registry values in a readable format.
    """

    print("\n========================================")
    print("REGISTRY VALUES")
    print("========================================")
    print(f"Key: {key_path}")

    if not registry_values:
        print("\nNo registry values found.")
        return

    print()

    for value_name, value_info in registry_values.items():

        type_name = get_registry_type_name(
            value_info["type"]
        )

        print(f"Value Name : {value_name}")
        print(f"Value Data : {value_info['data']}")
        print(f"Value Type : {type_name}")
        print("----------------------------------------")



def collect_registry_data(configuration):
    """
    Collect registry values from all configured registry paths.

    Returns:
        Dictionary containing the current registry state.
    """

    registry_data = {}

    for entry in configuration.get("autorun_keys", []):

        root_name = entry["root"]
        registry_path = entry["path"]

        root_key = get_root_key(root_name)

        if root_key is None:
            continue

        full_path = f"{root_name}\\{registry_path}"

        values = enumerate_registry_values(
            root_key,
            registry_path
        )

        registry_data[full_path] = values

    return registry_data


'''if __name__ == "__main__":

    configuration = load_registry_configuration()

    print("\n========================================")
    print("WINDOWS REGISTRY MONITOR")
    print("========================================")

    for entry in configuration.get("autorun_keys", []):

        root_name = entry["root"]
        registry_path = entry["path"]

        root_key = get_root_key(root_name)

        if root_key is None:
            print(f"Unknown registry root: {root_name}")
            continue

        full_path = f"{root_name}\\{registry_path}"

        print("\n========================================")
        print(f"Monitoring: {full_path}")
        print("========================================")

        values = enumerate_registry_values(
            root_key,
            registry_path
        )

        display_registry_values(
            values,
            full_path
        )

        '''
if __name__ == "__main__":

    configuration = load_registry_configuration()

    registry_data = collect_registry_data(
        configuration
    )

    print("\n========================================")
    print("REGISTRY DATA COLLECTED")
    print("========================================")

    total_values = 0

    for key_path, values in registry_data.items():

        print(f"\n{key_path}")
        print(f"Values found: {len(values)}")

        total_values += len(values)

    print("\n========================================")
    print(f"TOTAL REGISTRY VALUES: {total_values}")
    print("========================================")

    create_baseline(registry_data)