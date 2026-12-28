#
#  GoogleFindMyTools - A set of tools to interact with the Google Find My API
#  Copyright © 2024 Leon Böttger. All rights reserved.
#

import json
import os
import tempfile

from SpotApi.CreateBleDevice.config import (
    default_rotating_model_id,
    rotating_mcu_fast_pair_model_id,
)

DEFAULT_REGISTRY_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(__file__))),
    "Auth",
    "rotating_trackers.json",
)


def _resolve_registry_path(registry_path: str | None = None) -> str:
    return registry_path or DEFAULT_REGISTRY_PATH


def load_registry(registry_path: str | None = None) -> dict:
    """Load non-secret metadata for rotating FHN v2 trackers."""
    path = _resolve_registry_path(registry_path)
    if not os.path.exists(path):
        return {"devices": {}}

    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return {"devices": {}}

    if not isinstance(data, dict) or not isinstance(data.get("devices"), dict):
        return {"devices": {}}

    return data


def save_registry(data: dict, registry_path: str | None = None) -> None:
    """Atomically write the rotating tracker registry JSON (no secrets)."""
    path = _resolve_registry_path(registry_path)
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)

    payload = data if isinstance(data, dict) else {"devices": {}}
    if not isinstance(payload.get("devices"), dict):
        payload = {"devices": {}}

    fd, tmp_path = tempfile.mkstemp(prefix=".rotating_trackers_", suffix=".tmp", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, sort_keys=True)
            f.write("\n")
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def register_rotating_entry(
    canonic_id: str,
    name: str,
    pair_date: int,
    model_id: str = default_rotating_model_id,
    ble_mac: str | None = None,
    rotation_exponent: int = 10,
    registry_path: str | None = None,
) -> dict:
    """Record non-secret metadata for a rotating tracker keyed by canonic_id.

    Never stores raw EIK or Account Key values.
    """
    if not canonic_id or not isinstance(canonic_id, str):
        raise ValueError("canonic_id must be a non-empty string")

    entry = {
        "mode": "rotating",
        "name": str(name),
        "pair_date": int(pair_date),
        "model_id": str(model_id),
        "ble_mac": str(ble_mac).lower() if ble_mac is not None else None,
        "rotation_exponent": int(rotation_exponent),
    }

    registry = load_registry(registry_path)
    registry.setdefault("devices", {})[canonic_id] = entry
    save_registry(registry, registry_path)
    return entry


def is_rotating_device(
    device_registration,
    canonic_id: str | None = None,
    registry_path: str | None = None,
) -> bool:
    """Return True if a tracker uses rotating FHN v2 EIDs rather than legacy static counter-0."""
    reg_model_id = getattr(device_registration, "fastPairModelId", "") if device_registration is not None else ""
    if reg_model_id == rotating_mcu_fast_pair_model_id:
        return True

    devices = load_registry(registry_path).get("devices", {})

    if canonic_id:
        entry = devices.get(canonic_id)
        if isinstance(entry, dict):
            return entry.get("mode") == "rotating"

    reg_pair_date = int(getattr(device_registration, "pairDate", 0) or 0) if device_registration is not None else 0
    if reg_pair_date > 0:
        for entry in devices.values():
            if not isinstance(entry, dict) or entry.get("mode") != "rotating":
                continue
            entry_pair_date = int(entry.get("pair_date", 0) or 0)
            if entry_pair_date != reg_pair_date:
                continue
            entry_model_id = entry.get("model_id") or ""
            if reg_model_id and entry_model_id and reg_model_id != entry_model_id:
                continue
            return True

    return False
