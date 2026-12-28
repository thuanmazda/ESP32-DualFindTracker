"""
Flask server: Serves location data API, renders the tracking map UI,
lists trackers, and provides force-update endpoints to refresh tracker data from Google.
"""

import json
import os
import threading
import time
from flask import Flask, jsonify, render_template, request

LOCATIONS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "locations.json")
DEVICES_CACHE_TTL_S = 60.0

app = Flask(__name__)

_devices_cache_lock = threading.Lock()
_devices_cache: list[dict] = []
_devices_cache_ts: float = 0.0


def _extract_devices_info(device_list) -> list[dict]:
    """Extract device metadata dicts (including is_rotating flag) from DevicesList protobuf."""
    from ProtoDecoders import DeviceUpdate_pb2
    from SpotApi.CreateBleDevice.rotating_registry import is_rotating_device

    devices: list[dict] = []
    for device in device_list.deviceMetadata:
        ident = device.identifierInformation
        if ident.type == DeviceUpdate_pb2.IDENTIFIER_ANDROID:
            canonic_ids = ident.phoneInformation.canonicIds.canonicId
        else:
            canonic_ids = ident.canonicIds.canonicId

        reg = device.information.deviceRegistration
        for cid in canonic_ids:
            devices.append({
                "name": device.userDefinedDeviceName,
                "canonic_id": cid.id,
                "model_id": reg.fastPairModelId,
                "pair_date": int(reg.pairDate),
                "is_rotating": bool(is_rotating_device(reg, cid.id)),
            })
    return devices


def _update_devices_cache(devices: list[dict]) -> None:
    global _devices_cache, _devices_cache_ts
    with _devices_cache_lock:
        _devices_cache = list(devices)
        _devices_cache_ts = time.monotonic()


def get_devices(force_refresh: bool = False) -> tuple[list[dict], bool]:
    """Return (devices, from_cache). Fetches from Google Find Hub when cache is empty or stale."""
    now = time.monotonic()
    with _devices_cache_lock:
        if not force_refresh and _devices_cache and (now - _devices_cache_ts) < DEVICES_CACHE_TTL_S:
            return list(_devices_cache), True

    from NovaApi.ListDevices.nbe_list_devices import request_device_list
    from ProtoDecoders.decoder import parse_device_list_protobuf

    result_hex = request_device_list()
    device_list = parse_device_list_protobuf(result_hex)
    devices = _extract_devices_info(device_list)
    _update_devices_cache(devices)
    return devices, False


def _get_requested_device_id() -> str | None:
    device_id = request.args.get("device")
    if device_id:
        return device_id.strip() or None
    if request.is_json:
        body = request.get_json(silent=True) or {}
        if isinstance(body, dict) and isinstance(body.get("device"), str):
            return body["device"].strip() or None
    return None


# ============================================================
# fetch_new_data() - contact Google servers for fresh tracker data
# ============================================================
def fetch_new_data(device_id: str | None = None) -> bool:
    """
    Fetches the latest location data from Google's Find Hub servers:
      1. List devices (and update device cache)
      2. Pick the requested `device_id` (or fall back to the first tracker if omitted)
      3. Request a location update (FCM-based, blocking)
      4. Decrypt and save to locations.json (via decrypt_locations.py)

    Returns True on success, False on failure.
    """
    try:
        from NovaApi.ListDevices.nbe_list_devices import request_device_list
        from ProtoDecoders.decoder import parse_device_list_protobuf, get_canonic_ids
        from NovaApi.ExecuteAction.LocateTracker.location_request import get_location_data_for_device
        from SpotApi.UploadPrecomputedPublicKeyIds.upload_precomputed_public_key_ids import refresh_custom_trackers

        print("[ForceUpdate] Fetching device list from Google...")
        result_hex = request_device_list()
        device_list = parse_device_list_protobuf(result_hex)
        _update_devices_cache(_extract_devices_info(device_list))

        refresh_custom_trackers(device_list)
        canonic_ids = get_canonic_ids(device_list)

        if not canonic_ids:
            print("[ForceUpdate] No trackers found.")
            return False

        selected = None
        if device_id:
            for name, cid in canonic_ids:
                if cid == device_id:
                    selected = (name, cid)
                    break
            if selected is None:
                print(f"[ForceUpdate] Requested device not found: {device_id}")
                return False
        else:
            selected = canonic_ids[0]

        device_name, canonic_id = selected
        print(f"[ForceUpdate] Requesting location for: {device_name} ({canonic_id})")

        # This call is blocking - it waits for an FCM push response,
        # then decrypts and saves to locations.json automatically
        get_location_data_for_device(canonic_id, device_name)

        print("[ForceUpdate] Location update complete.")
        return True

    except Exception as e:
        print(f"[ForceUpdate] Error: {e}")
        import traceback
        traceback.print_exc()
        return False


# ============================================================
# API: list registered Find Hub devices
# ============================================================
@app.route("/api/devices", methods=["GET"])
def api_devices():
    """Return cached or freshly fetched device list including is_rotating flag."""
    force_refresh = request.args.get("refresh", "").strip().lower() in ("1", "true", "yes")
    try:
        devices, from_cache = get_devices(force_refresh=force_refresh)
        return jsonify({
            "status": "ok",
            "cached": from_cache,
            "devices": devices,
        })
    except Exception as e:
        print(f"[API] Error listing devices: {e}")
        return jsonify({
            "status": "error",
            "message": str(e),
        }), 500


# ============================================================
# API: force-update location data
# ============================================================
@app.route("/api/force-update", methods=["POST"])
def api_force_update():
    """
    POST /api/force-update[?device=<canonic_id>]
    Triggers a fresh location fetch from Google servers in a background thread.
    Returns immediately with 202 Accepted; frontend polls /api/data.
    """
    device_id = _get_requested_device_id()

    def background_fetch():
        fetch_new_data(device_id=device_id)

    thread = threading.Thread(target=background_fetch, daemon=True)
    thread.start()

    payload = {
        "status": "accepted",
        "message": "Location update started. Check /api/data for results.",
    }
    if device_id:
        payload["device"] = device_id
    return jsonify(payload), 202


# ============================================================
# API: returns all coordinates as JSON
# ============================================================
@app.route("/api/data")
def api_data():
    """Read locations.json and return the full JSON array."""
    try:
        if not os.path.exists(LOCATIONS_FILE):
            return jsonify([])

        with open(LOCATIONS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)

        if not isinstance(data, list):
            return jsonify([])

        return jsonify(data)

    except Exception as e:
        print(f"[API] Error reading locations: {e}")
        return jsonify([])


# ============================================================
# API: synchronous force-update (blocks until done)
# ============================================================
@app.route("/api/force-update-sync", methods=["POST"])
def api_force_update_sync():
    """
    POST /api/force-update-sync[?device=<canonic_id>]
    Same as /api/force-update but blocks until the fetch completes.
    May take 10-30 seconds. Returns the updated JSON data on success.
    """
    device_id = _get_requested_device_id()
    success = fetch_new_data(device_id=device_id)
    if not success:
        return jsonify({
            "status": "error",
            "message": "Failed to fetch location data.",
        }), 500

    # Return updated data
    try:
        if not os.path.exists(LOCATIONS_FILE):
            return jsonify({"status": "ok", "data": []})
        with open(LOCATIONS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return jsonify({
            "status": "ok",
            "data": data if isinstance(data, list) else [],
        })
    except Exception as e:
        return jsonify({
            "status": "error",
            "message": str(e),
        }), 500


# ============================================================
# Main route: renders the tracking UI
# ============================================================
@app.route("/")
def index():
    return render_template("index.html")


# ============================================================
# Entry point
# ============================================================
if __name__ == "__main__":
    print("=" * 50)
    print("  ESP32 TRACKER - Flask + Leaflet.js")
    print("=" * 50)
    print(f"  Data file: {LOCATIONS_FILE}")
    print("  Web URL:   http://127.0.0.1:5000")
    print("  GET  /api/devices            -> list trackers")
    print("  POST /api/force-update       -> async trigger")
    print("  POST /api/force-update-sync  -> sync fetch")
    print("=" * 50)
    print("  Press Ctrl+C to stop.")
    print("=" * 50)

    app.run(host="0.0.0.0", port=5000, debug=False)
