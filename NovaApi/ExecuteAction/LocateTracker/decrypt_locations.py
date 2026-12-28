#
#  GoogleFindMyTools - A set of tools to interact with the Google Find My API
#  Copyright © 2024 Leon Böttger. All rights reserved.
#

import datetime
import hashlib
import json
import os

import requests

from FMDNCrypto.foreign_tracker_cryptor import decrypt
from KeyBackup.cloud_key_decryptor import decrypt_eik, decrypt_aes_gcm
from NovaApi.ExecuteAction.LocateTracker.decrypted_location import WrappedLocation
from ProtoDecoders import DeviceUpdate_pb2
from ProtoDecoders import Common_pb2
from ProtoDecoders.DeviceUpdate_pb2 import DeviceRegistration
from ProtoDecoders.decoder import parse_device_update_protobuf
from SpotApi.CreateBleDevice.config import mcu_fast_pair_model_id
from SpotApi.CreateBleDevice.rotating_registry import is_rotating_device
from SpotApi.CreateBleDevice.util import flip_bits
from SpotApi.GetEidInfoForE2eeDevices.get_eid_info_request import get_eid_info
from SpotApi.GetEidInfoForE2eeDevices.get_owner_key import get_owner_key


LOCATIONS_FILE = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(__file__)))), "locations.json")

# ============================================================
# Optional Firebase Realtime Database configuration (env-based)
# ============================================================
# Set FIREBASE_RTDB_URL (and optionally FIREBASE_AUTH_TOKEN) in your
# environment to mirror decrypted coordinates to Firebase RTDB.
# Leave FIREBASE_RTDB_URL unset to keep location sync disabled.
FIREBASE_RTDB_URL = os.environ.get("FIREBASE_RTDB_URL", "").strip()
FIREBASE_AUTH_TOKEN = os.environ.get("FIREBASE_AUTH_TOKEN", "").strip()


def push_to_firebase(latitude: float, longitude: float, timestamp: int):
    """
    Optionally push a single location entry to Firebase Realtime Database via HTTP POST.
    Silently returns if FIREBASE_RTDB_URL is unset/empty.

    Data format sent:
        {"latitude": <float>, "longitude": <float>, "timestamp": <ISO string>}
    """
    firebase_url = (
        os.environ["FIREBASE_RTDB_URL"].strip()
        if "FIREBASE_RTDB_URL" in os.environ
        else FIREBASE_RTDB_URL.strip()
    )
    if not firebase_url:
        return

    if not firebase_url.endswith(".json"):
        firebase_url = firebase_url.rstrip("/") + "/locations.json"

    firebase_auth = (
        os.environ["FIREBASE_AUTH_TOKEN"].strip()
        if "FIREBASE_AUTH_TOKEN" in os.environ
        else FIREBASE_AUTH_TOKEN.strip()
    )

    try:
        time_str = datetime.datetime.fromtimestamp(timestamp).strftime("%Y-%m-%dT%H:%M:%S")

        payload = {
            "latitude": round(latitude, 6),
            "longitude": round(longitude, 6),
            "timestamp": time_str
        }

        request_kwargs = {
            "json": payload,
            "timeout": 10,
        }
        if firebase_auth:
            request_kwargs["params"] = {"auth": firebase_auth}

        resp = requests.post(firebase_url, **request_kwargs)

        if resp.status_code in (200, 201):
            print(f"[Firebase] Pushed location: ({latitude}, {longitude}) at {time_str}")
        else:
            print(f"[Firebase] HTTP {resp.status_code}: {resp.text[:200]}")

    except requests.exceptions.Timeout:
        print(f"[Firebase] Timeout - could not reach Firebase (lat={latitude}, lon={longitude})")
    except requests.exceptions.ConnectionError:
        print(f"[Firebase] Connection error - check internet (lat={latitude}, lon={longitude})")
    except Exception as e:
        print(f"[Firebase] Unexpected error: {e}")


def save_location_to_json(latitude: float, longitude: float, timestamp: int):
    """
    Append or overwrite a coordinate entry to locations.json.
    The file stores a JSON array of dicts with keys: lat, lon, timestamp.
    Also pushes the location to Firebase Realtime Database.
    """
    try:
        # Load existing data
        if os.path.exists(LOCATIONS_FILE):
            with open(LOCATIONS_FILE, "r", encoding="utf-8") as f:
                try:
                    data = json.load(f)
                except json.JSONDecodeError:
                    data = []
        else:
            data = []

        if not isinstance(data, list):
            data = []

        # Convert timestamp to ISO format string
        time_str = datetime.datetime.fromtimestamp(timestamp).strftime("%Y-%m-%dT%H:%M:%S")

        # Append new entry
        data.append({
            "lat": round(latitude, 6),
            "lon": round(longitude, 6),
            "timestamp": time_str
        })

        # Write back to file
        with open(LOCATIONS_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)

        print(f"[SaveLocation] Saved to {LOCATIONS_FILE}: ({latitude}, {longitude}) at {time_str}")

        # Also push to Firebase
        push_to_firebase(latitude, longitude, timestamp)

    except Exception as e:
        print(f"[SaveLocation] Error saving location: {e}")


def create_google_maps_link(latitude, longitude):
    try:  
        latitude = float(latitude)
        longitude = float(longitude)
        if not (-90 <= latitude <= 90 and -180 <= longitude <= 180):
            raise ValueError("Invalid latitude or longitude values.")
    except ValueError as e:
        return f"Error: {e}" #more descriptive error message for the user
    base_url = "https://www.google.com/maps/search/?api=1"
    query_params = f"query={latitude},{longitude}"  

    return f"{base_url}&{query_params}"

# Indicates if the device uses the legacy static microcontroller model ID
def is_mcu_tracker(device_registration: DeviceRegistration) -> bool:
    return device_registration.fastPairModelId == mcu_fast_pair_model_id


def is_legacy_static_mcu_tracker(device_registration: DeviceRegistration, canonic_id: str | None = None) -> bool:
    return is_mcu_tracker(device_registration) and not is_rotating_device(device_registration, canonic_id)


def _get_canonic_id(device_metadata) -> str | None:
    ident = device_metadata.identifierInformation
    if ident.type == DeviceUpdate_pb2.IDENTIFIER_ANDROID:
        ids = ident.phoneInformation.canonicIds.canonicId
    else:
        ids = ident.canonicIds.canonicId
    if len(ids) > 0 and ids[0].id:
        return ids[0].id
    return None


def retrieve_identity_key(device_registration: DeviceRegistration, canonic_id: str | None = None) -> bytes:
    is_legacy_static = is_legacy_static_mcu_tracker(device_registration, canonic_id)
    encrypted_user_secrets = device_registration.encryptedUserSecrets

    encrypted_identity_key = flip_bits(
        encrypted_user_secrets.encryptedIdentityKey,
        is_legacy_static)
    owner_key = get_owner_key()

    try:
        identity_key = decrypt_eik(owner_key, encrypted_identity_key)
        return identity_key
    except Exception as e:

        e2eeData = get_eid_info()
        current_owner_key_version = e2eeData.encryptedOwnerKeyAndMetadata.ownerKeyVersion

        print("")
        print("-" * 40)
        print("Attention:")
        print("-" * 40)

        if encrypted_user_secrets.ownerKeyVersion < current_owner_key_version:
            print(f"Failed to decrypt E2EE data. This tracker was encrypted with owner key version {encrypted_user_secrets.ownerKeyVersion}, but the current owner key version is {current_owner_key_version}.\nThis happens if you reset your end-to-end-encrypted data in the past.\nThe tracker cannot be decrypted anymore, and it is recommended to remove it in the Find My Device app.")
            exit(1)
        else:
            print(f"Failed to decrypt identity key encrypted with owner key version {encrypted_user_secrets.ownerKeyVersion}, current owner key version is {current_owner_key_version}.\nThis may happen if you reset your end-to-end-encrypted data. To resolve this issue, open the folder 'Auth' and delete the file 'secrets.json'.")
            exit(1)


def decrypt_location_response_locations(device_update_protobuf):

    device_registration = device_update_protobuf.deviceMetadata.information.deviceRegistration
    canonic_id = _get_canonic_id(device_update_protobuf.deviceMetadata)

    identity_key = retrieve_identity_key(device_registration, canonic_id)
    locations_proto = device_update_protobuf.deviceMetadata.information.locationInformation.reports.recentLocationAndNetworkLocations
    is_legacy_static = is_legacy_static_mcu_tracker(device_registration, canonic_id)

    # At All Areas Reports or Own Reports
    recent_location = locations_proto.recentLocation
    recent_location_time = locations_proto.recentLocationTimestamp

    # High Traffic Reports
    network_locations = list(locations_proto.networkLocations)
    network_locations_time = list(locations_proto.networkLocationTimestamps)

    if locations_proto.HasField("recentLocation"):
        network_locations.append(recent_location)
        network_locations_time.append(recent_location_time)

    location_time_array = []
    for loc, time in zip(network_locations, network_locations_time):

        if loc.status == Common_pb2.Status.SEMANTIC:
            print("Semantic Location Report")

            wrapped_location = WrappedLocation(
                decrypted_location=b'',
                time=int(time.seconds),
                accuracy=0,
                status=loc.status,
                is_own_report=True,
                name=loc.semanticLocation.locationName
            )
            location_time_array.append(wrapped_location)
        else:

            encrypted_location = loc.geoLocation.encryptedReport.encryptedLocation
            public_key_random = loc.geoLocation.encryptedReport.publicKeyRandom

            if public_key_random == b"":  # Own Report
                identity_key_hash = hashlib.sha256(identity_key).digest()
                decrypted_location = decrypt_aes_gcm(identity_key_hash, encrypted_location)
            else:
                time_offset = 0 if is_legacy_static else loc.geoLocation.deviceTimeOffset
                decrypted_location = decrypt(identity_key, encrypted_location, public_key_random, time_offset)

            wrapped_location = WrappedLocation(
                decrypted_location=decrypted_location,
                time=int(time.seconds),
                accuracy=loc.geoLocation.accuracy,
                status=loc.status,
                is_own_report=loc.geoLocation.encryptedReport.isOwnReport,
                name=""
            )
            location_time_array.append(wrapped_location)

    print("-" * 40)
    print("[DecryptLocations] Decrypted Locations:")

    if not location_time_array:
        print("No locations found.")
        return

    for loc in location_time_array:

        if loc.status == Common_pb2.Status.SEMANTIC:
            print(f"Semantic Location: {loc.name}")

        else:
            proto_loc = DeviceUpdate_pb2.Location()
            proto_loc.ParseFromString(loc.decrypted_location)

            latitude = proto_loc.latitude / 1e7
            longitude = proto_loc.longitude / 1e7
            altitude = proto_loc.altitude

            print(f"Latitude: {latitude}")
            print(f"Longitude: {longitude}")
            print(f"Altitude: {altitude}")
            print(f"Google Maps Link: {create_google_maps_link(latitude, longitude)}")

            # Save to locations.json for the Flask/Folium tracker map
            save_location_to_json(latitude, longitude, loc.time)

        print(f"Time: {datetime.datetime.fromtimestamp(loc.time).strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"Status: {loc.status}")
        print(f"Is Own Report: {loc.is_own_report}")
        print("-" * 40)

    pass


if __name__ == '__main__':
    res = parse_device_update_protobuf("")
    decrypt_location_response_locations(res)