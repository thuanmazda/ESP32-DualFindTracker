#
#  GoogleFindMyTools - A set of tools to interact with the Google Find My API
#  Copyright © 2024 Leon Böttger. All rights reserved.
#

import hashlib
import re
import secrets
import time

from FMDNCrypto.key_derivation import FMDNOwnerOperations
from FMDNCrypto.eid_generator import ROTATION_PERIOD, generate_eid
from KeyBackup.cloud_key_decryptor import encrypt_aes_gcm
from ProtoDecoders.DeviceUpdate_pb2 import DeviceComponentInformation, SpotDeviceType, RegisterBleDeviceRequest, PublicKeyIdList
from SpotApi.CreateBleDevice.config import (
    default_rotating_model_id,
    max_truncated_eid_seconds_server,
    mcu_fast_pair_model_id,
)
from SpotApi.CreateBleDevice.rotating_registry import register_rotating_entry
from SpotApi.CreateBleDevice.util import flip_bits
from SpotApi.GetEidInfoForE2eeDevices.get_eid_info_request import get_eid_info
from SpotApi.GetEidInfoForE2eeDevices.get_owner_key import get_owner_key
from SpotApi.spot_request import spot_request

DEFAULT_ESP32_IMAGE_URL = "https://docs.espressif.com/projects/esp-idf/en/v4.3/esp32/_images/esp32-DevKitM-1-isometric.png"
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while shift < 70:
        if pos >= len(buf):
            raise ValueError("Truncated varint")
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, pos
        shift += 7
    raise ValueError("Varint too long")


def _scan_proto_for_uuid(buf: bytes, depth: int = 0) -> str | None:
    if depth > 6 or not buf:
        return None
    pos = 0
    length = len(buf)
    while pos < length:
        tag, pos = _read_varint(buf, pos)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num == 0:
            raise ValueError("Invalid field number 0")

        if wire_type == 0:
            _, pos = _read_varint(buf, pos)
        elif wire_type == 1:
            pos += 8
            if pos > length:
                raise ValueError("Truncated 64-bit field")
        elif wire_type == 2:
            field_len, pos = _read_varint(buf, pos)
            end = pos + field_len
            if end > length:
                raise ValueError("Truncated length-delimited field")
            chunk = buf[pos:end]
            pos = end
            try:
                text = chunk.decode("ascii")
            except UnicodeDecodeError:
                text = ""
            if text and _UUID_RE.match(text):
                return text
            try:
                nested = _scan_proto_for_uuid(chunk, depth + 1)
                if nested:
                    return nested
            except ValueError:
                pass
        elif wire_type == 5:
            pos += 4
            if pos > length:
                raise ValueError("Truncated 32-bit field")
        else:
            raise ValueError(f"Unsupported wire type {wire_type}")
    return None


def extract_canonic_id_from_create_response(raw_bytes: bytes) -> str | None:
    """Safely scan a CreateBleDevice protobuf response for a UUID canonic_id."""
    if not raw_bytes or not isinstance(raw_bytes, (bytes, bytearray)):
        return None
    try:
        return _scan_proto_for_uuid(bytes(raw_bytes), 0)
    except (ValueError, IndexError):
        return None


def build_rotating_registration_request(
    user_name: str,
    owner_key: bytes,
    owner_key_version: int,
    ble_mac_bytes: bytes | None = None,
    model_id: str = default_rotating_model_id,
    eik: bytes | None = None,
    account_key: bytes | None = None,
    pair_date: int | None = None,
    image_url: str = DEFAULT_ESP32_IMAGE_URL,
) -> tuple[RegisterBleDeviceRequest, dict]:
    """Build a standard FHN v2 rotating RegisterBleDeviceRequest without bit-flipping."""
    if eik is None:
        eik = secrets.token_bytes(32)
    elif len(eik) != 32:
        raise ValueError("eik must be exactly 32 bytes")

    if account_key is None:
        account_key = secrets.token_bytes(16)
    elif len(account_key) != 16:
        raise ValueError("account_key must be exactly 16 bytes")

    if ble_mac_bytes is not None and len(ble_mac_bytes) != 6:
        raise ValueError("ble_mac_bytes must be exactly 6 bytes")

    pair_date = int(time.time()) if pair_date is None else int(pair_date)
    owner_key_version = int(owner_key_version)

    register_request = RegisterBleDeviceRequest()
    register_request.fastPairModelId = model_id

    # Description
    register_request.description.userDefinedName = user_name
    register_request.description.deviceType = SpotDeviceType.DEVICE_TYPE_BEACON

    # Device Components Information
    component_information = DeviceComponentInformation()
    component_information.imageUrl = image_url
    register_request.description.deviceComponentsInformation.append(component_information)

    # Capabilities
    register_request.capabilities.isAdvertising = True
    register_request.capabilities.capableComponents = 1
    register_request.capabilities.trackableComponents = 1
    if "ringingVolumeSupported" in register_request.capabilities.DESCRIPTOR.fields_by_name:
        register_request.capabilities.ringingVolumeSupported = True

    # E2EE Registration
    register_request.e2eePublicKeyRegistration.rotationExponent = 10
    register_request.e2eePublicKeyRegistration.pairingDate = pair_date

    # Standard encrypted secrets (NO flip_bits so Android Find Hub devices can decrypt EIK)
    secrets_msg = register_request.e2eePublicKeyRegistration.encryptedUserSecrets
    secrets_msg.encryptedIdentityKey = encrypt_aes_gcm(owner_key, eik)
    secrets_msg.encryptedAccountKey = encrypt_aes_gcm(owner_key, account_key)

    mac_digest_input = account_key + ble_mac_bytes if ble_mac_bytes is not None else account_key
    account_key_addr_hash = hashlib.sha256(mac_digest_input).digest()
    secrets_msg.encryptedSha256AccountKeyPublicAddress = encrypt_aes_gcm(owner_key, account_key_addr_hash)

    secrets_msg.ownerKeyVersion = owner_key_version
    secrets_msg.creationDate.seconds = pair_date

    # Precomputed rotating EIDs for max_truncated_eid_seconds_server (4 days -> 337 slots)
    num_slots = int(max_truncated_eid_seconds_server / ROTATION_PERIOD)
    for idx in range(num_slots):
        offset = idx * ROTATION_PERIOD
        pub_key_id = PublicKeyIdList.PublicKeyIdInfo()
        pub_key_id.publicKeyId.truncatedEid = generate_eid(eik, offset)[:10]
        pub_key_id.timestamp.seconds = pair_date + offset
        register_request.e2eePublicKeyRegistration.publicKeyIdList.publicKeyIdInfo.append(pub_key_id)

    # General
    register_request.manufacturerName = "GoogleFindMyTools"
    register_request.modelName = "µC-FHN-V2"

    owner_keys = FMDNOwnerOperations()
    owner_keys.generate_keys(identity_key=eik)

    register_request.ringKey = owner_keys.ringing_key
    register_request.recoveryKey = owner_keys.recovery_key
    register_request.unwantedTrackingKey = owner_keys.tracking_key

    ble_mac_str = ":".join(f"{b:02x}" for b in ble_mac_bytes) if ble_mac_bytes is not None else None
    provisioning_bundle = {
        "eik": eik,
        "account_key": account_key,
        "pair_date": pair_date,
        "model_id": model_id,
        "user_name": user_name,
        "ble_mac": ble_mac_str,
        "initial_eid_hex": generate_eid(eik, 0).hex(),
    }

    return register_request, provisioning_bundle


def register_esp32_rotating(
    user_name: str = "ESP32-FHN-V2",
    ble_mac_bytes: bytes | None = None,
    model_id: str = default_rotating_model_id,
) -> dict:
    """Register a rotating FHN v2 ESP32 tracker with Google Spot API and record metadata."""
    eid_info = get_eid_info()
    owner_key_version = int(eid_info.encryptedOwnerKeyAndMetadata.ownerKeyVersion)
    owner_key = get_owner_key()

    register_request, bundle = build_rotating_registration_request(
        user_name=user_name,
        owner_key=owner_key,
        owner_key_version=owner_key_version,
        ble_mac_bytes=ble_mac_bytes,
        model_id=model_id,
    )

    response_bytes = spot_request("CreateBleDevice", register_request.SerializeToString())
    canonic_id = extract_canonic_id_from_create_response(response_bytes)
    bundle["canonic_id"] = canonic_id

    if canonic_id:
        register_rotating_entry(
            canonic_id=canonic_id,
            name=user_name,
            pair_date=bundle["pair_date"],
            model_id=model_id,
            ble_mac=bundle["ble_mac"],
            rotation_exponent=10,
        )
        print(f"[CreateBleDevice] Registered rotating tracker '{user_name}' (canonic_id={canonic_id}, model_id={model_id}).")
    else:
        print(
            "[CreateBleDevice] Rotating tracker registered, but canonic_id was not found in the response. "
            f"Run device listing and register pair_date={bundle['pair_date']} in Auth/rotating_trackers.json."
        )

    print(f"[CreateBleDevice] pair_date={bundle['pair_date']} initial_eid={bundle['initial_eid_hex']}")
    return bundle


def register_esp32():

    owner_key = get_owner_key()

    eik = secrets.token_bytes(32)
    eid = generate_eid(eik, 0)
    pair_date = int(time.time())

    register_request = RegisterBleDeviceRequest()
    register_request.fastPairModelId = mcu_fast_pair_model_id

    # Description
    register_request.description.userDefinedName = "GoogleFindMyTools µC"
    register_request.description.deviceType = SpotDeviceType.DEVICE_TYPE_BEACON

    # Device Components Information
    component_information = DeviceComponentInformation()
    component_information.imageUrl = "https://docs.espressif.com/projects/esp-idf/en/v4.3/esp32/_images/esp32-DevKitM-1-isometric.png"
    register_request.description.deviceComponentsInformation.append(component_information)

    # Capabilities
    register_request.capabilities.isAdvertising = True
    register_request.capabilities.trackableComponents = 1
    register_request.capabilities.capableComponents = 1

    # E2EE Registration
    register_request.e2eePublicKeyRegistration.rotationExponent = 10
    register_request.e2eePublicKeyRegistration.pairingDate = pair_date

    # Encrypted User Secrets
    # Flip bits so Android devices cannot decrypt the key
    register_request.e2eePublicKeyRegistration.encryptedUserSecrets.encryptedIdentityKey = flip_bits(encrypt_aes_gcm(owner_key, eik), True)

    # Random keys, not used for ESP
    register_request.e2eePublicKeyRegistration.encryptedUserSecrets.encryptedAccountKey = secrets.token_bytes(44)
    register_request.e2eePublicKeyRegistration.encryptedUserSecrets.encryptedSha256AccountKeyPublicAddress = secrets.token_bytes(60)

    register_request.e2eePublicKeyRegistration.encryptedUserSecrets.ownerKeyVersion = 1
    register_request.e2eePublicKeyRegistration.encryptedUserSecrets.creationDate.seconds = pair_date

    time_counter = pair_date
    truncated_eid = eid[:10]

    # announce advertisements
    for _ in range(int(max_truncated_eid_seconds_server / ROTATION_PERIOD)):
        pub_key_id = PublicKeyIdList.PublicKeyIdInfo()
        pub_key_id.publicKeyId.truncatedEid = truncated_eid
        pub_key_id.timestamp.seconds = time_counter
        register_request.e2eePublicKeyRegistration.publicKeyIdList.publicKeyIdInfo.append(pub_key_id)

        time_counter += ROTATION_PERIOD

    # General
    register_request.manufacturerName = "GoogleFindMyTools"
    register_request.modelName = "µC"

    ownerKeys = FMDNOwnerOperations()
    ownerKeys.generate_keys(identity_key=eik)

    register_request.ringKey = ownerKeys.ringing_key
    register_request.recoveryKey = ownerKeys.recovery_key
    register_request.unwantedTrackingKey = ownerKeys.tracking_key

    bytes_data = register_request.SerializeToString()
    spot_request("CreateBleDevice", bytes_data)

    print("Registered device successfully. Copy the Advertisement Key below. It will not be shown again.")
    print("Afterward, go to the folder 'GoogleFindMyTools/ESP32Firmware' or 'GoogleFindMyTools/ZephyrFirmware' and follow the instructions in the README.md file.")

    print("+" + "-" * 78 + "+")
    print("|" + " " * 19 + eid.hex() + " " * 19 + "|")
    print("|" + " " * 30 + "Advertisement Key" + " " * 31 + "|")
    print("+" + "-" * 78 + "+")