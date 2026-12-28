#
#  GoogleFindMyTools - A set of tools to interact with the Google Find My API
#  Copyright © 2024 Leon Böttger. All rights reserved.
#

import binascii
from NovaApi.ExecuteAction.LocateTracker.location_request import get_location_data_for_device
from NovaApi.nova_request import nova_request
from NovaApi.scopes import NOVA_LIST_DEVICS_API_SCOPE
from NovaApi.util import generate_random_uuid
from ProtoDecoders import DeviceUpdate_pb2
from ProtoDecoders.decoder import parse_device_list_protobuf, get_canonic_ids
from SpotApi.CreateBleDevice.create_ble_device import register_esp32, register_esp32_rotating
from SpotApi.CreateBleDevice.rotating_registry import is_rotating_device
from SpotApi.UploadPrecomputedPublicKeyIds.upload_precomputed_public_key_ids import refresh_custom_trackers


def request_device_list():

    hex_payload = create_device_list_request()
    result = nova_request(NOVA_LIST_DEVICS_API_SCOPE, hex_payload)

    return result


def create_device_list_request():
    wrapper = DeviceUpdate_pb2.DevicesListRequest()

    # Query for Spot devices
    wrapper.deviceListRequestPayload.type = DeviceUpdate_pb2.DeviceType.SPOT_DEVICE

    # Set a random UUID as the request ID
    wrapper.deviceListRequestPayload.id = generate_random_uuid()

    # Serialize to binary string
    binary_payload = wrapper.SerializeToString()

    # Convert to hex string
    hex_payload = binascii.hexlify(binary_payload).decode('utf-8')

    return hex_payload


def list_devices():
    print("Loading...")
    result_hex = request_device_list()

    device_list = parse_device_list_protobuf(result_hex)

    refresh_custom_trackers(device_list)
    canonic_ids = get_canonic_ids(device_list)

    registrations_by_id = {}
    for device in device_list.deviceMetadata:
        ident = device.identifierInformation
        ids = ident.phoneInformation.canonicIds.canonicId if ident.type == DeviceUpdate_pb2.IDENTIFIER_ANDROID else ident.canonicIds.canonicId
        for cid in ids:
            registrations_by_id[cid.id] = device.information.deviceRegistration

    print("")
    print("-" * 50)
    print("Welcome to GoogleFindMyTools!")
    print("-" * 50)
    print("")
    print("The following trackers are available:")

    for idx, (device_name, canonic_id) in enumerate(canonic_ids, start=1):
        reg = registrations_by_id.get(canonic_id)
        tag = " [ROTATING FHN v2]" if reg is not None and is_rotating_device(reg, canonic_id) else ""
        print(f"{idx}. {device_name}: {canonic_id}{tag}")

    selected_value = input(
        "\nIf you want to see locations of a tracker, type the number of the tracker and press 'Enter'.\n"
        "To register a new rotating FHN v2 ESP32 tracker, type 'R' (or 'f') and press 'Enter'.\n"
        "To register a legacy static ESP32/Zephyr tracker (deprecated for Google app visibility), type 'r' and press 'Enter': "
    ).strip()

    if selected_value in ('R', 'f', 'F'):
        user_name = input("Enter device name [ESP32-FHN-V2]: ").strip() or "ESP32-FHN-V2"
        print("Loading...")
        register_esp32_rotating(user_name=user_name)
    elif selected_value == 'r':
        print("Warning: legacy static ('r') trackers flip encrypted EIK bits and are deprecated for Google Find Hub app visibility.")
        print("Loading...")
        register_esp32()
    else:
        selected_idx = int(selected_value) - 1
        selected_device_name = canonic_ids[selected_idx][0]
        selected_canonic_id = canonic_ids[selected_idx][1]

        get_location_data_for_device(selected_canonic_id, selected_device_name)


if __name__ == '__main__':
    list_devices()
