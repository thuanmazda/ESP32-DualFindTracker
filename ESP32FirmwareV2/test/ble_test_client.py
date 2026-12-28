#!/usr/bin/env python3
"""BLE & protocol test client for ESP32FirmwareV2 (FHN v1.3 Beacon Actions & DULT)."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import hmac
import struct
import sys
from typing import Any

# FMDN / Fast Pair UUIDs
FMDN_SERVICE_DATA_UUID = "0000feaa-0000-1000-8000-00805f9b34fb"
FAST_PAIR_SVC_UUID = "0000fe2c-0000-1000-8000-00805f9b34fb"
BEACON_ACTIONS_CHR_UUID = "fe2c1238-8366-4814-8eb0-01de32100bea"

# Apple Offline Finding (Find My / OpenHaystack)
APPLE_COMPANY_ID = 0x004C
APPLE_OFFLINE_FINDING_TYPE = 0x12
APPLE_OFFLINE_FINDING_LEN = 0x19
APPLE_OFFLINE_FINDING_MFG_MIN_LEN = 27

# DULT ANOS UUIDs
DULT_ANOS_SVC_UUID = "15190001-12f4-c226-88ed-2ac5579f2a85"
DULT_ANOS_CHR_UUID = "8e0c0001-1d68-fb92-bf61-48377421680e"

# FHN v1.3 Data IDs
DATA_ID_READ_PARAMETERS = 0x00
DATA_ID_READ_PROVISIONING_STATE = 0x01
DATA_ID_SET_EIK = 0x02
DATA_ID_CLEAR_EIK = 0x03
DATA_ID_READ_EIK = 0x04
DATA_ID_RING = 0x05
DATA_ID_READ_RINGING_STATE = 0x06
DATA_ID_ACTIVATE_UTP = 0x07
DATA_ID_DEACTIVATE_UTP = 0x08

KEY_SUFFIX_RECOVERY = 0x01
KEY_SUFFIX_RING = 0x02
KEY_SUFFIX_UTP = 0x03

PROTO_VERSION = 0x01
AUTH_LEN = 8
MAX_ADDITIONAL_LEN = 40

# DULT Opcodes (LE uint16)
DULT_OP_GET_PRODUCT_DATA = 0x0003
DULT_OP_GET_MANUFACTURER_NAME = 0x0004
DULT_OP_GET_MODEL_NAME = 0x0005
DULT_OP_GET_ACCESSORY_CATEGORY = 0x0006
DULT_OP_GET_PROTOCOL_VERSION = 0x0007
DULT_OP_GET_ACCESSORY_CAPABILITIES = 0x0008
DULT_OP_GET_NETWORK_ID = 0x0009
DULT_OP_GET_FIRMWARE_VERSION = 0x000A

DULT_OP_SOUND_START = 0x0300
DULT_OP_SOUND_STOP = 0x0301
DULT_OP_COMMAND_RESPONSE = 0x0302
DULT_OP_SOUND_COMPLETED = 0x0303
DULT_OP_GET_IDENTIFIER = 0x0404
DULT_OP_GET_IDENTIFIER_RESPONSE = 0x0405

DULT_INFO_NAMES = {
    0x0803: "product_data",
    0x0804: "manufacturer_name",
    0x0805: "model_name",
    0x0806: "accessory_category",
    0x0807: "protocol_version",
    0x0808: "accessory_capabilities",
    0x0809: "network_id",
    0x080A: "firmware_version",
}

DULT_STATUS_NAMES = {
    0x0000: "SUCCESS",
    0x0001: "INVALID_STATE",
    0x0002: "INVALID_CONFIG",
    0x0003: "INVALID_LENGTH",
    0x0004: "INVALID_PARAM",
    0x0005: "INVALID_COMMAND",
}


def parse_fmdn_service_data(data: bytes) -> dict[str, Any] | None:
    """Parse 0xFEAA FMDN advertisement frame (0x40 normal, 0x41 UTP)."""
    if len(data) < 21:
        return None
    frame_type = data[0]
    if frame_type not in (0x40, 0x41):
        return None
    eid = data[1:21]
    hashed_flags = data[21] if len(data) >= 22 else None
    return {
        "frame_type": frame_type,
        "utp_active": frame_type == 0x41,
        "eid": eid,
        "eid_hex": eid.hex(),
        "hashed_flags": hashed_flags,
    }


def parse_apple_offline_finding_adv(mac_str: str, mfg_data_bytes: bytes) -> dict[str, Any] | None:
    """Parse Apple 0x004C Offline Finding manufacturer data and reconstruct the 28-byte public key."""
    if not isinstance(mac_str, str):
        return None
    mfg = bytes(mfg_data_bytes)
    if len(mfg) < APPLE_OFFLINE_FINDING_MFG_MIN_LEN:
        return None
    if mfg[0] != APPLE_OFFLINE_FINDING_TYPE or mfg[1] != APPLE_OFFLINE_FINDING_LEN:
        return None

    cleaned_mac = mac_str.strip().replace(":", "").replace("-", "")
    if len(cleaned_mac) != 12:
        return None
    try:
        mac = bytes.fromhex(cleaned_mac)
    except ValueError:
        return None

    b0 = (mac[0] & 0x3F) | ((mfg[25] & 0x03) << 6)
    pubkey = bytes([b0]) + mac[1:6] + mfg[3:25]
    return {
        "network": "apple_findmy",
        "pubkey": pubkey,
        "pubkey_hex": pubkey.hex(),
        "status": mfg[2],
        "hint": mfg[26],
    }


def derive_subkey(eik: bytes, suffix: int) -> bytes:
    """Derive 8-byte FHN subkey: SHA256(EIK || suffix)[:8]."""
    if len(eik) != 32:
        raise ValueError("EIK must be 32 bytes")
    return hashlib.sha256(eik + bytes([suffix])).digest()[:8]


def compute_eik_nonce_hash(eik: bytes, nonce: bytes) -> bytes:
    """Compute SHA256(EIK || nonce)[:8] for CLEAR_EIK / DEACTIVATE_UTP."""
    if len(eik) != 32 or len(nonce) != 8:
        raise ValueError("EIK must be 32 bytes and nonce 8 bytes")
    return hashlib.sha256(eik + nonce).digest()[:8]


def compute_auth_segment(
    key: bytes,
    nonce: bytes,
    data_id: int,
    additional: bytes = b"",
    is_response: bool = False,
) -> bytes:
    """Compute 8-byte HMAC-SHA256 auth segment per FHN v1.3 Beacon Actions spec."""
    if len(nonce) != 8:
        raise ValueError("nonce must be 8 bytes")
    if len(additional) > MAX_ADDITIONAL_LEN:
        raise ValueError(f"additional data exceeds {MAX_ADDITIONAL_LEN} bytes")
    msg = bytes([PROTO_VERSION]) + nonce + bytes([data_id, AUTH_LEN + len(additional)]) + additional
    if is_response:
        msg += b"\x01"
    return hmac.new(key, msg, hashlib.sha256).digest()[:AUTH_LEN]


def build_beacon_action_request(
    key: bytes | None,
    nonce: bytes,
    data_id: int,
    additional: bytes = b"",
) -> bytes:
    """Build a Beacon Actions write payload [data_id, len, auth[8], additional]."""
    if len(additional) > MAX_ADDITIONAL_LEN:
        raise ValueError(f"additional data exceeds {MAX_ADDITIONAL_LEN} bytes")
    if key is None:
        auth = b"\x00" * AUTH_LEN
    else:
        auth = compute_auth_segment(key, nonce, data_id, additional, is_response=False)
    return bytes([data_id, AUTH_LEN + len(additional)]) + auth + additional


def verify_beacon_action_response(
    key: bytes | None,
    nonce: bytes,
    packet: bytes,
) -> tuple[int, bytes]:
    """Verify and unpack a Beacon Actions notification payload."""
    if len(packet) < 2 + AUTH_LEN:
        raise ValueError(f"notification too short: {len(packet)} bytes")
    data_id = packet[0]
    length = packet[1]
    if length != len(packet) - 2 or length < AUTH_LEN:
        raise ValueError(f"invalid notification length field: {length} (total {len(packet)})")
    auth = packet[2 : 2 + AUTH_LEN]
    additional = packet[2 + AUTH_LEN :]
    if key is not None:
        expected = compute_auth_segment(key, nonce, data_id, additional, is_response=True)
        if not hmac.compare_digest(auth, expected):
            raise ValueError("HMAC mismatch on Beacon Actions notification")
    return data_id, additional


def _aes128_ecb_decrypt(key: bytes, data: bytes) -> bytes:
    if len(key) != 16 or len(data) != 16:
        raise ValueError("AES-128-ECB expects 16-byte key and 16-byte block")
    try:
        from Cryptodome.Cipher import AES

        return AES.new(key, AES.MODE_ECB).decrypt(data)
    except ImportError:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        dec = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
        return dec.update(data) + dec.finalize()


def decrypt_read_parameters(account_key: bytes, additional: bytes) -> dict[str, Any]:
    """Decrypt READ_PARAMETERS (0x00) 16-byte AES-ECB response payload."""
    plain = _aes128_ecb_decrypt(account_key, additional)
    tx_power = struct.unpack("b", plain[0:1])[0]
    clock_s = struct.unpack(">I", plain[1:5])[0]
    curve_id = plain[5]
    ring_components = plain[6]
    volume_supported = plain[7]
    return {
        "calibrated_tx_power_dbm": tx_power,
        "clock_s": clock_s,
        "curve_id": curve_id,
        "curve_name": "SECP160r1" if curve_id == 0 else f"unknown({curve_id})",
        "ring_components": ring_components,
        "volume_supported": bool(volume_supported),
        "raw": plain,
    }


def parse_dult_response(packet: bytes) -> dict[str, Any]:
    """Decode a DULT ANOS indication packet."""
    if len(packet) < 2:
        raise ValueError(f"DULT indication too short: {len(packet)} bytes")
    opcode = struct.unpack("<H", packet[0:2])[0]
    payload = packet[2:]
    result: dict[str, Any] = {"opcode": opcode, "payload": payload}

    if opcode == 0x0803:
        result["name"] = "product_data"
        result["value"] = payload.hex()
    elif opcode in (0x0804, 0x0805):
        result["name"] = DULT_INFO_NAMES[opcode]
        result["value"] = payload.decode("utf-8", errors="replace")
    elif opcode in (0x0806, 0x0807, 0x0808, 0x080A) and len(payload) == 4:
        val = struct.unpack("<I", payload)[0]
        result["name"] = DULT_INFO_NAMES[opcode]
        if opcode == 0x080A:
            major = (val >> 16) & 0xFFFF
            minor = (val >> 8) & 0xFF
            patch = val & 0xFF
            result["value"] = f"{major}.{minor}.{patch} (0x{val:08x})"
        else:
            result["value"] = val
    elif opcode == 0x0809 and len(payload) == 1:
        result["name"] = "network_id"
        result["value"] = payload[0]
    elif opcode == DULT_OP_COMMAND_RESPONSE and len(payload) == 4:
        req_op, status = struct.unpack("<HH", payload)
        result["name"] = "command_response"
        result["request_opcode"] = req_op
        result["status"] = status
        result["status_name"] = DULT_STATUS_NAMES.get(status, f"0x{status:04x}")
    elif opcode == DULT_OP_SOUND_COMPLETED:
        result["name"] = "sound_completed"
    elif opcode == DULT_OP_GET_IDENTIFIER_RESPONSE:
        result["name"] = "identifier"
        result["value"] = payload.hex()
    else:
        result["name"] = f"opcode_0x{opcode:04x}"
        result["value"] = payload.hex()

    return result


def _import_bleak():
    try:
        import bleak  # type: ignore

        return bleak
    except ImportError:
        print(
            "Error: 'bleak' is not installed. Install it with: pip install bleak",
            file=sys.stderr,
        )
        raise SystemExit(2)


async def _read_nonce(client) -> bytes:
    raw = bytes(await client.read_gatt_char(BEACON_ACTIONS_CHR_UUID))
    if len(raw) != 9 or raw[0] != PROTO_VERSION:
        raise ValueError(f"unexpected nonce response: {raw.hex()}")
    return raw[1:9]


async def _send_beacon_cmd(client, key: bytes | None, data_id: int, additional: bytes = b""):
    queue: asyncio.Queue[bytes] = asyncio.Queue()

    def _on_notify(_sender: int, data: bytearray) -> None:
        queue.put_nowait(bytes(data))

    await client.start_notify(BEACON_ACTIONS_CHR_UUID, _on_notify)
    try:
        nonce = await _read_nonce(client)
        req = build_beacon_action_request(key, nonce, data_id, additional)
        await client.write_gatt_char(BEACON_ACTIONS_CHR_UUID, req, response=True)
        notif = await asyncio.wait_for(queue.get(), timeout=5.0)
        resp_id, resp_add = verify_beacon_action_response(key, nonce, notif)
        if resp_id != data_id:
            raise ValueError(f"expected data_id 0x{data_id:02x}, got 0x{resp_id:02x}")
        return resp_add
    finally:
        await client.stop_notify(BEACON_ACTIONS_CHR_UUID)


async def cmd_scan(timeout: float) -> None:
    bleak = _import_bleak()
    found: dict[tuple[str, str], tuple[Any, dict[str, Any]]] = {}

    def _cb(device, adv_data) -> None:
        svc = adv_data.service_data.get(FMDN_SERVICE_DATA_UUID)
        if svc:
            parsed = parse_fmdn_service_data(bytes(svc))
            if parsed:
                found[(device.address, "google_fmdn")] = (adv_data.rssi, parsed)

        mfg = adv_data.manufacturer_data.get(APPLE_COMPANY_ID)
        if mfg:
            apple = parse_apple_offline_finding_adv(device.address, bytes(mfg))
            if apple:
                found[(device.address, "apple_findmy")] = (adv_data.rssi, apple)

    scanner = bleak.BleakScanner(detection_callback=_cb)
    await scanner.start()
    await asyncio.sleep(timeout)
    await scanner.stop()

    if not found:
        print("No Google FMDN (0xFEAA) or Apple Find My (0x004C) trackers found.")
        return

    for (addr, network), (rssi, parsed) in found.items():
        if network == "google_fmdn":
            flags_str = f"0x{parsed['hashed_flags']:02x}" if parsed["hashed_flags"] is not None else "n/a"
            mode = "UTP(0x41)" if parsed["utp_active"] else "NORMAL(0x40)"
            print(f"{addr}  RSSI={rssi}  [GOOGLE 0xFEAA]  {mode}  flags={flags_str}  EID={parsed['eid_hex']}")
        else:
            print(
                f"{addr}  RSSI={rssi}  [APPLE 0x004C]  status=0x{parsed['status']:02x}  "
                f"hint=0x{parsed['hint']:02x}  PUBKEY={parsed['pubkey_hex']}"
            )


async def cmd_info(address: str, account_key_hex: str) -> None:
    bleak = _import_bleak()
    account_key = bytes.fromhex(account_key_hex)
    async with bleak.BleakClient(address) as client:
        params_enc = await _send_beacon_cmd(client, account_key, DATA_ID_READ_PARAMETERS)
        params = decrypt_read_parameters(account_key, params_enc)
        print(
            "READ_PARAMETERS:",
            {k: v for k, v in params.items() if k != "raw"},
        )
        prov = await _send_beacon_cmd(client, account_key, DATA_ID_READ_PROVISIONING_STATE)
        flags = prov[0]
        eid_hex = prov[1:].hex() if len(prov) > 1 else ""
        print(f"READ_PROVISIONING_STATE: flags=0x{flags:02x} provisioned={bool(flags & 1)} eid={eid_hex}")


async def cmd_ring(
    address: str,
    eik_hex: str | None,
    components: int,
    timeout_ds: int,
    volume: int,
    stop: bool,
) -> None:
    bleak = _import_bleak()
    ring_key = derive_subkey(bytes.fromhex(eik_hex), KEY_SUFFIX_RING) if eik_hex else None
    req_comp = 0 if stop else components
    add = struct.pack(">BHB", req_comp, timeout_ds, volume)
    async with bleak.BleakClient(address) as client:
        resp = await _send_beacon_cmd(client, ring_key, DATA_ID_RING, add)
        state, active_comp, rem_ds = struct.unpack(">BBH", resp)
        print(f"RING response: state=0x{state:02x} components=0x{active_comp:02x} remaining_ds={rem_ds}")


async def cmd_utp(address: str, eik_hex: str, deactivate: bool, skip_ring_auth: bool) -> None:
    bleak = _import_bleak()
    eik = bytes.fromhex(eik_hex)
    utp_key = derive_subkey(eik, KEY_SUFFIX_UTP)
    async with bleak.BleakClient(address) as client:
        if not deactivate:
            add = bytes([0x01]) if skip_ring_auth else b""
            await _send_beacon_cmd(client, utp_key, DATA_ID_ACTIVATE_UTP, add)
            print("ACTIVATE_UTP: OK")
        else:
            queue: asyncio.Queue[bytes] = asyncio.Queue()

            def _on_notify(_sender: int, data: bytearray) -> None:
                queue.put_nowait(bytes(data))

            await client.start_notify(BEACON_ACTIONS_CHR_UUID, _on_notify)
            try:
                nonce = await _read_nonce(client)
                add = compute_eik_nonce_hash(eik, nonce)
                req = build_beacon_action_request(utp_key, nonce, DATA_ID_DEACTIVATE_UTP, add)
                await client.write_gatt_char(BEACON_ACTIONS_CHR_UUID, req, response=True)
                notif = await asyncio.wait_for(queue.get(), timeout=5.0)
                verify_beacon_action_response(utp_key, nonce, notif)
                print("DEACTIVATE_UTP: OK")
            finally:
                await client.stop_notify(BEACON_ACTIONS_CHR_UUID)


async def cmd_dult(address: str, sound_start: bool, sound_stop: bool, get_id: bool) -> None:
    bleak = _import_bleak()
    queue: asyncio.Queue[bytes] = asyncio.Queue()

    def _on_ind(_sender: int, data: bytearray) -> None:
        queue.put_nowait(bytes(data))

    async with bleak.BleakClient(address) as client:
        await client.start_notify(DULT_ANOS_CHR_UUID, _on_ind)
        try:
            opcodes = [
                DULT_OP_GET_PRODUCT_DATA,
                DULT_OP_GET_MANUFACTURER_NAME,
                DULT_OP_GET_MODEL_NAME,
                DULT_OP_GET_ACCESSORY_CATEGORY,
                DULT_OP_GET_PROTOCOL_VERSION,
                DULT_OP_GET_ACCESSORY_CAPABILITIES,
                DULT_OP_GET_NETWORK_ID,
                DULT_OP_GET_FIRMWARE_VERSION,
            ]
            if get_id:
                opcodes.append(DULT_OP_GET_IDENTIFIER)
            if sound_start:
                opcodes.append(DULT_OP_SOUND_START)
            if sound_stop:
                opcodes.append(DULT_OP_SOUND_STOP)

            for op in opcodes:
                await client.write_gatt_char(DULT_ANOS_CHR_UUID, struct.pack("<H", op), response=True)
                ind = await asyncio.wait_for(queue.get(), timeout=5.0)
                print(parse_dult_response(ind))
        finally:
            await client.stop_notify(DULT_ANOS_CHR_UUID)


def run_selftest() -> None:
    """Verify pure parser, auth, and DULT decode helpers locally."""
    eid = bytes(range(20))
    frame = bytes([0x41]) + eid + bytes([0xAB])
    parsed = parse_fmdn_service_data(frame)
    assert parsed is not None
    assert parsed["utp_active"] is True
    assert parsed["eid"] == eid
    assert parsed["hashed_flags"] == 0xAB
    assert parse_fmdn_service_data(bytes([0x42]) + eid) is None
    assert parse_fmdn_service_data(bytes([0x40]) + eid[:10]) is None

    eik = bytes(range(32))
    acct_key = bytes(range(16))
    nonce = bytes.fromhex("0102030405060708")
    ring_key = derive_subkey(eik, KEY_SUFFIX_RING)
    assert len(ring_key) == 8

    req = build_beacon_action_request(acct_key, nonce, DATA_ID_READ_PARAMETERS)
    assert len(req) == 10 and req[0] == 0x00 and req[1] == 8

    add = b"\x01\x02\x03"
    resp_auth = compute_auth_segment(ring_key, nonce, DATA_ID_READ_RINGING_STATE, add, is_response=True)
    resp_pkt = bytes([DATA_ID_READ_RINGING_STATE, 8 + len(add)]) + resp_auth + add
    data_id, got_add = verify_beacon_action_response(ring_key, nonce, resp_pkt)
    assert data_id == DATA_ID_READ_RINGING_STATE and got_add == add

    dult_fw = parse_dult_response(struct.pack("<HI", 0x080A, (2 << 16) | (1 << 8) | 3))
    assert dult_fw["value"] == "2.1.3 (0x00020103)"
    dult_resp = parse_dult_response(struct.pack("<HHH", DULT_OP_COMMAND_RESPONSE, DULT_OP_SOUND_START, 0x0001))
    assert dult_resp["status_name"] == "INVALID_STATE"

    # Apple 0x004C Offline Finding roundtrip across all 4 top-2-bit patterns
    for lead in (0x00, 0x5A, 0x9E, 0xFF):
        pubkey = bytes([lead]) + bytes(range(1, 28))
        mac_bytes = bytes([pubkey[0] | 0xC0]) + pubkey[1:6]
        mac_str = ":".join(f"{b:02x}" for b in mac_bytes)
        mfg = bytes([0x12, 0x19, 0x10]) + pubkey[6:28] + bytes([pubkey[0] >> 6, 0x00])
        apple = parse_apple_offline_finding_adv(mac_str, mfg)
        assert apple is not None
        assert apple["network"] == "apple_findmy"
        assert apple["pubkey_hex"] == pubkey.hex()
        assert apple["status"] == 0x10
        assert apple["hint"] == 0x00

    # NIST P-224 generator G_x cross-check vector
    g_x = bytes.fromhex("b70e0cbd6bb4bf7f321390b94a03c1d356c21122343280d6115c1d21")
    g_mfg = bytes.fromhex("121900bf7f321390b94a03c1d356c21122343280d6115c1d210200")
    g_parsed = parse_apple_offline_finding_adv("f7:0e:0c:bd:6b:b4", g_mfg)
    assert g_parsed is not None and g_parsed["pubkey_hex"] == g_x.hex()

    # Apple negative validation cases
    assert parse_apple_offline_finding_adv("f7:0e:0c:bd:6b:b4", g_mfg[:-1]) is None
    assert parse_apple_offline_finding_adv("f7:0e:0c:bd:6b:b4", bytes([0x10]) + g_mfg[1:]) is None
    assert parse_apple_offline_finding_adv("f7:0e:0c:bd:6b:b4", bytes([0x12, 0x18]) + g_mfg[2:]) is None
    assert parse_apple_offline_finding_adv("12345678-1234-1234-1234-1234567890ab", g_mfg) is None
    print("ble_test_client selftest: OK")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="ESP32FirmwareV2 BLE test client (FHN v1.3 + DULT + Apple Find My)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan for Google FMDN (0xFEAA) and Apple Find My (0x004C) trackers")
    p_scan.add_argument("--timeout", type=float, default=5.0)

    p_info = sub.add_parser("info", help="Query READ_PARAMETERS and READ_PROVISIONING_STATE")
    p_info.add_argument("--address", required=True)
    p_info.add_argument("--account-key", required=True, help="16-byte account key in hex")

    p_ring = sub.add_parser("ring", help="Start or stop ringing via Beacon Actions")
    p_ring.add_argument("--address", required=True)
    p_ring.add_argument("--eik", default=None, help="32-byte EIK in hex (omit only in UTP skip-auth mode)")
    p_ring.add_argument("--components", type=int, default=1)
    p_ring.add_argument("--timeout-ds", type=int, default=50)
    p_ring.add_argument("--volume", type=int, default=2)
    p_ring.add_argument("--stop", action="store_true")

    p_utp = sub.add_parser("utp", help="Activate or deactivate unwanted tracking protection")
    p_utp.add_argument("--address", required=True)
    p_utp.add_argument("--eik", required=True, help="32-byte EIK in hex")
    p_utp.add_argument("--deactivate", action="store_true")
    p_utp.add_argument("--skip-ring-auth", action="store_true")

    p_dult = sub.add_parser("dult", help="Query DULT ANOS accessory info and controls")
    p_dult.add_argument("--address", required=True)
    p_dult.add_argument("--sound-start", action="store_true")
    p_dult.add_argument("--sound-stop", action="store_true")
    p_dult.add_argument("--get-id", action="store_true")

    sub.add_parser("selftest", help="Run pure parser/auth unit tests locally")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "selftest":
        run_selftest()
        return 0
    if args.command == "scan":
        asyncio.run(cmd_scan(args.timeout))
    elif args.command == "info":
        asyncio.run(cmd_info(args.address, args.account_key))
    elif args.command == "ring":
        asyncio.run(
            cmd_ring(args.address, args.eik, args.components, args.timeout_ds, args.volume, args.stop)
        )
    elif args.command == "utp":
        asyncio.run(cmd_utp(args.address, args.eik, args.deactivate, args.skip_ring_auth))
    elif args.command == "dult":
        asyncio.run(cmd_dult(args.address, args.sound_start, args.sound_stop, args.get_id))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
