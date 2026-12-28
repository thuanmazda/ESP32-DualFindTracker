#
#  GoogleFindMyTools - A set of tools to interact with the Google Find My API
#  Copyright © 2024 Leon Böttger. All rights reserved.
#

import argparse
import base64
import json
import os
import re
import secrets
import sys
import time

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from FMDNCrypto.eid_generator import generate_eid
from SpotApi.CreateBleDevice.config import default_rotating_model_id

_MAC_HEX_RE = re.compile(r"^[0-9a-fA-F]{12}$")
_APPLE_PUBKEY_HEX_RE = re.compile(r"^[0-9a-fA-F]{56}$")
_NTP_SYNC_TIMEOUT_S = 25.0

_APPLE_JSON_KEY_CANDIDATES = (
    "adv_key_hex",
    "advertisement_key_hex",
    "public_key_hex",
    "pubkey_hex",
    "adv_key",
    "advertisement_key",
    "public_key",
    "pubkey",
    "adv_key_b64",
    "advertisement_key_b64",
    "public_key_b64",
    "pubkey_b64",
)


def parse_mac_bytes(mac_str: str) -> bytes:
    """Parse a colon/hyphen-separated or bare 12-hex MAC string into 6 bytes."""
    if not isinstance(mac_str, str):
        raise ValueError("MAC address must be a string")
    cleaned = mac_str.strip().replace(":", "").replace("-", "")
    if not _MAC_HEX_RE.match(cleaned):
        raise ValueError(f"Invalid MAC address format: {mac_str!r}")
    return bytes.fromhex(cleaned)


def format_mac(mac_bytes: bytes) -> str:
    if len(mac_bytes) != 6:
        raise ValueError("MAC address must be 6 bytes")
    return ":".join(f"{b:02x}" for b in mac_bytes)


def format_set_prov_cmd(eik: bytes, account_key: bytes, clock_s: int) -> str:
    """Format the UART SET_PROV command without logging secrets."""
    if len(eik) != 32:
        raise ValueError("eik must be 32 bytes")
    if len(account_key) != 16:
        raise ValueError("account_key must be 16 bytes")
    clock_int = int(clock_s)
    if not (0 <= clock_int <= 0xFFFFFFFF):
        raise ValueError("clock_s must fit in uint32")
    return f"PROV SET_PROV {eik.hex()} {account_key.hex()} {clock_int}"


def format_set_pair_date_cmd(pair_date: int) -> str:
    """Format the UART SET_PAIR_DATE command (uint32 Unix seconds)."""
    pair_date_int = int(pair_date)
    if not (0 <= pair_date_int <= 0xFFFFFFFF):
        raise ValueError("pair_date must fit in uint32")
    return f"PROV SET_PAIR_DATE {pair_date_int}"


def format_set_wifi_cmd(ssid: str, password: str = "") -> str:
    """Format the UART SET_WIFI command with UTF-8 hex encoding without logging password."""
    if not isinstance(ssid, str):
        raise ValueError("Wi-Fi SSID must be a string")
    if password is None:
        password = ""
    if not isinstance(password, str):
        raise ValueError("Wi-Fi password must be a string")

    ssid_bytes = ssid.encode("utf-8")
    if not (1 <= len(ssid_bytes) <= 32):
        raise ValueError("Wi-Fi SSID must be 1..32 UTF-8 bytes")

    pass_bytes = password.encode("utf-8")
    if len(pass_bytes) > 64:
        raise ValueError("Wi-Fi password must be <= 64 UTF-8 bytes")

    pass_token = "-" if len(pass_bytes) == 0 else pass_bytes.hex()
    return f"PROV SET_WIFI {ssid_bytes.hex()} {pass_token}"


def _normalize_apple_pubkey_hex(value: str) -> str | None:
    """Normalize a 28-byte SECP224r1 public key from 56-hex or base64 into lowercase 56-hex."""
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if not stripped:
        return None

    hex_candidate = stripped
    if hex_candidate.lower().startswith("0x"):
        hex_candidate = hex_candidate[2:]
    hex_candidate = hex_candidate.replace(":", "").replace("-", "").replace(" ", "")
    if _APPLE_PUBKEY_HEX_RE.match(hex_candidate):
        return hex_candidate.lower()

    # Try standard / URL-safe base64 decoding for 28-byte Apple advertisement keys
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            padded = stripped + "=" * ((4 - len(stripped) % 4) % 4)
            decoded = decoder(padded.encode("ascii"))
            if len(decoded) == 28:
                return decoded.hex()
        except Exception:
            continue

    return None


def format_apple_key_cmd(pubkey_hex: str, append: bool = False) -> str:
    """Format PROV SET_APPLE_KEY or PROV ADD_APPLE_KEY for a 28-byte (56-hex) pubkey."""
    if not isinstance(pubkey_hex, str):
        raise ValueError("Apple public key must be a 56-character hex string")
    cleaned = pubkey_hex.strip()
    if not _APPLE_PUBKEY_HEX_RE.match(cleaned):
        raise ValueError("Apple public key must be exactly 56 hexadecimal characters (28 bytes)")
    verb = "ADD_APPLE_KEY" if append else "SET_APPLE_KEY"
    return f"PROV {verb} {cleaned.lower()}"


def _extract_pubkeys_from_json_obj(obj) -> list[str]:
    """Extract one or more 56-hex Apple public keys from a parsed JSON object."""
    results: list[str] = []
    if isinstance(obj, str):
        norm = _normalize_apple_pubkey_hex(obj)
        if norm:
            results.append(norm)
        return results

    if isinstance(obj, list):
        for item in obj:
            results.extend(_extract_pubkeys_from_json_obj(item))
        return results

    if isinstance(obj, dict):
        for field in _APPLE_JSON_KEY_CANDIDATES:
            if field in obj and isinstance(obj[field], str):
                norm = _normalize_apple_pubkey_hex(obj[field])
                if norm:
                    results.append(norm)
                    break

        if not results:
            for list_field in ("keys", "accessories", "public_keys", "adv_keys"):
                if isinstance(obj.get(list_field), list):
                    results.extend(_extract_pubkeys_from_json_obj(obj[list_field]))
                    if results:
                        break

    return results


def load_apple_pubkeys(spec: str) -> list[str]:
    """Load one or more 56-hex Apple public keys from a raw hex string or .json/.keys file."""
    if not isinstance(spec, str) or not spec.strip():
        raise ValueError("Apple key argument cannot be empty")

    stripped = spec.strip()
    if _APPLE_PUBKEY_HEX_RE.match(stripped):
        return [stripped.lower()]

    if not os.path.isfile(stripped):
        raise ValueError(
            "Apple key must be a 56-character hex string (28 bytes) or path to a .json/.keys file"
        )

    with open(stripped, "r", encoding="utf-8") as f:
        content = f.read()

    # 1. Try JSON format (e.g. AppleFindMy/generate_apple_key.py output)
    trimmed = content.lstrip()
    if trimmed.startswith("{") or trimmed.startswith("[") or stripped.lower().endswith(".json"):
        try:
            parsed = json.loads(content)
            keys = _extract_pubkeys_from_json_obj(parsed)
            if keys:
                return keys
        except json.JSONDecodeError:
            if stripped.lower().endswith(".json"):
                raise ValueError(f"Invalid JSON in Apple key file: {stripped}")

    # 2. Parse OpenHaystack / FindMy .keys text format (never read/log private keys)
    keys: list[str] = []
    bare_hex_keys: list[str] = []
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" in line:
            label, value = line.split(":", 1)
            label_norm = label.strip().lower()
            if "private" in label_norm or "hashed" in label_norm:
                continue
            if any(tok in label_norm for tok in ("advertisement", "adv", "public", "pubkey")):
                norm = _normalize_apple_pubkey_hex(value)
                if norm:
                    keys.append(norm)
        elif _APPLE_PUBKEY_HEX_RE.match(line):
            bare_hex_keys.append(line.lower())

    found = keys or bare_hex_keys
    if not found:
        raise ValueError(f"No valid 28-byte Apple Find My public key found in {stripped!r}")
    return found


def parse_resp_line(line: str) -> dict | None:
    """Parse a single UART response line starting with 'RESP '; ignore log lines."""
    if not isinstance(line, str):
        return None
    stripped = line.strip()
    if not stripped.startswith("RESP "):
        return None

    parts = stripped[5:].split()
    if not parts:
        return None

    status = parts[0]
    args = []
    fields = {}
    for token in parts[1:]:
        if "=" in token:
            key, val = token.split("=", 1)
            fields[key] = val
        else:
            args.append(token)

    return {
        "status": status,
        "args": args,
        "fields": fields,
        "raw": stripped[5:],
    }


def parse_mac_response(line: str) -> str | None:
    """Extract normalized lowercase colon-separated MAC from 'RESP MAC xx:xx:...'."""
    parsed = parse_resp_line(line)
    if not parsed or parsed["status"] != "MAC":
        return None
    candidate = parsed["args"][0] if parsed["args"] else parsed["fields"].get("mac")
    if not candidate:
        return None
    try:
        return format_mac(parse_mac_bytes(candidate))
    except ValueError:
        return None


def send_prov_command(ser, cmd: str, timeout: float = 5.0) -> dict:
    """Send a PROV command over a serial-like object and await its RESP line."""
    ser.write((cmd + "\n").encode("ascii"))
    if hasattr(ser, "flush"):
        ser.flush()

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        raw = ser.readline()
        if not raw:
            continue
        line = raw.decode("utf-8", errors="ignore") if isinstance(raw, (bytes, bytearray)) else str(raw)
        parsed = parse_resp_line(line)
        if parsed is None:
            continue
        if parsed["status"] == "ERR":
            raise RuntimeError(f"Device returned error: {parsed['raw']}")
        return parsed

    raise TimeoutError(f"Timed out waiting for RESP after command ({cmd.split()[0:2]})")


def wait_for_pong(ser, retries: int = 4, per_try_timeout: float = 2.0) -> dict:
    """Wait for the ESP32 to finish booting (if opening COM reset it) and answer PROV PING."""
    last_err = None
    for _ in range(retries):
        try:
            return send_prov_command(ser, "PROV PING", timeout=per_try_timeout)
        except TimeoutError as exc:
            last_err = exc
    raise last_err if last_err else TimeoutError("Timed out waiting for PROV PING")


def _open_serial(port: str, baud: int, timeout: float = 0.5):
    import serial  # Lazy import so --dry-run and unit tests work without pyserial

    ser = serial.Serial()
    ser.port = port
    ser.baudrate = baud
    ser.timeout = timeout
    ser.dtr = False
    ser.rts = False
    ser.open()
    # Allow CP210x/CH340 boards that pulse EN on port open to finish booting.
    time.sleep(0.25)
    if hasattr(ser, "reset_input_buffer"):
        ser.reset_input_buffer()
    return ser


def _save_backup_file(path: str, bundle: dict) -> None:
    backup = {
        "user_name": bundle.get("user_name"),
        "model_id": bundle.get("model_id"),
        "canonic_id": bundle.get("canonic_id"),
        "pair_date": bundle.get("pair_date"),
        "ble_mac": bundle.get("ble_mac"),
        "initial_eid_hex": bundle.get("initial_eid_hex"),
        "eik_hex": bundle["eik"].hex(),
        "account_key_hex": bundle["account_key"].hex(),
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(backup, f, indent=2)
        f.write("\n")
    print(f"[ProvisionSerial] Saved backup to {path}. WARNING: contains sensitive keys; do NOT commit it to git.")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Provision ESP32 FHN v2 rotating tracker over UART.")
    parser.add_argument("--port", help="Serial port (e.g. COM5 or /dev/ttyUSB0)")
    parser.add_argument("--baud", type=int, default=115200, help="Serial baud rate (default: 115200)")
    parser.add_argument("--name", default="ESP32-FHN-V2", help="Tracker display name (default: ESP32-FHN-V2)")
    parser.add_argument("--model-id", default=default_rotating_model_id, help=f"Fast Pair model ID (default: {default_rotating_model_id})")
    parser.add_argument("--register", action="store_true", help="Register a new Google FHN v2 tracker even when combined with Wi-Fi/Apple flags")
    parser.add_argument("--dry-run", action="store_true", help="Generate keys locally and skip Google API / device writes")
    parser.add_argument("--status-only", action="store_true", help="Query PING, MAC, and STATUS only")
    parser.add_argument("--sync-clock", help="Send PROV SET_CLOCK <uint32_offset_s|now> ('now' computes time - pair_date)")
    parser.add_argument("--pair-date", type=int, help="Unix pair_date used with --sync-clock now or PROV SET_PAIR_DATE")
    parser.add_argument("--reset", action="store_true", help="Send PROV FACTORY_RESET")
    parser.add_argument("--save-backup", help="Optional path to save provisioning backup JSON (do NOT commit)")

    # Wi-Fi SNTP clock sync options (ESP32FirmwareV2 v2.1.0+)
    parser.add_argument("--wifi-ssid", help="Configure Wi-Fi SSID for periodic SNTP clock sync (1..32 UTF-8 bytes)")
    parser.add_argument("--wifi-pass", default=None, help="Wi-Fi password for --wifi-ssid (omit or '' for open network; never logged)")
    parser.add_argument("--clear-wifi", action="store_true", help="Clear saved Wi-Fi credentials on device (PROV CLEAR_WIFI)")
    parser.add_argument("--sync-ntp", action="store_true", help="Trigger immediate Wi-Fi SNTP clock sync on device (PROV SYNC_NTP)")

    # Apple Find My dual-network options (ESP32FirmwareV2 v2.1.0+)
    parser.add_argument("--apple-key", help="Set primary Apple Find My pubkey (56-hex or .json/.keys file)")
    parser.add_argument("--add-apple-key", "--apple-add-key", dest="add_apple_key", action="append", default=None, help="Append an Apple Find My pubkey (56-hex or .json/.keys file; repeatable)")
    parser.add_argument("--clear-apple", action="store_true", help="Clear stored Apple Find My keys on device (PROV CLEAR_APPLE)")
    parser.add_argument("--apple-status", action="store_true", help="Query Apple Find My status on device (PROV GET_APPLE)")
    return parser


def _resolve_clock_seconds(sync_clock_arg: str, pair_date_arg: int | None) -> int:
    if sync_clock_arg.lower() == "now":
        pair_date = pair_date_arg
        if pair_date is None:
            from SpotApi.CreateBleDevice.rotating_registry import load_registry
            reg = load_registry()
            entries = list(reg.get("devices", {}).values()) if isinstance(reg, dict) else []
            if not entries:
                raise ValueError("--pair-date is required with --sync-clock now when rotating registry is empty")
            pair_date = int(entries[-1]["pair_date"])
        clock_s = max(0, int(time.time()) - int(pair_date))
    else:
        clock_s = int(sync_clock_arg)
    if not (0 <= clock_s <= 0xFFFFFFFF):
        raise ValueError("--sync-clock must resolve to uint32 seconds since pair_date")
    return clock_s


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.wifi_pass is not None and args.wifi_ssid is None:
        parser.error("--wifi-pass requires --wifi-ssid")

    if args.dry_run:
        pair_date = int(time.time())
        eik = secrets.token_bytes(32)
        account_key = secrets.token_bytes(16)
        initial_eid = generate_eid(eik, 0).hex()
        ble_mac = None

        if args.port:
            with _open_serial(args.port, args.baud) as ser:
                pong = wait_for_pong(ser)
                mac_resp = send_prov_command(ser, "PROV GET_MAC")
                ble_mac = parse_mac_response("RESP " + mac_resp["raw"])
                print(f"[ProvisionSerial] PING: {pong['raw']} | MAC: {ble_mac}")

        print(
            f"[ProvisionSerial] Dry-run complete: name={args.name!r} model_id={args.model_id} "
            f"pair_date={pair_date} ble_mac={ble_mac} initial_eid={initial_eid}"
        )
        print("[ProvisionSerial] Raw EIK and Account Key were NOT printed and no API/write calls were made.")
        if args.save_backup:
            _save_backup_file(
                args.save_backup,
                {
                    "user_name": args.name,
                    "model_id": args.model_id,
                    "canonic_id": None,
                    "pair_date": pair_date,
                    "ble_mac": ble_mac,
                    "initial_eid_hex": initial_eid,
                    "eik": eik,
                    "account_key": account_key,
                },
            )
        return 0

    if not args.port:
        parser.error("--port is required unless --dry-run is specified")

    # Pre-validate local arguments before opening the serial port
    wifi_cmd = format_set_wifi_cmd(args.wifi_ssid, args.wifi_pass or "") if args.wifi_ssid is not None else None
    apple_set_keys = load_apple_pubkeys(args.apple_key) if args.apple_key is not None else []
    apple_add_keys: list[str] = []
    for item in args.add_apple_key or []:
        apple_add_keys.extend(load_apple_pubkeys(item))

    has_maintenance_action = any([
        args.reset,
        args.status_only,
        args.sync_clock is not None,
        args.clear_wifi,
        args.wifi_ssid is not None,
        args.sync_ntp,
        args.clear_apple,
        args.apple_key is not None,
        bool(args.add_apple_key),
        args.apple_status,
    ])
    should_register = args.register or not has_maintenance_action

    with _open_serial(args.port, args.baud) as ser:
        pong = wait_for_pong(ser)
        print(f"[ProvisionSerial] PING: {pong['raw']}")

        if args.reset:
            resp = send_prov_command(ser, "PROV FACTORY_RESET")
            print(f"[ProvisionSerial] FACTORY_RESET: {resp['raw']}")

        if should_register:
            mac_resp = send_prov_command(ser, "PROV GET_MAC")
            mac_str = parse_mac_response("RESP " + mac_resp["raw"])
            if not mac_str:
                raise RuntimeError(f"Could not parse MAC from device response: {mac_resp['raw']}")
            print(f"[ProvisionSerial] MAC: {mac_str}")

            from SpotApi.CreateBleDevice.create_ble_device import register_esp32_rotating

            mac_bytes = parse_mac_bytes(mac_str)
            bundle = register_esp32_rotating(
                user_name=args.name,
                ble_mac_bytes=mac_bytes,
                model_id=args.model_id,
            )

            # Beacon clock is seconds since pair_date (0 at registration), matching create_ble_device.py.
            initial_clock_s = max(0, int(time.time()) - int(bundle["pair_date"]))
            set_prov_cmd = format_set_prov_cmd(bundle["eik"], bundle["account_key"], initial_clock_s)
            resp = send_prov_command(ser, set_prov_cmd)
            print(
                f"[ProvisionSerial] Provisioned OK: canonic_id={bundle.get('canonic_id')} "
                f"pair_date={bundle['pair_date']} clock_s={initial_clock_s} resp={resp['raw']}"
            )

            try:
                pd_resp = send_prov_command(ser, format_set_pair_date_cmd(bundle["pair_date"]))
                print(f"[ProvisionSerial] SET_PAIR_DATE: {pd_resp['raw']}")
            except RuntimeError as exc:
                print(
                    f"[ProvisionSerial] Warning: SET_PAIR_DATE not accepted by firmware ({exc}). "
                    "Upgrade to ESP32FirmwareV2 v2.1.0+ for Wi-Fi SNTP auto-sync."
                )

            if args.save_backup:
                _save_backup_file(args.save_backup, bundle)

        elif args.pair_date is not None and args.sync_clock is None:
            pd_resp = send_prov_command(ser, format_set_pair_date_cmd(args.pair_date))
            print(f"[ProvisionSerial] SET_PAIR_DATE: {pd_resp['raw']}")

        if args.sync_clock is not None:
            clock_s = _resolve_clock_seconds(args.sync_clock, args.pair_date)
            resp = send_prov_command(ser, f"PROV SET_CLOCK {clock_s}")
            print(f"[ProvisionSerial] SET_CLOCK: {resp['raw']}")

        if args.clear_wifi:
            resp = send_prov_command(ser, "PROV CLEAR_WIFI")
            print(f"[ProvisionSerial] CLEAR_WIFI: {resp['raw']}")

        if wifi_cmd is not None:
            resp = send_prov_command(ser, wifi_cmd)
            print(f"[ProvisionSerial] SET_WIFI (ssid={args.wifi_ssid!r}, password=<redacted>): {resp['raw']}")

        if args.sync_ntp:
            resp = send_prov_command(ser, "PROV SYNC_NTP", timeout=_NTP_SYNC_TIMEOUT_S)
            print(f"[ProvisionSerial] SYNC_NTP: {resp['raw']}")

        if args.clear_apple:
            resp = send_prov_command(ser, "PROV CLEAR_APPLE")
            print(f"[ProvisionSerial] CLEAR_APPLE: {resp['raw']}")

        if apple_set_keys:
            resp = send_prov_command(ser, format_apple_key_cmd(apple_set_keys[0], append=False))
            print(f"[ProvisionSerial] SET_APPLE_KEY: {resp['raw']}")
            for extra_key in apple_set_keys[1:]:
                resp = send_prov_command(ser, format_apple_key_cmd(extra_key, append=True))
                print(f"[ProvisionSerial] ADD_APPLE_KEY: {resp['raw']}")

        for extra_key in apple_add_keys:
            resp = send_prov_command(ser, format_apple_key_cmd(extra_key, append=True))
            print(f"[ProvisionSerial] ADD_APPLE_KEY: {resp['raw']}")

        if args.apple_status:
            resp = send_prov_command(ser, "PROV GET_APPLE")
            print(f"[ProvisionSerial] GET_APPLE: {resp['raw']}")

        if args.status_only:
            mac_resp = send_prov_command(ser, "PROV GET_MAC")
            mac_str = parse_mac_response("RESP " + mac_resp["raw"])
            if not mac_str:
                raise RuntimeError(f"Could not parse MAC from device response: {mac_resp['raw']}")
            print(f"[ProvisionSerial] MAC: {mac_str}")
            status_resp = send_prov_command(ser, "PROV GET_STATUS")
            print(f"[ProvisionSerial] STATUS: {status_resp['raw']}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
