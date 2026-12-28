#!/usr/bin/env python3
"""Apple Find My / OpenHaystack (SECP224r1, 0x004C) key generator & payload verifier.

Generates 1..16 SECP224r1 keypairs compatible with OpenHaystack, macless-haystack,
FindMy.py, and ESP32FirmwareV2 dual-network provisioning.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec

APPLE_FINDMY_PUBKEY_LEN = 28
APPLE_FINDMY_ADV_LEN = 31
APPLE_FINDMY_MAX_KEYS = 16
APPLE_COMPANY_ID = 0x004C


def build_apple_mac(pub_key: bytes) -> bytes:
    """Return the 6-byte big-endian Static Random BLE MAC for a 28-byte SECP224r1 public key."""
    if len(pub_key) != APPLE_FINDMY_PUBKEY_LEN:
        raise ValueError(f"pub_key must be {APPLE_FINDMY_PUBKEY_LEN} bytes, got {len(pub_key)}")
    return bytes([pub_key[0] | 0xC0]) + pub_key[1:6]


def format_apple_mac(pub_key: bytes) -> str:
    """Format the big-endian Static Random BLE MAC as lowercase colon-separated hex."""
    return ":".join(f"{b:02x}" for b in build_apple_mac(pub_key))


def build_apple_adv_payload(pub_key: bytes, status_byte: int = 0x00) -> bytes:
    """Build the exact 31-byte Apple Offline Finding (0x004C) BLE advertisement payload."""
    if len(pub_key) != APPLE_FINDMY_PUBKEY_LEN:
        raise ValueError(f"pub_key must be {APPLE_FINDMY_PUBKEY_LEN} bytes, got {len(pub_key)}")
    if not (0 <= status_byte <= 0xFF):
        raise ValueError(f"status_byte must be in 0..255, got {status_byte}")

    payload = (
        bytes([0x1E, 0xFF, 0x4C, 0x00, 0x12, 0x19, status_byte])
        + pub_key[6:28]
        + bytes([pub_key[0] >> 6, 0x00])
    )
    assert len(payload) == APPLE_FINDMY_ADV_LEN
    return payload


def reconstruct_pubkey_from_adv(mac_bytes_be: bytes | str, adv_31b: bytes) -> bytes:
    """Reconstruct and verify the full 28-byte public key from big-endian MAC + 31-byte adv."""
    if isinstance(mac_bytes_be, str):
        cleaned = mac_bytes_be.strip().replace(":", "").replace("-", "")
        if len(cleaned) != 12:
            raise ValueError(f"Invalid MAC string: {mac_bytes_be!r}")
        mac = bytes.fromhex(cleaned)
    else:
        mac = bytes(mac_bytes_be)

    if len(mac) != 6:
        raise ValueError(f"mac_bytes_be must be 6 bytes, got {len(mac)}")
    if (mac[0] & 0xC0) != 0xC0:
        raise ValueError(f"MAC is not a Static Random Address (top bits != 0b11): 0x{mac[0]:02x}")

    adv = bytes(adv_31b)
    if len(adv) != APPLE_FINDMY_ADV_LEN:
        raise ValueError(f"adv_31b must be {APPLE_FINDMY_ADV_LEN} bytes, got {len(adv)}")
    if adv[0:6] != bytes([0x1E, 0xFF, 0x4C, 0x00, 0x12, 0x19]):
        raise ValueError(f"Invalid Apple Offline Finding header: {adv[0:6].hex()}")
    if adv[29] > 0x03:
        raise ValueError(f"Invalid top-bits byte at adv[29]: 0x{adv[29]:02x}")

    b0 = (mac[0] & 0x3F) | ((adv[29] & 0x03) << 6)
    return bytes([b0]) + mac[1:6] + adv[7:29]


def keypair_from_private_bytes(priv_bytes: bytes, status_byte: int = 0x00) -> dict[str, Any]:
    """Build a complete Apple Find My keypair record from a 28-byte big-endian SECP224r1 scalar."""
    if len(priv_bytes) != APPLE_FINDMY_PUBKEY_LEN:
        raise ValueError(f"priv_bytes must be {APPLE_FINDMY_PUBKEY_LEN} bytes, got {len(priv_bytes)}")
    scalar = int.from_bytes(priv_bytes, "big")
    if scalar <= 0:
        raise ValueError("Private scalar must be positive")

    priv_key = ec.derive_private_key(scalar, ec.SECP224R1())
    pub_x = priv_key.public_key().public_numbers().x
    pub_bytes = pub_x.to_bytes(APPLE_FINDMY_PUBKEY_LEN, "big")
    hashed_adv = hashlib.sha256(pub_bytes).digest()

    mac_bytes = build_apple_mac(pub_bytes)
    adv_bytes = build_apple_adv_payload(pub_bytes, status_byte=status_byte)
    reconstructed = reconstruct_pubkey_from_adv(mac_bytes, adv_bytes)
    if reconstructed != pub_bytes:
        raise RuntimeError("Internal self-check failed: reconstructed public key mismatch")

    return {
        "private_key_bytes": bytes(priv_bytes),
        "private_key_hex": priv_bytes.hex(),
        "private_key_b64": base64.b64encode(priv_bytes).decode("ascii"),
        "advertisement_key_bytes": pub_bytes,
        "advertisement_key_hex": pub_bytes.hex(),
        "advertisement_key_b64": base64.b64encode(pub_bytes).decode("ascii"),
        "hashed_adv_key_bytes": hashed_adv,
        "hashed_adv_key_hex": hashed_adv.hex(),
        "hashed_adv_key_b64": base64.b64encode(hashed_adv).decode("ascii"),
        "ble_mac_bytes": mac_bytes,
        "ble_mac": ":".join(f"{b:02x}" for b in mac_bytes),
        "adv_payload_bytes": adv_bytes,
        "adv_payload_hex": adv_bytes.hex(),
        "status_byte": status_byte,
    }


def generate_apple_keypair(status_byte: int = 0x00) -> dict[str, Any]:
    """Generate one random SECP224r1 Apple Find My / OpenHaystack keypair."""
    priv_key = ec.generate_private_key(ec.SECP224R1())
    priv_val = priv_key.private_numbers().private_value
    priv_bytes = priv_val.to_bytes(APPLE_FINDMY_PUBKEY_LEN, "big")
    return keypair_from_private_bytes(priv_bytes, status_byte=status_byte)


def generate_apple_keys(count: int = 1, status_byte: int = 0x00) -> list[dict[str, Any]]:
    """Generate 1..16 SECP224r1 Apple Find My keypairs."""
    if not (1 <= count <= APPLE_FINDMY_MAX_KEYS):
        raise ValueError(f"count must be between 1 and {APPLE_FINDMY_MAX_KEYS}, got {count}")
    return [generate_apple_keypair(status_byte=status_byte) for _ in range(count)]


def format_openhaystack_keys(keys: list[dict[str, Any]]) -> str:
    """Format keypairs in OpenHaystack / FindMy.py / macless-haystack .keys text format."""
    blocks = []
    for k in keys:
        blocks.append(
            f"Private key: {k['private_key_b64']}\n"
            f"Advertisement key: {k['advertisement_key_b64']}\n"
            f"Hashed adv key: {k['hashed_adv_key_b64']}"
        )
    return "\n\n".join(blocks) + "\n"


def _to_json_bundle(keys: list[dict[str, Any]]) -> dict[str, Any]:
    entries = []
    for idx, k in enumerate(keys):
        entries.append(
            {
                "index": idx,
                "private_key_b64": k["private_key_b64"],
                "private_key_hex": k["private_key_hex"],
                "advertisement_key_b64": k["advertisement_key_b64"],
                "advertisement_key_hex": k["advertisement_key_hex"],
                "hashed_adv_key_b64": k["hashed_adv_key_b64"],
                "hashed_adv_key_hex": k["hashed_adv_key_hex"],
                "ble_mac": k["ble_mac"],
                "adv_payload_hex": k["adv_payload_hex"],
                "status_byte": k["status_byte"],
            }
        )
    return {
        "format": "apple_findmy_openhaystack_v1",
        "curve": "SECP224R1",
        "count": len(entries),
        "keys": entries,
    }


def write_key_bundle(prefix: str | os.PathLike[str], keys: list[dict[str, Any]]) -> tuple[Path, Path]:
    """Write `<prefix>.keys` (OpenHaystack format) and `<prefix>.json` (structured bundle)."""
    base = str(prefix)
    keys_path = Path(f"{base}.keys")
    json_path = Path(f"{base}.json")

    keys_path.parent.mkdir(parents=True, exist_ok=True)
    keys_path.write_text(format_openhaystack_keys(keys), encoding="utf-8")
    json_path.write_text(json.dumps(_to_json_bundle(keys), indent=2) + "\n", encoding="utf-8")

    if os.name != "nt":
        os.chmod(keys_path, 0o600)
        os.chmod(json_path, 0o600)

    return keys_path, json_path


def _parse_status_byte(value: str) -> int:
    parsed = int(value, 0)
    if not (0 <= parsed <= 0xFF):
        raise argparse.ArgumentTypeError("status must be in 0..255 (0x00..0xFF)")
    return parsed


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate SECP224r1 Apple Find My / OpenHaystack keys for ESP32FirmwareV2"
    )
    parser.add_argument(
        "--count",
        type=int,
        default=1,
        help=f"Number of SECP224r1 keypairs to generate (1..{APPLE_FINDMY_MAX_KEYS}, default: 1)",
    )
    parser.add_argument(
        "--out",
        type=str,
        default=None,
        help="Output file prefix; writes <prefix>.keys (OpenHaystack) and <prefix>.json",
    )
    parser.add_argument(
        "--port",
        type=str,
        default="COM5",
        help="Serial port shown in the ready-to-run provision_serial.py command (default: COM5)",
    )
    parser.add_argument(
        "--status",
        type=_parse_status_byte,
        default=0x00,
        help="Offline Finding status byte in decimal or hex (default: 0x00)",
    )
    parser.add_argument(
        "--show-private",
        action="store_true",
        help="Explicitly print raw base64 private keys to stdout (off by default)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not (1 <= args.count <= APPLE_FINDMY_MAX_KEYS):
        parser.error(f"--count must be between 1 and {APPLE_FINDMY_MAX_KEYS}")

    keys = generate_apple_keys(count=args.count, status_byte=args.status)

    if args.out:
        keys_path, json_path = write_key_bundle(args.out, keys)
        print(f"Wrote OpenHaystack keys: {keys_path}")
        print(f"Wrote JSON bundle:       {json_path}")

    for idx, k in enumerate(keys):
        print(f"\n[Key {idx + 1}/{len(keys)}]")
        print(f"Public key (hex):  {k['advertisement_key_hex']}")
        print(f"BLE MAC:           {k['ble_mac']}")
        print(f"Hashed adv key:    {k['hashed_adv_key_b64']}")
        print(f"31B Adv payload:   {k['adv_payload_hex']}")
        if args.show_private:
            print(f"Private key (b64): {k['private_key_b64']}")

    print("\nProvision command(s):")
    first_hex = keys[0]["advertisement_key_hex"]
    print(f"  python SpotApi/CreateBleDevice/provision_serial.py --port {args.port} --apple-key {first_hex}")
    for k in keys[1:]:
        print(
            f"  python SpotApi/CreateBleDevice/provision_serial.py --port {args.port} "
            f"--apple-add-key {k['advertisement_key_hex']}"
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
