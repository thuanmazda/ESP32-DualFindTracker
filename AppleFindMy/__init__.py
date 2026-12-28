"""Apple Find My / OpenHaystack SECP224r1 key generation and Offline Finding payload helpers."""

from __future__ import annotations

from importlib import import_module
from typing import Any

__all__ = [
    "APPLE_COMPANY_ID",
    "APPLE_FINDMY_ADV_LEN",
    "APPLE_FINDMY_MAX_KEYS",
    "APPLE_FINDMY_PUBKEY_LEN",
    "build_apple_adv_payload",
    "build_apple_mac",
    "format_apple_mac",
    "format_openhaystack_keys",
    "generate_apple_keypair",
    "generate_apple_keys",
    "keypair_from_private_bytes",
    "reconstruct_pubkey_from_adv",
    "write_key_bundle",
]


def __getattr__(name: str) -> Any:
    if name in __all__:
        mod = import_module(f"{__name__}.generate_apple_key")
        return getattr(mod, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
