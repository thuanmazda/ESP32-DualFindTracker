"""Unit tests for Apple Find My / OpenHaystack key generator & payload parity with C."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec

from AppleFindMy import generate_apple_key as gak

# Allow importing ble_test_client directly for cross-layer verification
_BLE_TEST_DIR = str(Path(__file__).resolve().parent.parent / "ESP32FirmwareV2" / "test")
if _BLE_TEST_DIR not in sys.path:
    sys.path.insert(0, _BLE_TEST_DIR)
import ble_test_client  # noqa: E402


class TestAppleFindMyKeygenAndPayload(unittest.TestCase):
    def test_nist_p224_generator_vector_matches_c_implementation(self):
        """Cross-check exact vector against ESP32FirmwareV2/test/test_apple_findmy.c."""
        priv_one = (1).to_bytes(28, "big")
        kp = gak.keypair_from_private_bytes(priv_one, status_byte=0x00)

        expected_gx_hex = "b70e0cbd6bb4bf7f321390b94a03c1d356c21122343280d6115c1d21"
        expected_mac = "f7:0e:0c:bd:6b:b4"
        expected_adv_hex = (
            "1eff4c00121900"
            "bf7f321390b94a03c1d356c21122343280d6115c1d21"
            "0200"
        )

        self.assertEqual(kp["advertisement_key_hex"], expected_gx_hex)
        self.assertEqual(kp["ble_mac"], expected_mac)
        self.assertEqual(kp["adv_payload_hex"], expected_adv_hex)
        self.assertEqual(len(kp["adv_payload_bytes"]), 31)

        # Verify hashed adv key matches SHA256(adv_key_28B) base64
        expected_hash_b64 = base64.b64encode(
            hashlib.sha256(bytes.fromhex(expected_gx_hex)).digest()
        ).decode("ascii")
        self.assertEqual(kp["hashed_adv_key_b64"], expected_hash_b64)

        # Roundtrip via reconstruct_pubkey_from_adv
        recovered = gak.reconstruct_pubkey_from_adv(kp["ble_mac_bytes"], kp["adv_payload_bytes"])
        self.assertEqual(recovered.hex(), expected_gx_hex)

        # Cross-check with ble_test_client.parse_apple_offline_finding_adv
        mfg_bytes = kp["adv_payload_bytes"][4:]  # strip 1e ff 4c 00
        parsed = ble_test_client.parse_apple_offline_finding_adv(expected_mac, mfg_bytes)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["network"], "apple_findmy")
        self.assertEqual(parsed["pubkey_hex"], expected_gx_hex)
        self.assertEqual(parsed["status"], 0x00)
        self.assertEqual(parsed["hint"], 0x00)

    def test_random_secp224r1_keygen_and_roundtrip(self):
        keys = gak.generate_apple_keys(count=4, status_byte=0x10)
        self.assertEqual(len(keys), 4)

        seen_pubkeys = set()
        for kp in keys:
            priv_bytes = base64.b64decode(kp["private_key_b64"])
            pub_bytes = base64.b64decode(kp["advertisement_key_b64"])
            hashed_bytes = base64.b64decode(kp["hashed_adv_key_b64"])

            self.assertEqual(len(priv_bytes), 28)
            self.assertEqual(len(pub_bytes), 28)
            self.assertEqual(len(hashed_bytes), 32)
            self.assertEqual(len(kp["advertisement_key_hex"]), 56)
            self.assertEqual(len(kp["adv_payload_bytes"]), 31)
            self.assertEqual(hashed_bytes, hashlib.sha256(pub_bytes).digest())

            # Independently derive SECP224R1 public X from private scalar
            derived = ec.derive_private_key(int.from_bytes(priv_bytes, "big"), ec.SECP224R1())
            self.assertEqual(derived.public_key().public_numbers().x.to_bytes(28, "big"), pub_bytes)

            # MAC must be Static Random (top 2 bits = 0b11)
            self.assertEqual(kp["ble_mac_bytes"][0] & 0xC0, 0xC0)

            # Reconstruct full 28-byte pubkey from MAC + 31B adv
            recovered = gak.reconstruct_pubkey_from_adv(kp["ble_mac_bytes"], kp["adv_payload_bytes"])
            self.assertEqual(recovered, pub_bytes)

            # Reconstruct via ble_test_client parser
            parsed = ble_test_client.parse_apple_offline_finding_adv(
                kp["ble_mac"], kp["adv_payload_bytes"][4:]
            )
            self.assertIsNotNone(parsed)
            self.assertEqual(parsed["pubkey_hex"], kp["advertisement_key_hex"])
            self.assertEqual(parsed["status"], 0x10)

            seen_pubkeys.add(kp["advertisement_key_hex"])

        self.assertEqual(len(seen_pubkeys), 4)

    def test_all_four_top_bit_combinations_roundtrip(self):
        for lead, expected_bits in ((0x00, 0), (0x5A, 1), (0x9E, 2), (0xFF, 3)):
            pub = bytes([lead]) + bytes(range(1, 28))
            mac = gak.build_apple_mac(pub)
            adv = gak.build_apple_adv_payload(pub, status_byte=0x22)
            self.assertEqual(mac[0], lead | 0xC0)
            self.assertEqual(adv[0:7], bytes([0x1E, 0xFF, 0x4C, 0x00, 0x12, 0x19, 0x22]))
            self.assertEqual(adv[7:29], pub[6:28])
            self.assertEqual(adv[29], expected_bits)
            self.assertEqual(adv[30], 0x00)
            self.assertEqual(gak.reconstruct_pubkey_from_adv(mac, adv), pub)

    def test_count_bounds_validation(self):
        with self.assertRaises(ValueError):
            gak.generate_apple_keys(0)
        with self.assertRaises(ValueError):
            gak.generate_apple_keys(17)
        max_keys = gak.generate_apple_keys(16)
        self.assertEqual(len(max_keys), 16)

    def test_reconstruct_validation_errors(self):
        pub = bytes(range(28))
        mac = gak.build_apple_mac(pub)
        adv = gak.build_apple_adv_payload(pub)

        with self.assertRaises(ValueError):
            gak.reconstruct_pubkey_from_adv(bytes([0x00]) + mac[1:], adv)
        with self.assertRaises(ValueError):
            gak.reconstruct_pubkey_from_adv(mac, adv[:-1])
        with self.assertRaises(ValueError):
            gak.reconstruct_pubkey_from_adv(mac, bytes([0x1E, 0xFF, 0x4C, 0x00, 0x10, 0x19]) + adv[6:])
        with self.assertRaises(ValueError):
            gak.reconstruct_pubkey_from_adv(mac, adv[:29] + bytes([0x04, 0x00]))

    def test_openhaystack_export_and_cli_hides_private_key_by_default(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            prefix = str(Path(tmpdir) / "my_tag")
            stdout_buf = io.StringIO()
            with contextlib.redirect_stdout(stdout_buf):
                rc = gak.main(["--count", "2", "--out", prefix, "--port", "COM5"])
            self.assertEqual(rc, 0)
            out_text = stdout_buf.getvalue()

            keys_path = Path(f"{prefix}.keys")
            json_path = Path(f"{prefix}.json")
            self.assertTrue(keys_path.exists())
            self.assertTrue(json_path.exists())

            bundle = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(bundle["curve"], "SECP224R1")
            self.assertEqual(bundle["count"], 2)
            self.assertEqual(len(bundle["keys"]), 2)

            # Verify OpenHaystack .keys format
            keys_text = keys_path.read_text(encoding="utf-8")
            blocks = [b.strip() for b in keys_text.strip().split("\n\n")]
            self.assertEqual(len(blocks), 2)
            for block, entry in zip(blocks, bundle["keys"]):
                lines = block.splitlines()
                self.assertEqual(lines[0], f"Private key: {entry['private_key_b64']}")
                self.assertEqual(lines[1], f"Advertisement key: {entry['advertisement_key_b64']}")
                self.assertEqual(lines[2], f"Hashed adv key: {entry['hashed_adv_key_b64']}")

                # Raw private key MUST NOT be printed to stdout by default
                self.assertNotIn(entry["private_key_b64"], out_text)
                self.assertNotIn(entry["private_key_hex"], out_text)

                # Public info MUST be printed
                self.assertIn(entry["advertisement_key_hex"], out_text)
                self.assertIn(entry["ble_mac"], out_text)
                self.assertIn(entry["hashed_adv_key_b64"], out_text)

            # Provision command must be present
            first_hex = bundle["keys"][0]["advertisement_key_hex"]
            self.assertIn(f"provision_serial.py --port COM5 --apple-key {first_hex}", out_text)

    def test_cli_show_private_flag(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            prefix = str(Path(tmpdir) / "show_priv")
            stdout_buf = io.StringIO()
            with contextlib.redirect_stdout(stdout_buf):
                rc = gak.main(["--count", "1", "--out", prefix, "--show-private"])
            self.assertEqual(rc, 0)
            bundle = json.loads(Path(f"{prefix}.json").read_text(encoding="utf-8"))
            self.assertIn(bundle["keys"][0]["private_key_b64"], stdout_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
