#
#  Offline unit tests for Option A (FHN v2 rotating tracker) backend upgrade.
#

import hashlib
import io
import json
import os
import tempfile
import unittest
from unittest.mock import patch

from FMDNCrypto.eid_generator import ROTATION_PERIOD, generate_eid
from FMDNCrypto.key_derivation import FMDNOwnerOperations
from KeyBackup.cloud_key_decryptor import decrypt_account_key, decrypt_aes_gcm, decrypt_eik, encrypt_aes_gcm
from NovaApi.ExecuteAction.LocateTracker import decrypt_locations, location_request
from NovaApi.ExecuteAction.PlaySound.sound_request import create_sound_request
from ProtoDecoders import Common_pb2, DeviceUpdate_pb2
from SpotApi.CreateBleDevice import config, create_ble_device, provision_serial, rotating_registry
from SpotApi.CreateBleDevice.util import flip_bits
from SpotApi.UploadPrecomputedPublicKeyIds import upload_precomputed_public_key_ids


def _encode_varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _ld_field(field_num: int, payload: bytes) -> bytes:
    return _encode_varint((field_num << 3) | 2) + _encode_varint(len(payload)) + payload


class _FakeSerial:
    def __init__(self, responses: list[str]):
        self.responses = list(responses)
        self.written: list[str] = []
        self.flushed = False

    def write(self, data: bytes) -> int:
        self.written.append(data.decode("ascii"))
        return len(data)

    def flush(self) -> None:
        self.flushed = True

    def readline(self) -> bytes:
        if self.responses:
            return (self.responses.pop(0) + "\n").encode("utf-8")
        return b""


class TestRotatingRegistration(unittest.TestCase):
    def test_config_model_ids(self):
        self.assertEqual(config.mcu_fast_pair_model_id, "003200")
        self.assertEqual(config.rotating_mcu_fast_pair_model_id, "003201")
        self.assertEqual(config.default_rotating_model_id, "003200")
        self.assertEqual(config.max_truncated_eid_seconds_server, 4 * 24 * 3600)

    def test_secp160r1_eid_test_vector(self):
        eik = bytes(range(0x20))
        eid = generate_eid(eik, 0x12345678)
        self.assertEqual(eid.hex(), "e221355b8ba1d8fea8a20448cb055e7df632e49f")

    def test_build_rotating_registration_request_with_mac(self):
        owner_key = bytes(range(0x10, 0x30))
        eik = bytes(range(0x20))
        account_key = bytes(range(0xA0, 0xB0))
        ble_mac = bytes.fromhex("a1b2c3d4e5f6")
        pair_date = 1735000000

        req, bundle = create_ble_device.build_rotating_registration_request(
            user_name="Test-FHN-V2",
            owner_key=owner_key,
            owner_key_version=7,
            ble_mac_bytes=ble_mac,
            model_id="003200",
            eik=eik,
            account_key=account_key,
            pair_date=pair_date,
        )

        self.assertEqual(req.fastPairModelId, "003200")
        self.assertEqual(req.description.userDefinedName, "Test-FHN-V2")
        self.assertEqual(req.description.deviceType, DeviceUpdate_pb2.SpotDeviceType.DEVICE_TYPE_BEACON)
        self.assertTrue(req.capabilities.isAdvertising)
        self.assertTrue(req.capabilities.ringingVolumeSupported)
        self.assertEqual(req.capabilities.capableComponents, 1)
        self.assertEqual(req.capabilities.trackableComponents, 1)

        e2ee = req.e2eePublicKeyRegistration
        self.assertEqual(e2ee.rotationExponent, 10)
        self.assertEqual(e2ee.pairingDate, pair_date)

        secrets_msg = e2ee.encryptedUserSecrets
        self.assertEqual(secrets_msg.ownerKeyVersion, 7)
        self.assertEqual(secrets_msg.creationDate.seconds, pair_date)

        # No flip_bits on encrypted EIK
        self.assertEqual(len(secrets_msg.encryptedIdentityKey), 60)
        self.assertEqual(decrypt_eik(owner_key, secrets_msg.encryptedIdentityKey), eik)

        # Encrypted Account Key (12B IV + 16B key + 16B tag = 44B)
        self.assertEqual(len(secrets_msg.encryptedAccountKey), 44)
        self.assertEqual(decrypt_account_key(owner_key, secrets_msg.encryptedAccountKey), account_key)

        # Encrypted SHA-256(account_key + mac) (12B IV + 32B digest + 16B tag = 60B)
        self.assertEqual(len(secrets_msg.encryptedSha256AccountKeyPublicAddress), 60)
        expected_hash = hashlib.sha256(account_key + ble_mac).digest()
        self.assertEqual(
            decrypt_aes_gcm(owner_key, secrets_msg.encryptedSha256AccountKeyPublicAddress),
            expected_hash,
        )

        # Precomputed rotating EIDs: 4*24*3600 // 1024 == 337
        expected_count = int(config.max_truncated_eid_seconds_server / ROTATION_PERIOD)
        self.assertEqual(expected_count, 337)
        entries = e2ee.publicKeyIdList.publicKeyIdInfo
        self.assertEqual(len(entries), expected_count)

        seen_eids = set()
        for idx, entry in enumerate(entries):
            offset = idx * ROTATION_PERIOD
            expected_trunc = generate_eid(eik, offset)[:10]
            self.assertEqual(entry.publicKeyId.truncatedEid, expected_trunc)
            self.assertEqual(entry.timestamp.seconds, pair_date + offset)
            seen_eids.add(entry.publicKeyId.truncatedEid)
        self.assertEqual(len(seen_eids), expected_count)

        # Owner keys match FMDNOwnerOperations
        owner_ops = FMDNOwnerOperations()
        owner_ops.generate_keys(identity_key=eik)
        self.assertEqual(req.ringKey, owner_ops.ringing_key)
        self.assertEqual(req.recoveryKey, owner_ops.recovery_key)
        self.assertEqual(req.unwantedTrackingKey, owner_ops.tracking_key)

        # Bundle metadata
        self.assertEqual(bundle["eik"], eik)
        self.assertEqual(bundle["account_key"], account_key)
        self.assertEqual(bundle["pair_date"], pair_date)
        self.assertEqual(bundle["model_id"], "003200")
        self.assertEqual(bundle["user_name"], "Test-FHN-V2")
        self.assertEqual(bundle["ble_mac"], "a1:b2:c3:d4:e5:f6")
        self.assertEqual(bundle["initial_eid_hex"], generate_eid(eik, 0).hex())

    def test_build_rotating_registration_request_without_mac(self):
        owner_key = bytes(range(0x20, 0x40))
        account_key = bytes(range(0x50, 0x60))
        req, bundle = create_ble_device.build_rotating_registration_request(
            user_name="NoMac",
            owner_key=owner_key,
            owner_key_version=3,
            ble_mac_bytes=None,
            account_key=account_key,
        )
        expected_hash = hashlib.sha256(account_key).digest()
        self.assertEqual(
            decrypt_aes_gcm(owner_key, req.e2eePublicKeyRegistration.encryptedUserSecrets.encryptedSha256AccountKeyPublicAddress),
            expected_hash,
        )
        self.assertIsNone(bundle["ble_mac"])


class TestCanonicIdExtractor(unittest.TestCase):
    def test_extract_canonic_id_variants(self):
        self.assertIsNone(create_ble_device.extract_canonic_id_from_create_response(b""))
        self.assertIsNone(create_ble_device.extract_canonic_id_from_create_response(b"\xff\xff\xff"))
        self.assertIsNone(create_ble_device.extract_canonic_id_from_create_response(_ld_field(1, b"not-a-uuid")))
        self.assertIsNone(create_ble_device.extract_canonic_id_from_create_response(_ld_field(1, b"\x0a\x99abc")))

        sample_uuid = "123e4567-e89b-12d3-a456-426614174000"
        nested_payload = _ld_field(2, b"ESP32-FHN-V2") + _ld_field(1, _ld_field(1, sample_uuid.encode("ascii")))
        self.assertEqual(
            create_ble_device.extract_canonic_id_from_create_response(nested_payload),
            sample_uuid,
        )


class TestRotatingRegistry(unittest.TestCase):
    def test_registry_roundtrip_and_matching(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            reg_path = os.path.join(tmpdir, "rotating_trackers.json")

            rotating_registry.register_rotating_entry(
                canonic_id="rot-id-1",
                name="Tracker Rot",
                pair_date=1735001234,
                model_id="003200",
                ble_mac="AA:BB:CC:DD:EE:FF",
                rotation_exponent=10,
                registry_path=reg_path,
            )

            with open(reg_path, "r", encoding="utf-8") as f:
                raw_json = json.load(f)
            entry = raw_json["devices"]["rot-id-1"]
            self.assertEqual(entry["mode"], "rotating")
            self.assertEqual(entry["ble_mac"], "aa:bb:cc:dd:ee:ff")
            self.assertNotIn("eik", entry)
            self.assertNotIn("account_key", entry)

            # Static "003200" with different id and pairDate -> False
            static_reg = DeviceUpdate_pb2.DeviceRegistration(fastPairModelId="003200", pairDate=1700000000)
            self.assertFalse(rotating_registry.is_rotating_device(static_reg, "static-id", registry_path=reg_path))

            # Registered rotating "003200" by canonic_id -> True
            self.assertTrue(rotating_registry.is_rotating_device(static_reg, "rot-id-1", registry_path=reg_path))

            # Registered rotating "003200" by pair_date fallback -> True
            fallback_reg = DeviceUpdate_pb2.DeviceRegistration(fastPairModelId="003200", pairDate=1735001234)
            self.assertTrue(rotating_registry.is_rotating_device(fallback_reg, None, registry_path=reg_path))

            # Dedicated model ID "003201" -> True even when not in registry
            model_003201 = DeviceUpdate_pb2.DeviceRegistration(fastPairModelId="003201", pairDate=1700000000)
            self.assertTrue(rotating_registry.is_rotating_device(model_003201, "unlisted-id", registry_path=reg_path))


class TestRefreshCustomTrackers(unittest.TestCase):
    def _make_device(self, name: str, canonic_id: str | None, model_id: str, pair_date: int):
        dm = DeviceUpdate_pb2.DeviceMetadata()
        dm.userDefinedDeviceName = name
        dm.information.deviceRegistration.fastPairModelId = model_id
        dm.information.deviceRegistration.pairDate = pair_date
        if canonic_id is not None:
            cid = dm.identifierInformation.canonicIds.canonicId.add()
            cid.id = canonic_id
        return dm

    def test_skips_rotating_and_uploads_legacy_static(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            reg_path = os.path.join(tmpdir, "rotating_trackers.json")
            rotating_registry.register_rotating_entry(
                canonic_id="rot-003200",
                name="Rot 003200",
                pair_date=1735000000,
                model_id="003200",
                registry_path=reg_path,
            )

            device_list = DeviceUpdate_pb2.DevicesList()
            device_list.deviceMetadata.append(self._make_device("Legacy Static", "static-003200", "003200", 1734000000))
            device_list.deviceMetadata.append(self._make_device("Rot 003200", "rot-003200", "003200", 1735000000))
            device_list.deviceMetadata.append(self._make_device("Rot 003201", "rot-003201", "003201", 1735000100))
            device_list.deviceMetadata.append(self._make_device("No ID", None, "003200", 1734000200))

            fake_eik = bytes(range(0x20))
            captured = []

            def fake_spot(scope, payload):
                captured.append((scope, payload))
                return b""

            with patch.object(rotating_registry, "DEFAULT_REGISTRY_PATH", reg_path), \
                 patch.object(upload_precomputed_public_key_ids, "retrieve_identity_key", return_value=fake_eik) as mock_key, \
                 patch.object(upload_precomputed_public_key_ids, "spot_request", side_effect=fake_spot):
                upload_precomputed_public_key_ids.refresh_custom_trackers(device_list)

            self.assertEqual(mock_key.call_count, 1)
            self.assertEqual(len(captured), 1)
            scope, payload = captured[0]
            self.assertEqual(scope, "UploadPrecomputedPublicKeyIds")

            parsed = DeviceUpdate_pb2.UploadPrecomputedPublicKeyIdsRequest()
            parsed.ParseFromString(payload)
            self.assertEqual(len(parsed.deviceEids), 1)
            self.assertEqual(parsed.deviceEids[0].canonicId.id, "static-003200")


class TestDecryptLocations(unittest.TestCase):
    def test_retrieve_identity_key_flip_behavior(self):
        owner_key = bytes(range(0x10, 0x30))
        eik = bytes(range(0x20))
        encrypted_plain = encrypt_aes_gcm(owner_key, eik)
        encrypted_flipped = flip_bits(encrypted_plain, True)

        with tempfile.TemporaryDirectory() as tmpdir:
            reg_path = os.path.join(tmpdir, "rotating_trackers.json")
            rotating_registry.register_rotating_entry(
                canonic_id="rot-1",
                name="Rot 1",
                pair_date=1735000000,
                model_id="003200",
                registry_path=reg_path,
            )

            legacy_reg = DeviceUpdate_pb2.DeviceRegistration(fastPairModelId="003200", pairDate=1734000000)
            legacy_reg.encryptedUserSecrets.encryptedIdentityKey = encrypted_flipped

            rot_003200_reg = DeviceUpdate_pb2.DeviceRegistration(fastPairModelId="003200", pairDate=1735000000)
            rot_003200_reg.encryptedUserSecrets.encryptedIdentityKey = encrypted_plain

            rot_003201_reg = DeviceUpdate_pb2.DeviceRegistration(fastPairModelId="003201", pairDate=1735000500)
            rot_003201_reg.encryptedUserSecrets.encryptedIdentityKey = encrypted_plain

            with patch.object(rotating_registry, "DEFAULT_REGISTRY_PATH", reg_path), \
                 patch.object(decrypt_locations, "get_owner_key", return_value=owner_key):
                self.assertEqual(decrypt_locations.retrieve_identity_key(legacy_reg, "legacy-1"), eik)
                self.assertEqual(decrypt_locations.retrieve_identity_key(legacy_reg), eik)
                self.assertEqual(decrypt_locations.retrieve_identity_key(rot_003200_reg, "rot-1"), eik)
                self.assertEqual(decrypt_locations.retrieve_identity_key(rot_003201_reg, "rot-2"), eik)

    def test_decrypt_locations_time_offset(self):
        owner_key = bytes(range(0x10, 0x30))
        eik = bytes(range(0x20))
        loc_bytes = DeviceUpdate_pb2.Location(latitude=100000000, longitude=200000000, altitude=5).SerializeToString()

        def make_update(canonic_id: str, model_id: str, pair_date: int, encrypted_eik: bytes, device_time_offset: int):
            upd = DeviceUpdate_pb2.DeviceUpdate()
            upd.deviceMetadata.identifierInformation.canonicIds.canonicId.add().id = canonic_id
            reg = upd.deviceMetadata.information.deviceRegistration
            reg.fastPairModelId = model_id
            reg.pairDate = pair_date
            reg.encryptedUserSecrets.encryptedIdentityKey = encrypted_eik

            reports = upd.deviceMetadata.information.locationInformation.reports.recentLocationAndNetworkLocations
            loc = reports.networkLocations.add()
            loc.status = Common_pb2.Status.CROWDSOURCED
            loc.geoLocation.deviceTimeOffset = device_time_offset
            loc.geoLocation.encryptedReport.encryptedLocation = b"cipher"
            loc.geoLocation.encryptedReport.publicKeyRandom = b"pubkey"
            ts = reports.networkLocationTimestamps.add()
            ts.seconds = 1735001024
            return upd

        with tempfile.TemporaryDirectory() as tmpdir:
            reg_path = os.path.join(tmpdir, "rotating_trackers.json")
            rotating_registry.register_rotating_entry(
                canonic_id="rot-1",
                name="Rot 1",
                pair_date=1735000000,
                model_id="003200",
                registry_path=reg_path,
            )

            legacy_upd = make_update("legacy-1", "003200", 1734000000, flip_bits(encrypt_aes_gcm(owner_key, eik), True), 2048)
            rot_upd = make_update("rot-1", "003200", 1735000000, encrypt_aes_gcm(owner_key, eik), 2048)

            seen_offsets = []

            def fake_decrypt(ik, enc, pub, offset):
                seen_offsets.append(offset)
                return loc_bytes

            with patch.object(rotating_registry, "DEFAULT_REGISTRY_PATH", reg_path), \
                 patch.object(decrypt_locations, "get_owner_key", return_value=owner_key), \
                 patch.object(decrypt_locations, "decrypt", side_effect=fake_decrypt), \
                 patch.object(decrypt_locations, "save_location_to_json"):
                decrypt_locations.decrypt_location_response_locations(legacy_upd)
                decrypt_locations.decrypt_location_response_locations(rot_upd)

            self.assertEqual(seen_offsets, [0, 2048])


class TestLocationRequestPR128(unittest.TestCase):
    def test_create_location_request_pr128_fields(self):
        hex_payload = location_request.create_location_request(
            canonic_device_id="test-canonic-id",
            fcm_registration_id="fake-fcm-token",
            request_uuid="fake-uuid",
        )
        req = DeviceUpdate_pb2.ExecuteActionRequest()
        req.ParseFromString(bytes.fromhex(hex_payload))

        self.assertEqual(req.requestMetadata.type, DeviceUpdate_pb2.DeviceType.ANDROID_DEVICE)
        self.assertEqual(req.scope.type, DeviceUpdate_pb2.DeviceType.SPOT_DEVICE)
        self.assertTrue(req.action.HasField("locateTracker"))
        self.assertEqual(req.action.locateTracker.SerializeToString(), b"")

    def test_create_sound_request_keeps_spot_device_metadata(self):
        hex_payload = create_sound_request(True, "test-canonic-id", "fake-fcm-token")
        req = DeviceUpdate_pb2.ExecuteActionRequest()
        req.ParseFromString(bytes.fromhex(hex_payload))
        self.assertEqual(req.requestMetadata.type, DeviceUpdate_pb2.DeviceType.SPOT_DEVICE)


class TestProvisionSerial(unittest.TestCase):
    def test_format_and_validation(self):
        eik = bytes(range(0x20))
        acct = bytes(range(0x10))
        cmd = provision_serial.format_set_prov_cmd(eik, acct, 1735000000)
        self.assertEqual(cmd, f"PROV SET_PROV {eik.hex()} {acct.hex()} 1735000000")

        with self.assertRaises(ValueError):
            provision_serial.format_set_prov_cmd(b"\x00" * 31, acct, 1)
        with self.assertRaises(ValueError):
            provision_serial.format_set_prov_cmd(eik, b"\x00" * 15, 1)
        with self.assertRaises(ValueError):
            provision_serial.format_set_prov_cmd(eik, acct, -1)

    def test_mac_parsing_and_response_parsing(self):
        self.assertEqual(provision_serial.parse_mac_bytes("AA:BB:CC:DD:EE:FF"), bytes.fromhex("aabbccddeeff"))
        self.assertEqual(provision_serial.parse_mac_bytes("aa-bb-cc-dd-ee-ff"), bytes.fromhex("aabbccddeeff"))
        self.assertEqual(provision_serial.parse_mac_bytes("aabbccddeeff"), bytes.fromhex("aabbccddeeff"))
        with self.assertRaises(ValueError):
            provision_serial.parse_mac_bytes("invalid-mac")

        self.assertIsNone(provision_serial.parse_resp_line("I (1234) fhn_prov: boot ok"))
        self.assertEqual(
            provision_serial.parse_resp_line("RESP PONG fw=2.0.0"),
            {"status": "PONG", "args": [], "fields": {"fw": "2.0.0"}, "raw": "PONG fw=2.0.0"},
        )
        self.assertEqual(
            provision_serial.parse_resp_line("RESP OK clock=1735000000 eid=abcd"),
            {
                "status": "OK",
                "args": [],
                "fields": {"clock": "1735000000", "eid": "abcd"},
                "raw": "OK clock=1735000000 eid=abcd",
            },
        )
        self.assertEqual(
            provision_serial.parse_mac_response("RESP MAC AA:BB:CC:DD:EE:FF"),
            "aa:bb:cc:dd:ee:ff",
        )
        self.assertIsNone(provision_serial.parse_mac_response("ESP_LOGI: RESP fake"))

    def test_send_prov_command_ignores_logs(self):
        ser = _FakeSerial([
            "I (10) fhn: starting",
            "boot banner",
            "RESP MAC 11:22:33:44:55:66",
        ])
        resp = provision_serial.send_prov_command(ser, "PROV GET_MAC", timeout=1.0)
        self.assertEqual(ser.written, ["PROV GET_MAC\n"])
        self.assertTrue(ser.flushed)
        self.assertEqual(resp["status"], "MAC")
        self.assertEqual(provision_serial.parse_mac_response("RESP " + resp["raw"]), "11:22:33:44:55:66")

    def test_send_prov_command_error_raises(self):
        ser = _FakeSerial(["RESP ERR bad_args"])
        with self.assertRaises(RuntimeError):
            provision_serial.send_prov_command(ser, "PROV SET_CLOCK bad", timeout=1.0)

    def test_cli_dry_run_no_port_does_not_leak_secrets(self):
        fake_eik = bytes.fromhex("de" * 32)
        fake_acct = bytes.fromhex("ad" * 16)
        stdout_buf = io.StringIO()
        with patch.object(provision_serial.secrets, "token_bytes", side_effect=[fake_eik, fake_acct]), \
             patch("sys.stdout", stdout_buf):
            rc = provision_serial.main(["--dry-run", "--name", "DryTracker"])

        self.assertEqual(rc, 0)
        output = stdout_buf.getvalue()
        self.assertIn("Dry-run complete", output)
        self.assertNotIn(fake_eik.hex(), output)
        self.assertNotIn(fake_acct.hex(), output)


class TestProtoCapabilities(unittest.TestCase):
    def test_ringing_volume_supported_roundtrip(self):
        from ProtoDecoders import LocationReportsUpload_pb2  # noqa: F401

        caps = DeviceUpdate_pb2.DeviceCapabilities()
        caps.isAdvertising = True
        caps.ringingVolumeSupported = True
        caps.capableComponents = 1
        caps.trackableComponents = 1

        self.assertTrue(caps.ringingVolumeSupported)
        decoded = DeviceUpdate_pb2.DeviceCapabilities()
        decoded.ParseFromString(caps.SerializeToString())
        self.assertTrue(decoded.ringingVolumeSupported)
        self.assertTrue(decoded.isAdvertising)


class TestProvisionSerialV21(unittest.TestCase):
    def test_format_set_wifi_cmd(self):
        # Normal ASCII credentials
        cmd = provision_serial.format_set_wifi_cmd("MyRouter", "P@ss1234")
        self.assertEqual(
            cmd,
            f"PROV SET_WIFI {'MyRouter'.encode('utf-8').hex()} {'P@ss1234'.encode('utf-8').hex()}",
        )

        # SSID and password with spaces & UTF-8
        cmd_spaces = provision_serial.format_set_wifi_cmd("Cafe Wi-Fi 5G", "pass with spaces")
        self.assertEqual(
            cmd_spaces,
            f"PROV SET_WIFI {'Cafe Wi-Fi 5G'.encode('utf-8').hex()} {'pass with spaces'.encode('utf-8').hex()}",
        )

        # Open network (empty password -> '-')
        cmd_open = provision_serial.format_set_wifi_cmd("OpenNet", "")
        self.assertEqual(cmd_open, f"PROV SET_WIFI {'OpenNet'.encode('utf-8').hex()} -")
        self.assertEqual(
            provision_serial.format_set_wifi_cmd("OpenNet", None),
            f"PROV SET_WIFI {'OpenNet'.encode('utf-8').hex()} -",
        )

        # Validation errors
        with self.assertRaises(ValueError):
            provision_serial.format_set_wifi_cmd("", "secret")
        with self.assertRaises(ValueError):
            provision_serial.format_set_wifi_cmd("a" * 33, "secret")
        with self.assertRaises(ValueError):
            provision_serial.format_set_wifi_cmd("ValidSSID", "p" * 65)

    def test_format_apple_key_cmd(self):
        key_upper = "AA" * 28
        key_lower = "aa" * 28
        self.assertEqual(
            provision_serial.format_apple_key_cmd(key_upper, append=False),
            f"PROV SET_APPLE_KEY {key_lower}",
        )
        self.assertEqual(
            provision_serial.format_apple_key_cmd(key_upper, append=True),
            f"PROV ADD_APPLE_KEY {key_lower}",
        )
        with self.assertRaises(ValueError):
            provision_serial.format_apple_key_cmd("ab" * 27)
        with self.assertRaises(ValueError):
            provision_serial.format_apple_key_cmd("zz" * 28)

    def test_load_apple_pubkeys_from_json_and_keys_files(self):
        import base64

        k1 = bytes(range(1, 29))
        k2 = bytes(range(30, 58))
        priv = bytes(range(100, 128))
        hashed = hashlib.sha256(k1).digest()

        with tempfile.TemporaryDirectory() as tmpdir:
            json_path = os.path.join(tmpdir, "bundle.json")
            with open(json_path, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "format": "apple_findmy_openhaystack_v1",
                        "keys": [
                            {"advertisement_key_hex": k1.hex(), "private_key_hex": priv.hex()},
                            {"advertisement_key_b64": base64.b64encode(k2).decode("ascii")},
                        ],
                    },
                    f,
                )
            self.assertEqual(provision_serial.load_apple_pubkeys(json_path), [k1.hex(), k2.hex()])

            keys_path = os.path.join(tmpdir, "tracker.keys")
            with open(keys_path, "w", encoding="utf-8") as f:
                f.write(f"Private key: {base64.b64encode(priv).decode('ascii')}\n")
                f.write(f"Advertisement key: {base64.b64encode(k1).decode('ascii')}\n")
                f.write(f"Hashed adv key: {base64.b64encode(hashed).decode('ascii')}\n")
            self.assertEqual(provision_serial.load_apple_pubkeys(keys_path), [k1.hex()])

    def test_cli_combined_wifi_and_ntp_without_google_registration(self):
        class _CtxSerial(_FakeSerial):
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        fake_ser = _CtxSerial([
            "RESP PONG fw=2.1.0",
            "RESP OK wifi_saved=1",
            "RESP OK clock=12345",
        ])
        seen_timeouts = []
        real_send = provision_serial.send_prov_command

        def spy_send(ser, cmd, timeout=5.0):
            seen_timeouts.append((cmd.split()[0:2], timeout))
            return real_send(ser, cmd, timeout=timeout)

        secret_pass = "SuperSecretWiFiPass!"
        stdout_buf = io.StringIO()
        with patch.object(provision_serial, "_open_serial", return_value=fake_ser), \
             patch.object(provision_serial, "send_prov_command", side_effect=spy_send), \
             patch.object(create_ble_device, "register_esp32_rotating", side_effect=AssertionError("must not register")), \
             patch("sys.stdout", stdout_buf):
            rc = provision_serial.main([
                "--port", "COM5",
                "--wifi-ssid", "Home WiFi",
                "--wifi-pass", secret_pass,
                "--sync-ntp",
            ])

        self.assertEqual(rc, 0)
        self.assertEqual(
            fake_ser.written,
            [
                "PROV PING\n",
                provision_serial.format_set_wifi_cmd("Home WiFi", secret_pass) + "\n",
                "PROV SYNC_NTP\n",
            ],
        )
        self.assertIn((["PROV", "SYNC_NTP"], 25.0), seen_timeouts)
        output = stdout_buf.getvalue()
        self.assertNotIn(secret_pass, output)
        self.assertNotIn(secret_pass.encode("utf-8").hex(), output)

    def test_cli_provisioning_sends_set_pair_date_and_tolerates_legacy_err(self):
        class _CtxSerial(_FakeSerial):
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        fake_ser = _CtxSerial([
            "RESP PONG fw=2.0.0",
            "RESP MAC AA:BB:CC:DD:EE:FF",
            "RESP OK clock=0",
            "RESP ERR unknown_cmd",
        ])
        fake_bundle = {
            "eik": bytes(range(32)),
            "account_key": bytes(range(16)),
            "pair_date": 1735000000,
            "model_id": "003200",
            "user_name": "ESP32-FHN-V2",
            "canonic_id": "123e4567-e89b-12d3-a456-426614174000",
            "ble_mac": "aa:bb:cc:dd:ee:ff",
            "initial_eid_hex": "00" * 20,
        }
        stdout_buf = io.StringIO()
        with patch.object(provision_serial, "_open_serial", return_value=fake_ser), \
             patch.object(create_ble_device, "register_esp32_rotating", return_value=fake_bundle), \
             patch("sys.stdout", stdout_buf):
            rc = provision_serial.main(["--port", "COM5", "--name", "ESP32-FHN-V2"])

        self.assertEqual(rc, 0)
        self.assertTrue(any(line.startswith("PROV SET_PROV ") for line in fake_ser.written))
        self.assertIn("PROV SET_PAIR_DATE 1735000000\n", fake_ser.written)
        self.assertIn("Warning: SET_PAIR_DATE not accepted", stdout_buf.getvalue())


class TestFirebasePrivacy(unittest.TestCase):
    def test_push_to_firebase_disabled_when_env_unset(self):
        with patch.dict(os.environ, {"FIREBASE_RTDB_URL": ""}, clear=False), \
             patch.object(decrypt_locations, "FIREBASE_RTDB_URL", ""), \
             patch.object(decrypt_locations.requests, "post") as mock_post:
            decrypt_locations.push_to_firebase(10.7769, 106.7009, 1735000000)
            mock_post.assert_not_called()

    def test_push_to_firebase_posts_when_env_set(self):
        demo_url = "https://demo-project-default-rtdb." + "firebasedatabase.app/locations.json"

        class _Resp:
            status_code = 200
            text = '{"name":"-abc"}'

        with patch.dict(
            os.environ,
            {"FIREBASE_RTDB_URL": demo_url, "FIREBASE_AUTH_TOKEN": "secret-tok"},
            clear=False,
        ), patch.object(decrypt_locations.requests, "post", return_value=_Resp()) as mock_post:
            decrypt_locations.push_to_firebase(10.7769, 106.7009, 1735000000)
            mock_post.assert_called_once()
            _, kwargs = mock_post.call_args
            self.assertEqual(kwargs["params"], {"auth": "secret-tok"})
            self.assertEqual(kwargs["json"]["latitude"], 10.7769)
            self.assertEqual(kwargs["json"]["longitude"], 106.7009)


class TestChromeDriverSafety(unittest.TestCase):
    def test_safe_chrome_suppresses_oserror_and_keep_chrome_env(self):
        import chrome_driver

        with patch.dict(os.environ, {"GFMT_KEEP_CHROME": "1"}, clear=False):
            self.assertTrue(chrome_driver.should_keep_chrome())
        with patch.dict(os.environ, {"GFMT_KEEP_CHROME": "0"}, clear=False):
            self.assertFalse(chrome_driver.should_keep_chrome())

        inst = object.__new__(chrome_driver._SafeChrome)
        with patch.object(chrome_driver.uc.Chrome, "quit", side_effect=OSError(6, "Invalid handle")), \
             patch.object(chrome_driver.uc.Chrome, "__del__", side_effect=OSError(6, "Invalid handle")):
            inst.quit()
            inst.__del__()


class TestFlaskApiEndpoints(unittest.TestCase):
    def test_api_devices_and_force_update_device_param(self):
        import app as flask_app

        device_list = DeviceUpdate_pb2.DevicesList()
        d1 = device_list.deviceMetadata.add()
        d1.userDefinedDeviceName = "Legacy Tag"
        d1.information.deviceRegistration.fastPairModelId = "003200"
        d1.information.deviceRegistration.pairDate = 1700000000
        d1.identifierInformation.canonicIds.canonicId.add().id = "cid-legacy"

        d2 = device_list.deviceMetadata.add()
        d2.userDefinedDeviceName = "Rotating Tag"
        d2.information.deviceRegistration.fastPairModelId = "003201"
        d2.information.deviceRegistration.pairDate = 1735000000
        d2.identifierInformation.canonicIds.canonicId.add().id = "cid-rot"

        raw_hex = device_list.SerializeToString().hex()
        client = flask_app.app.test_client()

        # Clear cache before test
        with flask_app._devices_cache_lock:
            flask_app._devices_cache = []
            flask_app._devices_cache_ts = 0.0

        with patch("NovaApi.ListDevices.nbe_list_devices.request_device_list", return_value=raw_hex) as mock_list:
            resp1 = client.get("/api/devices")
            self.assertEqual(resp1.status_code, 200)
            body1 = resp1.get_json()
            self.assertEqual(body1["status"], "ok")
            self.assertFalse(body1["cached"])
            self.assertEqual(len(body1["devices"]), 2)
            self.assertFalse(body1["devices"][0]["is_rotating"])
            self.assertTrue(body1["devices"][1]["is_rotating"])

            # Second request uses cache
            resp2 = client.get("/api/devices")
            self.assertTrue(resp2.get_json()["cached"])
            self.assertEqual(mock_list.call_count, 1)

        # Verify force-update-sync passes specific device_id or None fallback
        seen_devices = []
        with patch.object(flask_app, "fetch_new_data", side_effect=lambda device_id=None: (seen_devices.append(device_id) or True)), \
             patch.object(flask_app, "LOCATIONS_FILE", os.path.join(tempfile.gettempdir(), "nonexistent_locs_test.json")):
            r_specific = client.post("/api/force-update-sync?device=cid-rot")
            r_default = client.post("/api/force-update-sync")
            self.assertEqual(r_specific.status_code, 200)
            self.assertEqual(r_default.status_code, 200)
            self.assertEqual(seen_devices, ["cid-rot", None])


class TestPublicReleaseAudit(unittest.TestCase):
    def _create_clean_repo_fixture(self, tmpdir: str) -> None:
        from pathlib import Path

        root = Path(tmpdir)
        repo_root = Path(__file__).resolve().parent.parent
        (root / ".gitignore").write_text((repo_root / ".gitignore").read_text(encoding="utf-8"), encoding="utf-8")
        (root / "LICENSE").write_text("GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n", encoding="utf-8")
        (root / "README.md").write_text("Derivative of leonboe1/GoogleFindMyTools by Leon Böttger.\n", encoding="utf-8")
        (root / ".env.example").write_text(
            "FIREBASE_RTDB_URL=https://YOUR_PROJECT_ID." + "firebasedatabase.app/locations.json\n",
            encoding="utf-8",
        )
        # Create gitignored sensitive files — should NOT cause --ci failure
        (root / "Auth").mkdir(parents=True, exist_ok=True)
        (root / "Auth" / "secrets.json").write_text('{"dummy": true}\n', encoding="utf-8")
        (root / "tracker.prov.json").write_text('{"dummy": true}\n', encoding="utf-8")
        (root / "sample.keys").write_text("Private key: fake\n", encoding="utf-8")
        (root / "locations.json").write_text("[]\n", encoding="utf-8")
        (root / ".env").write_text("FIREBASE_AUTH_TOKEN=secret\n", encoding="utf-8")

    def test_audit_passes_clean_fixture_and_catches_leaks(self):
        from pathlib import Path
        from scripts import public_release_audit

        with tempfile.TemporaryDirectory() as tmpdir:
            self._create_clean_repo_fixture(tmpdir)
            res = public_release_audit.audit_repo(Path(tmpdir), ci=True)
            self.assertTrue(res["ok"], f"Unexpected errors: {res['errors']}")
            self.assertEqual(public_release_audit.main(["--ci", "--root", tmpdir]), 0)

            # Inject a personal Firebase URL leak
            leak_file = Path(tmpdir) / "leaky.py"
            leak_file.write_text(
                'URL = "https://my-personal-proj.' + 'firebasedatabase.app/locations.json"\n',
                encoding="utf-8",
            )
            res_fb = public_release_audit.audit_repo(Path(tmpdir), ci=True)
            self.assertFalse(res_fb["ok"])
            self.assertTrue(any("Firebase RTDB URL" in e for e in res_fb["errors"]))

            # Inject a LAN IP + private key header
            leak_file.write_text(
                'IP = "192.' + '168.1.22"\nKEY = "-----BEGIN ' + 'PRIVATE KEY-----"\n',
                encoding="utf-8",
            )
            res_ip = public_release_audit.audit_repo(Path(tmpdir), ci=True)
            self.assertFalse(res_ip["ok"])
            self.assertTrue(any("private LAN IP" in e for e in res_ip["errors"]))
            self.assertTrue(any("Private key material" in e for e in res_ip["errors"]))

            # Inject a real 40-hex EID in legacy ESP32Firmware/main/main.c
            leak_file.unlink()
            legacy_dir = Path(tmpdir) / "ESP32Firmware" / "main"
            legacy_dir.mkdir(parents=True, exist_ok=True)
            (legacy_dir / "main.c").write_text(
                'const char *eid_string = "' + "e30cecaf" + ("12" * 16) + '";\n',
                encoding="utf-8",
            )
            res_eid = public_release_audit.audit_repo(Path(tmpdir), ci=True)
            self.assertFalse(res_eid["ok"])
            self.assertTrue(any("Hardcoded 40-hex tracker EID" in e for e in res_eid["errors"]))

    def test_audit_actual_workspace_non_legacy_files_clean(self):
        from scripts import public_release_audit

        res = public_release_audit.audit_repo(public_release_audit.DEFAULT_ROOT, ci=True)
        non_legacy_errors = [
            err for err in res["errors"] if not err.startswith("ESP32Firmware/main/main.c:")
        ]
        self.assertEqual(non_legacy_errors, [], f"Public release audit errors: {non_legacy_errors}")


if __name__ == "__main__":
    unittest.main()
