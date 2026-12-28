# Contributing to ESP32 FindTracker (`GoogleFindMyTools`)

Thank you for contributing! This project is licensed under **GPL-3.0** ([LICENSE](LICENSE)) and builds on [leonboe1/GoogleFindMyTools](https://github.com/leonboe1/GoogleFindMyTools).

## Development Setup

1. Python 3.12+ recommended:
   ```bash
   python -m venv venv
   pip install -r requirements.txt flask pyserial bleak
   ```
2. Firmware builds target **ESP-IDF v5.2.7** across 6 Bluetooth-capable chips: `esp32`, `esp32c2`, `esp32c3`, `esp32c6`, `esp32h2`, and `esp32s3`.
3. If you edit `ProtoDecoders/*.proto`, recompile with `grpcio-tools`:
   ```bash
   python -m grpc_tools.protoc -I. --python_out=. --pyi_out=. ProtoDecoders/DeviceUpdate.proto
   ```

## Required Checks Before Opening a Pull Request

Run all checks from `GoogleFindMyTools-main`:

```bash
# 1. Python unit tests
python -m unittest discover -s tests -v

# 2. BLE Beacon Actions & DULT protocol selftest
python ESP32FirmwareV2/test/ble_test_client.py selftest

# 3. Public release hygiene & secret-leak audit
python scripts/public_release_audit.py --ci
```

If you modified `ESP32FirmwareV2/`:
- Compile and run all C11 host tests (`test_fmdn_core.c`, `test_gatt_parser.c`, `test_apple_findmy.c`) with `-std=c11 -Wall -Wextra -Werror`.
- Verify `idf.py set-target <chip> && idf.py build` passes without warnings for your target chip(s).

## Security & Privacy Rules (Strict)

**NEVER commit** any of the following to git or include them in issues/PR logs:
- `Auth/secrets.json`, `Auth/secrets.json.*`, `Auth/rotating_trackers.json`
- `*.prov.json`, `*.keys`, `*.apple.json`, `locations.json`, `.env`
- Raw EIKs, Account Keys, Apple `SECP224r1` private keys, Wi-Fi passwords, or real tracker EIDs
- Personal Firebase RTDB URLs (`firebasedatabase.app` / `firebaseio.com`) or private LAN IP addresses
- Compiled firmware binaries (`build/`, `*.bin`, `*.elf`), APKs, installers (`*.exe`), or archives (`*.zip`)

If you discover a security vulnerability (for example in GATT authentication, replay protection, or DULT handling), please avoid posting exploit payloads targeting real users and report it responsibly via a private maintainer contact or minimal reproduction test vector.

## Licensing

By submitting a pull request, you agree that your contributions will be licensed under the **GNU General Public License v3.0** ([LICENSE](LICENSE)). Preserve upstream copyright headers and GPL-3.0 notices on modified files.
