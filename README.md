# ESP32 FindTracker (`GoogleFindMyTools` + `ESP32FirmwareV2`)

Open-source **Google Find Hub (FMDN v1.3)** & **Apple Find My (OpenHaystack / `SECP224r1`)** dual-network Bluetooth tracker firmware for ESP32 SoCs, paired with an upgraded Python backend, UART provisioning CLI, Flask + Leaflet web map, and Android companion WebView app.

> [!NOTE]
> **GPL-3.0 §5(a) Modification Notice:** This project is a modified derivative of [leonboe1/GoogleFindMyTools](https://github.com/leonboe1/GoogleFindMyTools) (Copyright © 2024 Leon Böttger), licensed under the **GNU General Public License v3.0** ([LICENSE](LICENSE)). Major additions (2025–2026) include `ESP32FirmwareV2` (v2.1.0 rotating `SECP160r1` EIDs, FHN v1.3 GATT Beacon Actions, DULT anti-stalking service, Wi-Fi SNTP clock sync, low-power tickless light sleep, and Apple Find My dual-network advertising), `SpotApi/CreateBleDevice/provision_serial.py`, `AppleFindMy/generate_apple_key.py`, Flask web map (`app.py`), Android WebView app (`ESP32_Android_App`), and CI/release-hygiene tooling.

---

## Architecture (Zero Extra Hardware)

Only a standard ESP32 dev board and a USB cable are required — no external RTC, buzzer, or separate crypto IC is mandatory.

```text
+-------------------------------------------------------------------+
|                     ESP32 SoC (ESP32FirmwareV2 v2.1.0)            |
|                                                                   |
|  [NVS "fmdn"]  EIK (32B) | Account Key (16B) | pair_date | clock  |
|                Wi-Fi creds (optional) | Apple P-224 keys (1..16)  |
|                                                                   |
|  [BLE / NimBLE]                                                   |
|   +-- Google Find Hub: 0xFEAA Rotating SECP160r1 EID (1024 s)     |
|   +-- Fast Pair GATT:  0xFE2C Beacon Actions (Ring / UTP / Params)|
|   +-- DULT ANOS GATT:  15190001-... Anti-Stalking Non-Owner Svc   |
|   +-- Apple Find My:   0x004C Offline Finding (1..16 P-224 keys)  |
|                                                                   |
|  [Power & Time]                                                   |
|   +-- Tickless Idle + Light Sleep + 2000 ms Adv Interval          |
|   +-- Optional Wi-Fi SNTP burst sync (auto-shuts Wi-Fi off)       |
+-------------------------------+-----------------------------------+
                                | BLE Crowdsourcing
            +-------------------+-------------------+
            v                                       v
  Nearby Android Devices                  Nearby Apple Devices
  (Google Find Hub Network)               (Apple Find My Network)
            |                                       |
            v                                       v
  GoogleFindMyTools Python Backend        OpenHaystack / FindMy.py /
  + Flask Web Map (`app.py`)              macless-haystack
  + Android App (`ESP32_Android_App`)
```

---

## Supported ESP32 Chips (6-Chip Matrix)

| Target | Architecture | BLE Stack Mode | Dual-Network Advertising | Wi-Fi SNTP Sync | Default Button / LED GPIO |
|---|---|---|---|---|---|
| `esp32` | Xtensa LX6 | BLE 4.2 Legacy | Time-multiplexed (6 s Google / 4 s Apple) | Yes | Button `GPIO 0` / LED `GPIO 2` |
| `esp32c2` | RISC-V | BLE 5.0 Extended | Multi-instance simultaneous | Yes | Button `GPIO 9` / LED disabled (`-1`) |
| `esp32c3` | RISC-V | BLE 5.0 Extended | Multi-instance simultaneous | Yes | Button `GPIO 9` / LED `GPIO 8` |
| `esp32c6` | RISC-V | BLE 5.0 Extended | Multi-instance simultaneous | Yes | Button `GPIO 9` / LED `GPIO 15` |
| `esp32h2` | RISC-V | BLE 5.0 Extended | Multi-instance simultaneous | No (no Wi-Fi radio) | Button `GPIO 9` / LED disabled (`-1`) |
| `esp32s3` | Xtensa LX7 | BLE 5.0 Extended | Multi-instance simultaneous | Yes | Button `GPIO 0` / LED disabled (`-1`) |

> **Unsupported chips:** `esp32s2` and `esp32p4` do **not** have a Bluetooth/BLE radio and cannot be used as BLE trackers.

---

## Quick Start (English)

### 1. Prerequisites & Python Setup

> [!CAUTION]
> Keep **Google Chrome** and **Python (3.11+)** up to date for initial Google authentication.

```bash
python -m venv venv
# Windows:
venv\Scripts\activate
# Linux / macOS:
source venv/bin/activate

pip install -r requirements.txt
pip install flask pyserial bleak
```

Copy `.env.example` to `.env` only if you want optional Firebase RTDB mirroring or ChromeDriver overrides:

```bash
cp .env.example .env
```

First-time Google login (stores encrypted session tokens locally in `Auth/secrets.json`, which is gitignored):

```bash
python main.py
```

### 2. Build & Flash `ESP32FirmwareV2` (Package A)

Requires **ESP-IDF v5.2.7** (see [ESP32FirmwareV2/README.md](ESP32FirmwareV2/README.md) for Windows PowerShell helper scripts and GPIO configuration).

```bash
cd ESP32FirmwareV2
idf.py set-target esp32        # or esp32c2, esp32c3, esp32c6, esp32h2, esp32s3
idf.py build
idf.py -p COM5 flash           # replace COM5 with your serial port (/dev/ttyUSB0 on Linux)
```

### 3. One-Time USB Provisioning (Google Find Hub + Wi-Fi SNTP)

Close `idf.py monitor` first to free the serial port, then run from the repository root:

```bash
# Register a rotating FHN v2 tracker with Google and write EIK + Account Key + clock + pair_date to NVS
python -m SpotApi.CreateBleDevice.provision_serial --port COM5 --name "ESP32-FHN-V2"

# Optional: configure Wi-Fi SNTP so the ESP32 automatically corrects clock drift after reboots
python -m SpotApi.CreateBleDevice.provision_serial --port COM5 \
  --wifi-ssid "YourWiFiSSID" --wifi-pass "YourWiFiPassword" --sync-ntp
```

Useful maintenance commands (never re-register on Google when used standalone):

```bash
# Inspect status & BLE MAC
python -m SpotApi.CreateBleDevice.provision_serial --port COM5 --status-only

# Offline dry-run (no Google API calls, no flash writes)
python -m SpotApi.CreateBleDevice.provision_serial --port COM5 --dry-run

# Manually re-sync FMDN clock offset from host PC
python -m SpotApi.CreateBleDevice.provision_serial --port COM5 --sync-clock now

# Clear Wi-Fi credentials or factory reset tracker NVS
python -m SpotApi.CreateBleDevice.provision_serial --port COM5 --clear-wifi
python -m SpotApi.CreateBleDevice.provision_serial --port COM5 --reset
```

### 4. Dual-Network Apple Find My Setup (Package C — Optional)

Broadcast standard Apple Offline Finding (`0x004C`, `SECP224r1`) advertisements alongside Google Find Hub:

```bash
# 1. Generate 1..16 SECP224r1 keypairs (writes my_tracker.keys + my_tracker.json — NEVER commit these!)
python AppleFindMy/generate_apple_key.py --count 2 --out my_tracker --port COM5

# 2. Provision the public key(s) to ESP32 NVS (accepts 56-hex, .json, or .keys file)
python -m SpotApi.CreateBleDevice.provision_serial --port COM5 \
  --apple-key my_tracker.json --apple-status
```

Import `my_tracker.keys` into **OpenHaystack**, **macless-haystack**, or **FindMy.py** to decrypt Apple Find My crowdsourced location reports.

### 5. Web Map Dashboard & Android Companion App

Start the local Flask + Leaflet map server:

```bash
python app.py
# Open http://127.0.0.1:5000
```

Available HTTP endpoints:
- `GET /` — Leaflet.js tracking map UI
- `GET /api/devices` — Lists Find Hub trackers with `is_rotating` status (cached 60 s; pass `?refresh=1` to bypass)
- `GET /api/data` — Returns saved coordinates from `locations.json`
- `POST /api/force-update?device=<canonic_id>` — Triggers async FCM location refresh (defaults to first tracker if `device` is omitted)
- `POST /api/force-update-sync?device=<canonic_id>` — Blocking location refresh returning updated JSON

**Android WebView App (`ESP32_Android_App`):** Open in Android Studio (`compileSdk = 34`, `minSdk = 24`). On first launch (or via the **Server URL** menu option), enter `http://<YOUR_SERVER_IP>:5000`; the URL is persisted in `SharedPreferences`.

---

## Hướng dẫn nhanh (Tiếng Việt)

1. **Cài Python & thư viện:**
   ```powershell
   pip install -r requirements.txt
   pip install flask pyserial bleak
   python main.py   # Đăng nhập Google lần đầu (lưu vào Auth/secrets.json)
   ```
2. **Biên dịch & nạp `ESP32FirmwareV2` (ESP-IDF v5.2.7):**
   ```powershell
   cd ESP32FirmwareV2
   .\build.ps1 esp32 flash -Port COM5   # Hỗ trợ: esp32, esp32c2, esp32c3, esp32c6, esp32h2, esp32s3
   ```
3. **Nạp khóa 1 lần qua USB (Google Find Hub + Wi-Fi SNTP):**
   ```powershell
   python -m SpotApi.CreateBleDevice.provision_serial --port COM5 --name "ESP32-FHN-V2"
   python -m SpotApi.CreateBleDevice.provision_serial --port COM5 --wifi-ssid "TenWiFi" --wifi-pass "MatKhau" --sync-ntp
   ```
4. **Bật thêm mạng Apple Find My (tùy chọn — chạy song song Google + Apple):**
   ```powershell
   python AppleFindMy/generate_apple_key.py --count 1 --out my_apple_key --port COM5
   python -m SpotApi.CreateBleDevice.provision_serial --port COM5 --apple-key my_apple_key.json --apple-status
   ```
5. **Xem bản đồ web:** chạy `python app.py` rồi mở `http://127.0.0.1:5000` (hoặc cài app Android `ESP32_Android_App` và nhập URL server khi mở app).

---

## Troubleshooting

- **Chrome closes your active tabs during login:** Set `GFMT_KEEP_CHROME=1` in your environment before running `python main.py` to skip automatic `taskkill`/`pkill` of Chrome.
- **ChromeDriver version mismatch:** Set `GFMT_CHROME_VERSION_MAIN=<major>` (for example `134`) if auto-detection fails.
- **"Your encryption data is locked on your device":** Sign in with your Google Account on an Android phone → *Settings → Google → All Services → Find Hub / Find My Device → Find your offline devices* → enable *"With network in all areas"* or *"With network in high-traffic areas only"*.
- **Tracker stops updating after prolonged power loss:** Re-sync the clock via Wi-Fi SNTP (`--sync-ntp`) or USB (`--sync-clock now`).
- **Windows `ssl.SSLCertVerificationError`:** Install/update CA certificates or follow [this guide](https://stackoverflow.com/a/53310545).
- **Legacy firmware backup:** The original static-EID firmware remains untouched in [ESP32Firmware/](ESP32Firmware/README.md); Zephyr firmware is in [ZephyrFirmware/](ZephyrFirmware/README.md).

---

## Verification & Release Hygiene

```bash
# Run Python unit tests
python -m unittest discover -s tests -v

# Run BLE protocol offline selftest
python ESP32FirmwareV2/test/ble_test_client.py selftest

# Audit repository before pushing to a public remote
python scripts/public_release_audit.py --ci
```

---

## References & Acknowledgements (Repo tham khảo)

| Project / Specification | Role / What Was Referenced |
|---|---|
| [leonboe1/GoogleFindMyTools](https://github.com/leonboe1/GoogleFindMyTools) | Upstream base repository (GPL-3.0): Google Find Hub / Spot / Nova APIs, E2EE key backup, `SECP160r1` EID math, and legacy ESP32/Zephyr firmwares. Includes fixes aligned with upstream Issue [#127](https://github.com/leonboe1/GoogleFindMyTools/issues/127) / PR [#128](https://github.com/leonboe1/GoogleFindMyTools/pull/128) (`LocateTracker` requester type) and PR [#113](https://github.com/leonboe1/GoogleFindMyTools/pull/113) (`WinError 6` cleanup). |
| [bytefoss/esptag](https://github.com/bytefoss/esptag) | Reference ESP-IDF + NimBLE architecture for FHN v1.3 Beacon Actions GATT, `secp160r1` `micro-ecc` integration, EID rotation jitter, and DULT Accessory Non-Owner Service (Apache-2.0, independent reference). |
| [seemoo-lab/openhaystack](https://github.com/seemoo-lab/openhaystack) | Apple Offline Finding (`0x004C`, `SECP224r1`) 31-byte BLE frame layout, Static Random MAC encoding (`key[0] \| 0xC0`), and `.keys` format. |
| [malmeloo/FindMy.py](https://github.com/malmeloo/FindMy.py) & [dchristl/macless-haystack](https://github.com/dchristl/macless-haystack) | Open-source tools for querying Apple Find My crowdsourced location reports with generated `SECP224r1` private keys. |
| [BSkando/GoogleFindMy-HA](https://github.com/BSkando/GoogleFindMy-HA) | Reference `DeviceCapabilities` protobuf schema (`ringingVolumeSupported`) and MCU model ID (`003200`) conventions. |
| [smaeul/fhn-beacon-tools](https://github.com/smaeul/fhn-beacon-tools) | Local Fast Pair / Find Hub beacon provisioning and BLE tracking concepts. |
| [nicolabalzano/OpenTracker](https://github.com/nicolabalzano/OpenTracker) & [derGraph/multiTag](https://github.com/derGraph/multiTag) | Dual-network (Google FMDN + Apple Find My) time-multiplexed tracker designs. |
| [kmackay/micro-ecc](https://github.com/kmackay/micro-ecc) | Lightweight `secp160r1` elliptic curve implementation (bundled via ESP-IDF). |
| [Google Fast Pair](https://developers.google.com/nearby/fast-pair/specifications/introduction) & [FHN Accessory Spec v1.3](https://developers.google.com/nearby/fast-pair/specifications/extensions/fmdn) | Official public protocol specifications for FHN frames, EID rotation, Beacon Actions, and Unwanted Tracking Protection (UTP). |
| [IETF DULT Draft](https://datatracker.ietf.org/doc/html/draft-ietf-dult-accessory-protocol) | Detecting Unwanted Location Trackers Accessory Non-Owner Service specification. |

---

## Security, Privacy & Legal Disclaimer

- **Never commit secrets:** Keep `Auth/secrets.json*`, `Auth/rotating_trackers.json`, `*.prov.json`, `*.keys`, `*.apple.json`, `locations.json`, and `.env` strictly local (all are listed in `.gitignore`).
- **Responsible use only:** This project is intended strictly for tracking **your own** personal property and for security/protocol research. Tracking people without consent is illegal and unethical. `ESP32FirmwareV2` implements both Google's **Unwanted Tracking Protection (UTP)** and the **DULT** non-owner anti-stalking service.
- **No affiliation:** Google, Find Hub, Fast Pair, Apple, Find My, AirTag, and Espressif/ESP32 are trademarks of their respective owners. This project is an independent open-source effort licensed under [GPL-3.0](LICENSE).
