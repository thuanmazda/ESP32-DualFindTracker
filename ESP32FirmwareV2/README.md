# ESP32FirmwareV2 (v2.1.0) — Rotating Google FHN v1.3 + Apple Find My Dual-Network + Wi-Fi SNTP + DULT

Upgraded ESP-IDF v5.2.7 firmware for ESP32 SoCs implementing:
- **Google Find Hub (FHN v1.3)** rotating `SECP160r1` EIDs (1024 s period) + NRPA MAC rotation
- **Fast Pair GATT (`0xFE2C`) Beacon Actions** (`Read Parameters`, `Read Provisioning State`, `Set/Clear/Read EIK`, `Ring`, `UTP 0x40/0x41`)
- **DULT Accessory Non-Owner Service (`15190001-...`)** for unwanted-tracker detection & sound playback
- **Wi-Fi SNTP clock sync** (burst connect -> NTP -> immediate Wi-Fi shutdown) to eliminate clock drift without an external RTC
- **Apple Find My (`0x004C`, `SECP224r1`) dual-network beacon** supporting 1..16 rotating public keys
- **Low-power operation** (`CONFIG_PM_ENABLE=y`, tickless idle light sleep, 2000 ms advertising interval)

> Legacy static-EID firmware remains preserved in `../ESP32Firmware`.

---

## Supported Chips & Default Pinout

| Target | `sdkconfig.defaults` | BLE Mode | Dual-Network | Wi-Fi SNTP | Button GPIO | LED GPIO | Buzzer GPIO |
|---|---|---|---|---|---|---|---|
| `esp32` | `sdkconfig.defaults.esp32` | BLE 4.2 Legacy | Time-multiplexed (6 s / 4 s) | Yes | `0` | `2` | `-1` (off) |
| `esp32c2` | `sdkconfig.defaults.esp32c2` | BLE 5.0 Extended | Multi-instance | Yes | `9` | `-1` | `-1` |
| `esp32c3` | `sdkconfig.defaults.esp32c3` | BLE 5.0 Extended | Multi-instance | Yes | `9` | `8` | `-1` |
| `esp32c6` | `sdkconfig.defaults.esp32c6` | BLE 5.0 Extended | Multi-instance | Yes | `9` | `15` | `-1` |
| `esp32h2` | `sdkconfig.defaults.esp32h2` | BLE 5.0 Extended | Multi-instance | No (no Wi-Fi) | `9` | `-1` | `-1` |
| `esp32s3` | `sdkconfig.defaults.esp32s3` | BLE 5.0 Extended | Multi-instance | Yes | `0` | `-1` | `-1` |

Configure GPIOs, TX power, LED heartbeat, advertising interval, SNTP timeout, and dual-network slot durations via `idf.py menuconfig` → **ESP32 Find My Device Network (FHN V2)**.

---

## Source Layout

- `components/secp160r1/` — `uECC.c` wrapper (compiles only `secp160r1` from `$IDF_PATH`, namespaced to avoid `libbt` symbol collisions)
- `main/crypto_compat.{h,c}` — AES-256-ECB, SHA-256, HMAC-SHA256 compatible with ESP-IDF v5 (`mbedtls`) and v6 (`psa/crypto.h`)
- `main/fmdn.{h,c}` — NVS `"fmdn"` storage for EIK, `account_key`, `pair_date`, and beacon clock; `EID` + `hashed_flags`, `0x40`/`0x41` frames, boot crypto self-test
- `main/fmdn_gatt.{h,c}` — Fast Pair GATT `0xFE2C` / Beacon Actions (`FE2C1238-8366-4814-8EB0-01DE32100BEA`)
- `main/dult.{h,c}` — DULT Accessory Non-Owner Service (`15190001-12F4-C226-88ED-2AC5579F2A85`)
- `main/apple_findmy.{h,c}` — Apple Find My / OpenHaystack (`0x004C`, 1..16 `SECP224r1` 28-byte keys in NVS `"fmdn"`)
- `main/wifi_sntp.{h,c}` — On-demand Wi-Fi STA + SNTP clock synchronization (guarded by `CONFIG_FMDN_ENABLE_WIFI_SNTP` / `SOC_WIFI_SUPPORTED`)
- `main/serial_prov.{h,c}` — UART / USB-Serial-JTAG provisioning shell (`PROV ...` / `RESP ...`)
- `main/main.{h,c}` — NimBLE advertising, power management, button/LED/buzzer state machine
- `test/test_fmdn_core.c`, `test/test_gatt_parser.c`, `test/test_apple_findmy.c` — Host C11 unit & fuzz tests (run natively with `gcc`)
- `test/ble_test_client.py` — Python BLE scanner & GATT client using `bleak`

---

## 1. Build & Flash

### Linux / macOS (ESP-IDF v5.2.7)

```bash
cd ESP32FirmwareV2
idf.py set-target esp32     # esp32 | esp32c2 | esp32c3 | esp32c6 | esp32h2 | esp32s3
idf.py build
idf.py -p /dev/ttyUSB0 flash monitor
```

### Windows (PowerShell with ESP-IDF v5.2.7)

```powershell
cd ESP32FirmwareV2
.\build.ps1 esp32
.\build.ps1 esp32c3
.\build.ps1 esp32c6
.\build.ps1 esp32s3
.\build.ps1 esp32 flash-monitor -Port COM5
```

---

## 2. Provisioning Over USB (`provision_serial.py`)

Close `idf.py monitor` first, then run from `GoogleFindMyTools-main`:

### Google Find Hub (One-Time Registration)

```bash
# Check connectivity, BLE MAC, and current NVS status
python -m SpotApi.CreateBleDevice.provision_serial --port COM5 --status-only

# Register rotating FHN v2 tracker with Google and write EIK + account_key + clock + pair_date
python -m SpotApi.CreateBleDevice.provision_serial --port COM5 --name "ESP32-FHN-V2"
```

### Wi-Fi SNTP Auto Clock Sync (v2.1.0+, Wi-Fi capable chips)

```bash
# Store Wi-Fi credentials in NVS ("fmdn") and trigger immediate SNTP sync (25 s timeout)
python -m SpotApi.CreateBleDevice.provision_serial --port COM5 \
  --wifi-ssid "MyWiFi" --wifi-pass "MySecretPass" --sync-ntp

# Open Wi-Fi network (omitting --wifi-pass sends "-" to firmware)
python -m SpotApi.CreateBleDevice.provision_serial --port COM5 --wifi-ssid "OpenWiFi" --sync-ntp

# Remove stored Wi-Fi credentials
python -m SpotApi.CreateBleDevice.provision_serial --port COM5 --clear-wifi
```

> Passwords are UTF-8 hex-encoded over UART (`PROV SET_WIFI <ssid_hex> <pass_hex_or_->`) and are never printed to stdout.

### Apple Find My Dual-Network (v2.1.0+)

```bash
# Generate 1..16 SECP224r1 keypairs (creates my_key.keys + my_key.json)
python AppleFindMy/generate_apple_key.py --count 2 --out my_key --port COM5

# Provision from generated .json or .keys file (loads primary + additional keys automatically)
python -m SpotApi.CreateBleDevice.provision_serial --port COM5 --apple-key my_key.json --apple-status

# Or pass raw 56-hex 28-byte public keys directly
python -m SpotApi.CreateBleDevice.provision_serial --port COM5 \
  --apple-key <56_HEX_PUBKEY_1> --add-apple-key <56_HEX_PUBKEY_2> --apple-status

# Disable Apple Find My beacon by clearing keys
python -m SpotApi.CreateBleDevice.provision_serial --port COM5 --clear-apple
```

### UART Command Reference

All secrets and settings live in the **`"fmdn"`** NVS namespace (erased cleanly by `PROV FACTORY_RESET`).

| Command | Description |
|---|---|
| `PROV PING` | Check firmware readiness (`RESP PONG ...`) |
| `PROV GET_MAC` | Read chip base BLE MAC (`RESP MAC xx:xx:xx:xx:xx:xx`) |
| `PROV GET_STATUS` | Read provisioning state, clock offset, UTP state, and current EID |
| `PROV SET_PROV <eik_64hex> <acct_32hex> <clock_u32>` | Write Google FHN v2 EIK, Account Key, and initial clock offset |
| `PROV SET_CLOCK <clock_u32>` | Update beacon clock offset (seconds since `pair_date`) |
| `PROV SET_PAIR_DATE <unix_u32>` | Store Unix `pair_date` used by Wi-Fi SNTP to compute `now - pair_date` |
| `PROV SET_WIFI <ssid_hex> <pass_hex_or_->` | Store Wi-Fi credentials in NVS (`-` for open networks) |
| `PROV CLEAR_WIFI` | Erase stored Wi-Fi credentials from NVS |
| `PROV SYNC_NTP` | Connect Wi-Fi, sync clock via SNTP, update `clock_s`, shut down Wi-Fi |
| `PROV SET_APPLE_KEY <pubkey_56hex>` | Replace Apple Find My key list with a single 28-byte P-224 public key |
| `PROV ADD_APPLE_KEY <pubkey_56hex>` | Append another 28-byte P-224 public key (up to 16 keys) |
| `PROV CLEAR_APPLE` | Clear all Apple Find My keys from NVS |
| `PROV APPLE_STATUS` | Query Apple Find My key count, active index, and current static random MAC |
| `PROV FACTORY_RESET` | Erase NVS `"fmdn"` namespace and reboot |

---

## 3. Power Management & Hardware Controls

- **Power optimization defaults (`sdkconfig.defaults`):**
  - `CONFIG_PM_ENABLE=y` + `CONFIG_FREERTOS_USE_TICKLESS_IDLE=y` + `CONFIG_FREERTOS_HZ=100`
  - `CONFIG_FMDN_ADV_INTERVAL_MS=2000` (Google FHN recommended 2 s beacon cadence)
  - Wi-Fi remains completely powered off except during short SNTP sync bursts
  - For maximum battery life, set `CONFIG_FMDN_LED_HEARTBEAT=n` and `CONFIG_FMDN_SERIAL_IDLE_TIMEOUT_S=60` in `menuconfig`
- **Button behavior (active-low):**
  - Short press: stop active ringing (`Ring` / `DULT` sound).
  - Hold 10 s: fast warning strobe (release to cancel).
  - Hold 13 s: erase NVS `"fmdn"` and factory reset.
- **LED status patterns:**
  - Slow 1 Hz blink: unprovisioned.
  - Short double-blink every 3 s: provisioned and advertising (when `FMDN_LED_HEARTBEAT=y`).
  - Rapid double-blink every 1 s: ringing (`Play sound` / `DULT`).

---

## 4. Testing (Host C Tests & Local BLE Verification)

### Host C Unit & Fuzz Tests (no hardware required)

```bash
cd ESP32FirmwareV2
UECC_DIR="$IDF_PATH/components/bootloader/subproject/components/micro-ecc/micro-ecc"

gcc -std=c11 -Wall -Wextra -Werror -Itest/fakes -Imain -Icomponents/secp160r1 -I"$UECC_DIR" \
  -D'esp_err_to_name(e)="ERR"' \
  test/test_fmdn_core.c main/fmdn.c components/secp160r1/secp160r1.c -o /tmp/test_fmdn_core && /tmp/test_fmdn_core

gcc -std=c11 -Wall -Wextra -Werror -Itest/fakes -Imain \
  test/test_gatt_parser.c main/fmdn_gatt.c main/dult.c -o /tmp/test_gatt_parser && /tmp/test_gatt_parser

gcc -std=c11 -Wall -Wextra -Werror -Itest/fakes -Imain \
  test/test_apple_findmy.c main/apple_findmy.c -o /tmp/test_apple_findmy && /tmp/test_apple_findmy
```

### Local BLE Verification (`bleak`)

```bash
pip install bleak

# Offline protocol vector selftest
python ESP32FirmwareV2/test/ble_test_client.py selftest

# Live BLE scan for 0xFEAA FMDN beacons
python ESP32FirmwareV2/test/ble_test_client.py scan
```
