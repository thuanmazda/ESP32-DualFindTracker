<p align="right">
  <strong>Tiếng Việt</strong> | <a href="README.en.md">English</a>
</p>

# ESP32 DualFindTracker (`GoogleFindMyTools` + `ESP32FirmwareV2`)

Firmware theo dõi Bluetooth **đa mạng** mã nguồn mở hỗ trợ đồng thời **Google Find Hub (FHN v1.3)** và **Apple Find My (OpenHaystack / `SECP224r1`)** trên **một bo mạch ESP32 đơn lẻ** (không cần hàn thêm linh kiện ngoài), đi kèm backend Python nâng cấp, công cụ nạp khóa qua USB Serial, bản đồ web Flask + Leaflet và ứng dụng Android WebView.

> [!NOTE]
> **Thông báo sửa đổi theo GPL-3.0 §5(a):** Dự án này là bản phái sinh được phát triển thêm từ [leonboe1/GoogleFindMyTools](https://github.com/leonboe1/GoogleFindMyTools) (Bản quyền © 2024 Leon Böttger), phân phối theo giấy phép **GNU General Public License v3.0** ([LICENSE](LICENSE)). Các bổ sung chính (2025–2026) gồm: `ESP32FirmwareV2` (`v2.1.0` — xoay EID `SECP160r1`, GATT `Beacon Actions` chuẩn FHN v1.3, dịch vụ chống theo dõi `DULT`, đồng bộ đồng hồ Wi-Fi SNTP, tối ưu nguồn tickless/light sleep và phát song song Apple Find My), `SpotApi/CreateBleDevice/provision_serial.py`, `AppleFindMy/generate_apple_key.py`, bản đồ web Flask (`app.py`), app Android WebView (`ESP32_Android_App`), GitHub Actions CI và script kiểm toán bảo mật.

---

## Kiến trúc hệ thống (Không cần thêm linh kiện ngoài)

Chỉ cần **đúng 1 bo mạch ESP32** và cáp USB — không bắt buộc chip RTC ngoài, thạch anh 32.768 kHz, còi buzzer hay chip bảo mật rời.

```text
+-------------------------------------------------------------------+
|                     ESP32 SoC (ESP32FirmwareV2 v2.1.0)            |
|                                                                   |
|  [NVS "fmdn"]  EIK (32B) | Account Key (16B) | pair_date | clock  |
|                Wi-Fi SNTP (tùy chọn) | Apple P-224 keys (1..16)   |
|                                                                   |
|  [BLE / NimBLE]                                                   |
|   +-- Google Find Hub: 0xFEAA xoay EID SECP160r1 (1024 giây)      |
|   +-- Fast Pair GATT:  0xFE2C Beacon Actions (Ring / UTP / Params)|
|   +-- DULT ANOS GATT:  15190001-... Chống theo dõi (Non-Owner)    |
|   +-- Apple Find My:   0x004C Offline Finding (1..16 khóa P-224)  |
|                                                                   |
|  [Nguồn & Thời gian]                                              |
|   +-- Tickless Idle + BLE Modem/Light Sleep + chu kỳ phát 2000 ms |
|   +-- Tự đồng bộ giờ qua Wi-Fi SNTP (bật <=15s rồi tắt hẳn Wi-Fi) |
+-------------------------------+-----------------------------------+
                                | Sóng BLE cộng đồng (Crowdsourcing)
            +-------------------+-------------------+
            v                                       v
   Thiết bị Android xung quanh             Thiết bị Apple xung quanh
   (Mạng Google Find Hub)                  (Mạng Apple Find My)
            |                                       |
            v                                       v
   App/Web Google Find Hub                 OpenHaystack / FindMy.py /
   + Backend Python & Flask (`app.py`)     macless-haystack
   + App Android (`ESP32_Android_App`)
```

> **Lưu ý về cơ chế hoạt động:** Không cần cắm máy tính 24/7. Bạn chỉ cần cắm USB **1 lần duy nhất** để nạp firmware & cấp phát khóa; sau đó rút ra cấp nguồn độc lập là mạch tự xoay EID và định vị toàn cầu trên **app/web Google Find Hub** (điện thoại Android đăng nhập cùng tài khoản sẽ tự tính và gia hạn EID mới, không còn phải chạy `main.py` mỗi 4 ngày như bản tĩnh cũ).

---

## Bảng hỗ trợ các dòng chip ESP32 (6 dòng có BLE)

| Dòng chip | Kiến trúc | Chế độ BLE | Quảng bá đa mạng (Dual-Network) | Wi-Fi SNTP | Nút BOOT / LED mặc định |
|---|---|---|---|---|---|
| `esp32` | Xtensa LX6 | BLE 4.2 Legacy | Luân phiên (6s Google / 4s Apple) | Có | Nút `GPIO 0` / LED `GPIO 2` |
| `esp32c2` | RISC-V | BLE 5.0 Extended | Phát song song 2 instance | Có | Nút `GPIO 9` / Tắt LED (`-1`) |
| `esp32c3` | RISC-V | BLE 5.0 Extended | Phát song song 2 instance | Có | Nút `GPIO 9` / LED `GPIO 8` |
| `esp32c6` | RISC-V | BLE 5.0 Extended | Phát song song 2 instance | Có | Nút `GPIO 9` / LED `GPIO 15` |
| `esp32h2` | RISC-V | BLE 5.0 Extended | Phát song song 2 instance | Không (không có Wi-Fi) | Nút `GPIO 9` / Tắt LED (`-1`) |
| `esp32s3` | Xtensa LX7 | BLE 5.0 Extended | Phát song song 2 instance | Có | Nút `GPIO 0` / Tắt LED (`-1`) |

> **Không hỗ trợ:** `esp32s2` và `esp32p4` **không có phần cứng Bluetooth/BLE** nên không thể làm BLE tracker.

---

## Hướng dẫn bắt đầu nhanh

### 1. Cài đặt môi trường Python

> [!CAUTION]
> Hãy cập nhật **Google Chrome** và **Python (3.11+)** lên phiên bản mới nhất trước khi đăng nhập Google lần đầu.

```bash
python -m venv venv
# Windows (PowerShell):
venv\Scripts\activate
# Linux / macOS:
source venv/bin/activate

pip install -r requirements.txt
pip install flask pyserial bleak
```

Nếu muốn bật tùy chọn đồng bộ tọa độ sang Firebase RTDB hoặc tùy chỉnh ChromeDriver, sao chép `.env.example` thành `.env`:

```bash
cp .env.example .env
```

Đăng nhập Google lần đầu (token phiên làm việc lưu cục bộ tại `Auth/secrets.json`, đã nằm trong `.gitignore`):

```bash
python main.py
```

### 2. Biên dịch & nạp `ESP32FirmwareV2` (Gói A)

Yêu cầu **ESP-IDF `v5.2.7`** (xem thêm [ESP32FirmwareV2/README.md](ESP32FirmwareV2/README.md) để tùy chỉnh GPIO nút bấm/LED/buzzer và hướng dẫn PowerShell trên Windows).

```powershell
# Windows (PowerShell)
cd ESP32FirmwareV2
.\build.ps1 esp32 flash -Port COM5     # Đổi esp32 thành esp32c2/c3/c6/h2/s3 nếu dùng chip khác
```

```bash
# Linux / macOS / CMD chuẩn ESP-IDF
cd ESP32FirmwareV2
idf.py set-target esp32                # hoặc esp32c2, esp32c3, esp32c6, esp32h2, esp32s3
idf.py build
idf.py -p /dev/ttyUSB0 flash           # thay cổng serial tương ứng
```

### 3. Cấp phát khóa 1 lần qua USB (Google Find Hub + Wi-Fi SNTP)

Đóng `idf.py monitor` (nếu đang mở) để giải phóng cổng COM, sau đó chạy từ thư mục gốc repo:

```bash
# Đăng ký tracker xoay FHN v2 lên Google và ghi EIK + Account Key + clock + pair_date vào NVS
python -m SpotApi.CreateBleDevice.provision_serial --port COM5 --name "ESP32-FHN-V2"

# (Tùy chọn) Lưu Wi-Fi để mạch tự đồng bộ lại đồng hồ sau khi mất nguồn
python -m SpotApi.CreateBleDevice.provision_serial --port COM5 \
  --wifi-ssid "TenWiFi" --wifi-pass "MatKhauWiFi" --sync-ntp
```

Một số lệnh kiểm tra & bảo trì hữu ích (không tạo thiết bị trùng trên Google):

```bash
# Xem trạng thái, MAC, EID hiện tại
python -m SpotApi.CreateBleDevice.provision_serial --port COM5 --status-only

# Chạy thử offline (không gọi API Google, không ghi flash)
python -m SpotApi.CreateBleDevice.provision_serial --port COM5 --dry-run

# Đồng bộ lại đồng hồ FMDN từ máy tính
python -m SpotApi.CreateBleDevice.provision_serial --port COM5 --sync-clock now

# Xóa cấu hình Wi-Fi hoặc factory reset NVS của tracker
python -m SpotApi.CreateBleDevice.provision_serial --port COM5 --clear-wifi
python -m SpotApi.CreateBleDevice.provision_serial --port COM5 --reset
```

### 4. Bật thêm mạng Apple Find My — Dual-Network (Gói C, tùy chọn)

Phát chuẩn **Apple Offline Finding (`0x004C`, `SECP224r1`)** song song với Google Find Hub để cả iPhone lẫn Android đi ngang đều báo vị trí:

```bash
# 1. Sinh 1..16 cặp khóa SECP224r1 (tạo my_tracker.keys + my_tracker.json — TUYỆT ĐỐI không commit!)
python AppleFindMy/generate_apple_key.py --count 2 --out my_tracker --port COM5

# 2. Nạp public key xuống NVS của ESP32 (nhận chuỗi 56-hex, file .json hoặc .keys)
python -m SpotApi.CreateBleDevice.provision_serial --port COM5 \
  --apple-key my_tracker.json --apple-status
```

Nhập file `my_tracker.keys` vào **OpenHaystack**, **macless-haystack**, hoặc **FindMy.py** để giải mã báo cáo vị trí từ mạng Apple Find My.

### 5. Kiểm tra trên Google Find Hub & Bản đồ web / App Android

- **Cách chính (không cần PC):** Mở app **Google Find Hub** trên Android (hoặc [google.com/android/find](https://www.google.com/android/find)) cùng tài khoản Google. Trên web, nếu thấy hộp vàng **"Xác minh danh tính của bạn"**, hãy bấm vào và nhập mã khóa màn hình Android để giải mã E2EE vị trí.
- **Cách phụ (bản đồ web riêng):**
  ```bash
  python app.py
  # Truy cập http://127.0.0.1:5000
  ```
  Các endpoint hỗ trợ:
  - `GET /` — Giao diện bản đồ Leaflet.js
  - `GET /api/devices` — Danh sách tracker kèm cờ `is_rotating` (cache 60s; thêm `?refresh=1` để làm mới)
  - `GET /api/data` — Tọa độ đã lưu trong `locations.json`
  - `POST /api/force-update?device=<canonic_id>` — Yêu cầu cập nhật vị trí bất đồng bộ qua FCM
  - `POST /api/force-update-sync?device=<canonic_id>` — Yêu cầu cập nhật vị trí đồng bộ, trả về JSON mới nhất
- **App Android WebView (`ESP32_Android_App`):** Mở bằng Android Studio (`compileSdk = 34`, `minSdk = 24`). Lần đầu mở app (hoặc qua menu **Server URL**), nhập `http://<IP_MAY_TINH>:5000` (được lưu trong `SharedPreferences`).

---

## Xử lý sự cố thường gặp

- **Trang web Google Find Hub hiện bản đồ trống & ô vàng *"Xác minh danh tính của bạn"*:** Trình duyệt chưa mở khóa mã hóa đầu cuối (E2EE) — bấm vào ô vàng và nhập mã PIN / hình vẽ / mật khẩu mở khóa điện thoại Android.
- **Đăng nhập Google báo `BadAuthentication` hoặc `KeyError: 'Auth'`:** Token cũ trong `Auth/secrets.json` đã hết hạn — đổi tên `Auth/secrets.json` thành `.bak` rồi chạy lại để đăng nhập mới qua Chrome.
- **Chrome bị tự đóng hết tab khi đăng nhập:** Đặt biến môi trường `GFMT_KEEP_CHROME=1` trước khi chạy script.
- **Sai phiên bản ChromeDriver:** Đặt `GFMT_CHROME_VERSION_MAIN=<phiên_bản_chính>` (ví dụ `134` hoặc `159`) nếu tự nhận diện gặp lỗi.
- **Lỗi *"Your encryption data is locked on your device"*:** Đăng nhập tài khoản Google trên điện thoại Android → *Cài đặt → Google → Tất cả dịch vụ → Tìm thiết bị / Trung tâm tìm thiết bị → Tìm thiết bị ngoại tuyến* → bật *"Với mạng ở mọi khu vực"* (hoặc *"chỉ ở khu vực đông người"*).
- **Thiết bị ngừng cập nhật sau khi mất điện lâu:** Đồng bộ lại đồng hồ qua Wi-Fi SNTP (`--sync-ntp`) hoặc qua USB (`--sync-clock now`).
- **Lỗi `ssl.SSLCertVerificationError` trên Windows:** Cập nhật chứng chỉ CA hoặc làm theo [hướng dẫn này](https://stackoverflow.com/a/53310545).
- **Firmware cũ (bản dự phòng):** Firmware EID tĩnh gốc nằm nguyên vẹn tại [ESP32Firmware/](ESP32Firmware/README.md); firmware Zephyr nằm tại [ZephyrFirmware/](ZephyrFirmware/README.md).

---

## Kiểm thử & Kiểm toán trước khi xuất bản

```bash
# Chạy toàn bộ unit test Python
python -m unittest discover -s tests -v

# Chạy selftest offline bộ giải mã BLE (Google 0xFEAA + Apple 0x004C)
python ESP32FirmwareV2/test/ble_test_client.py selftest

# Quét trực tiếp sóng BLE xung quanh (cần cài bleak)
python ESP32FirmwareV2/test/ble_test_client.py scan --timeout 12

# Kiểm toán rò rỉ bí mật trước khi push lên GitHub công khai
python scripts/public_release_audit.py --ci
```

---

## Tài liệu & Repo tham khảo

| Dự án / Đặc tả | Vai trò / Nội dung tham khảo |
|---|---|
| [leonboe1/GoogleFindMyTools](https://github.com/leonboe1/GoogleFindMyTools) | Mã nguồn gốc (GPL-3.0): API Spot/Nova Google Find Hub, giải mã khóa E2EE, toán tử EID `SECP160r1` và firmware ESP32/Zephyr cơ bản. Đã tích hợp sửa lỗi tương ứng Issue [#127](https://github.com/leonboe1/GoogleFindMyTools/issues/127) / PR [#128](https://github.com/leonboe1/GoogleFindMyTools/pull/128) (`LocateTracker` requester type) và PR [#113](https://github.com/leonboe1/GoogleFindMyTools/pull/113) (`WinError 6`). |
| [bytefoss/esptag](https://github.com/bytefoss/esptag) | Kiến trúc tham khảo ESP-IDF + NimBLE cho FHN v1.3 Beacon Actions GATT, wrapper `micro-ecc` cho `secp160r1`, jitter xoay EID và dịch vụ DULT Accessory Non-Owner (Apache-2.0). |
| [seemoo-lab/openhaystack](https://github.com/seemoo-lab/openhaystack) | Đặc tả frame 31 byte Apple Offline Finding (`0x004C`, `SECP224r1`), mã hóa MAC Static Random (`key[0] \| 0xC0`) và định dạng `.keys`. |
| [malmeloo/FindMy.py](https://github.com/malmeloo/FindMy.py) & [dchristl/macless-haystack](https://github.com/dchristl/macless-haystack) | Công cụ mã nguồn mở truy vấn báo cáo vị trí mạng Apple Find My từ cặp khóa `SECP224r1`. |
| [BSkando/GoogleFindMy-HA](https://github.com/BSkando/GoogleFindMy-HA) | Tham khảo schema protobuf `DeviceCapabilities` (`ringingVolumeSupported`) và quy ước Model ID `003200`. |
| [smaeul/fhn-beacon-tools](https://github.com/smaeul/fhn-beacon-tools) | Tài liệu provisioning cục bộ và theo dõi beacon chuẩn Google Find Hub. |
| [nicolabalzano/OpenTracker](https://github.com/nicolabalzano/OpenTracker) & [derGraph/multiTag](https://github.com/derGraph/multiTag) | Ý tưởng thiết kế tracker đa mạng luân phiên Google FMDN + Apple Find My. |
| [kmackay/micro-ecc](https://github.com/kmackay/micro-ecc) | Thư viện toán học đường cong elliptic `secp160r1` gọn nhẹ (tích hợp sẵn trong ESP-IDF). |
| [Google Fast Pair](https://developers.google.com/nearby/fast-pair/specifications/introduction) & [FHN Accessory Spec v1.3](https://developers.google.com/nearby/fast-pair/specifications/extensions/fmdn) | Đặc tả giao thức công khai của Google cho frame FHN, xoay EID, Beacon Actions và Unwanted Tracking Protection (UTP). |
| [IETF DULT Draft](https://datatracker.ietf.org/doc/html/draft-ietf-dult-accessory-protocol) | Bản nháp chuẩn IETF phát hiện thiết bị theo dõi không mong muốn (DULT). |

---

## Bảo mật, Quyền riêng tư & Miễn trừ trách nhiệm

- **Tuyệt đối không commit bí mật:** Giữ `Auth/secrets.json*`, `Auth/rotating_trackers.json`, `*.prov.json`, `*.keys`, `*.apple.json`, `locations.json` và `.env` cục bộ trên máy (toàn bộ đã có trong `.gitignore`).
- **Lưu ý về `Auth/fcm_receiver.py`:** File này chứa client API key công khai của chính ứng dụng Android Google Find My Device (`com.google.android.apps.adm`, kế thừa từ repo gốc `leonboe1/GoogleFindMyTools`) để đăng ký nhận push FCM — đây **không phải** khóa cá nhân của người dùng.
- **Sử dụng có trách nhiệm:** Dự án chỉ phục vụ mục đích tìm kiếm **tài sản thuộc sở hữu của bạn** và nghiên cứu giao thức bảo mật. Theo dõi người khác trái phép là hành vi vi phạm pháp luật. `ESP32FirmwareV2` đã tích hợp sẵn **Unwanted Tracking Protection (UTP)** của Google và dịch vụ chống theo dõi **DULT**.
- **Không liên kết thương hiệu:** Google, Find Hub, Fast Pair, Apple, Find My, AirTag và Espressif/ESP32 là nhãn hiệu của các chủ sở hữu tương ứng. Dự án này độc lập và phát hành theo giấy phép [GPL-3.0](LICENSE).
