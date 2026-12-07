# Phantom Source / VOLT server

Templat Phantom sudah diisi dengan source VOLT. Semua 176 fail kosong
daripada templat asal dikeluarkan. Nama produk dalam UI dikekalkan sebagai VOLT.

## Jalankan di server

Ekstrak ZIP, kemudian:

~~~bash
cd Phantom_Source
bash start.sh
~~~

Buka http://IP_VPS:8080. Node.js >=18 dipilih secara automatik; jika Node
tidak tersedia atau terlalu lama, launcher menggunakan Python >=3.8.
Tiada dependencies npm/pip luaran dan tiada langkah compile diperlukan.

Pilih runtime atau port:

~~~bash
bash start.sh python
HTTP_PORT=5555 bash start.sh node
~~~

Untuk tetapan kekal:

~~~bash
cp .env.example .env
nano .env
bash start.sh
~~~

Jika API_SECRET diisi, masukkan nilainya dalam kotak **API Access** di
dashboard. Key disimpan untuk tab browser tersebut sahaja. Environment pada
command line mengatasi nilai .env. Fail .env menyokong baris NAMA=nilai dan
quote tunggal/berganda; tiada shell expansion.

## Struktur

| Folder | Kandungan yang digunakan |
| --- | --- |
| Backend | Entry server Node.js dan Python |
| Frontend | HTML dan CSS konsol VOLT asal |
| Wire | Relay TCP/UDP, sesi klien, timeout dan cleanup |
| Udp | Semua 13 dataset asal, byte dikekalkan |
| Login | Semakan API key dan input key browser |
| Dashboard | Toggle, stats, config dan SSE UI |
| Api | Router REST dan dokumentasi OpenAPI |
| Server | Konfigurasi runtime, happ.json dan installer systemd |
| Features | Senarai 13 feature dan pengurusan status |
| tests | Smoke test yang melancarkan server dan upstream echo sendiri |

## Port dan upstream

| Tetapan | Default | Kegunaan |
| --- | --- | --- |
| BIND_HOST | 0.0.0.0 | Interface listener, IPv4 |
| HTTP_PORT | 8080 | Dashboard dan REST API, TCP |
| UDP_PORT | 9001 | Listener relay UDP |
| TCP_PORT | 9002 | Listener relay TCP |
| RELAY_HOST | 127.0.0.1 | Alamat upstream |
| RELAY_UDP | 10001 | Port upstream UDP |
| RELAY_TCP | 10002 | Port upstream TCP |
| API_SECRET | kosong | Key untuk stats/config dan perubahan status |
| LOG_LEVEL | info | debug, info, warn atau error |
| IDLE_TIMEOUT_MS | 30000 | Tamatkan sesi relay yang idle |
| MAX_SESSIONS | 512 | Had sesi bagi setiap protokol |
| HAPP_CONFIG | Server/happ.json | Fail config yang dibaca oleh API |

Relay menghantar byte ke satu upstream yang ditetapkan bagi setiap protokol.
Untuk mendapat balasan trafik, upstream tersebut perlu berjalan. Dashboard/API
boleh digunakan tanpa upstream. Health mengesahkan proses server; ia tidak
mengesahkan kesihatan upstream atau VPN.

Untuk akses dari luar VPS, benarkan port aplikasi yang diperlukan pada
firewall/provider. Installer tidak mengubah peraturan firewall atau SSH.

## API

Dokumentasi boleh dibaca pada /api/openapi.json.

| Method | Path | Memerlukan key jika dikonfigurasi |
| --- | --- | --- |
| GET | /api/v1/health | Tidak |
| GET | /api/v1/session | Tidak |
| GET | /api/v1/features | Tidak |
| POST | /api/v1/features | Ya |
| DELETE | /api/v1/features | Ya |
| GET | /api/v1/captures | Tidak |
| GET | /api/v1/events | Tidak |
| GET | /api/v1/stats | Ya |
| GET | /api/v1/happ/config | Ya |

~~~bash
curl http://127.0.0.1:8080/api/v1/health
curl -X POST http://127.0.0.1:8080/api/v1/features \
  -H 'Content-Type: application/json' \
  -H 'X-Api-Key: KEY_DARI_ENV' \
  -d '{"feature":"moco","enabled":true}'
~~~

Nama API markers dan fast_fire dikekalkan seperti source asal.

## Service VPS

Installer memasang aplikasi ini ke /opt/phantom, menjana .env dengan API
key jika belum wujud, dan mengaktifkan service phantom-volt.
Ia memerlukan systemd dan Node.js >=18 atau Python >=3.8 yang sudah tersedia.

~~~bash
bash Server/vps_install.sh --check
sudo bash Server/vps_install.sh
sudo systemctl status phantom-volt
sudo journalctl -u phantom-volt -f
sudo systemctl restart phantom-volt
~~~

Lihat API_SECRET dalam /opt/phantom/.env untuk sambungan dashboard.
Installer tidak memasang Xray/Hysteria. Fail Server/happ.json dikekalkan
daripada sumber asal sebagai konfigurasi contoh dan masih mempunyai nilai
REPLACE_*; profil VPN sebenar memerlukan maklumat pelayan yang sah.
Endpoint config hanya membaca fail tersebut, bukan memulakan VPN.

## Semakan

~~~bash
python3 tests/smoke.py --runtime both
python3 tests/smoke.py --runtime python
python3 tests/smoke.py --runtime node
~~~

Smoke test menggunakan port sementara dan upstream echo TCP/UDP sebenar pada
loopback. Kegagalan relay atau timeout dikira gagal, bukannya lulus.
Lihat TEST_RESULTS.md untuk keputusan persekitaran binaan.

## Packet rule engine

Relay UDP/TCP có thể sửa gói tin theo rule: khớp chuỗi hex -> `drop`,
`replace` hoặc `replay`. Rule được lưu ở `RULES_FILE` (mặc định
`Server/rules.json`) và áp dụng cho cả hai chiều.

~~~bash
# thay 4 byte trong gói client -> server (độ dài giữ nguyên)
curl -X POST http://127.0.0.1:8080/api/v1/rules \
  -H "Content-Type: application/json" -H "X-Api-Key: $API_SECRET" \
  -d '{"dir":"c2s","match":"aabbccdd","replace":"11223344","action":"replace"}'
~~~

| Field | Giá trị |
| --- | --- |
| dir | `c2s` (client→server), `s2c` (server→client), `both` |
| match | chuỗi hex cần khớp, `??` = byte bất kỳ (vd `aa??cc`) |
| offset | chỉ khớp đúng vị trí byte này (tuỳ chọn) |
| action | `replace` (cùng độ dài), `drop`, `replay`, `delay` |
| delay_ms | độ trễ cho `delay` (1-2000 ms, cộng dồn nếu nhiều rule) |
| count | số lần gửi lại cho `replay` (1-5) |
| stop | `true` = dừng áp rule sau khi rule này khớp |
| feature | chỉ chạy khi toggle feature tương ứng đang BẬT |
| enabled | `false` để tạm tắt |

API: `GET /api/v1/rules` · `POST /api/v1/rules` · `DELETE /api/v1/rules {"id":1}` ·
`POST /api/v1/rules/reset` · `POST /api/v1/rules/toggle` · `GET /api/v1/rules/export` ·
`POST /api/v1/rules/import` · `GET /api/v1/packets?dir=c2s&limit=50` (hex gốc trước khi sửa) ·
`POST /api/v1/packets/clear`.

Dashboard có mục **Packet Rules**: thêm / bật-tắt / xoá rule và xem packet capture trực tiếp.

Đây không phải cheat tự động: rule phải được xây từ traffic thật mà m
capture được. Toolchain cho việc đó nằm ở `tests/rules_test.js` và
`tests/rules_e2e.py`.

Lưu ý: engine rule hiện chỉ có ở runtime Node.js (>=18). Runtime Python
vẫn chạy relay/dashboard nhưng không áp dụng rule.

## SOCKS5 front (để Xray chuyển traffic vào Phantom)

Phantom nghe SOCKS5 tại `SOCKS_BIND:SOCKS_PORT` (mặc định `127.0.0.1:9101`),
hỗ trợ **TCP CONNECT** và **UDP ASSOCIATE**. Xray (hoặc app khác) trỏ outbound
vào đây thì giữ nguyên đích đến từng gói, Phantom áp rule rồi mới forward.

```json
"outbounds": [
  { "protocol": "socks", "settings": { "servers": [ { "address": "127.0.0.1", "port": 9101 } ] } }
]
```

```bash
# trong /opt/phantom/.env
SOCKS_BIND=127.0.0.1
SOCKS_PORT=9101
CAPTURE_LIMIT=200   # so goi capture giu lai (toi da 20000)
```

## Had fungsi yang dibawa oleh source

Toggle menyimpan status dalam memori dan menghantar perubahan melalui SSE.
Status kembali OFF selepas restart. Tiada pemprosesan protokol Free Fire,
offset game, aimbot atau perubahan paket game dalam source asal ini.
Dataset UDP ialah data ujian synthetic dan tidak dihantar secara automatik
sebagai paket game. Kesan dalam game serta sambungan VPN/VPS sebenar belum
disahkan.


## Ujian UI pilihan

Dependency UI hanya untuk test, bukan untuk menjalankan server:

~~~bash
python3 -m venv .venv-ui
.venv-ui/bin/pip install -r tests/requirements-ui.txt
.venv-ui/bin/python -m playwright install chromium
.venv-ui/bin/python tests/ui.py --runtime node
~~~

Fail tests/requirements-ui.txt mengunci Playwright 1.62.0. Browser UI tidak
berjaya dilancarkan dalam persekitaran semakan kerana binary Chromium tiada.
