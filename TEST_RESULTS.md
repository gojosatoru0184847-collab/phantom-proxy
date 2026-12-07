# Keputusan semakan

Tarikh: 27 November 2026, Asia/Kuala_Lumpur.
Persekitaran: Linux, Node.js v24.22.3, npm 11.19.1, Python 3.12.14.

## Disahkan

- Server Node.js dan Python dilancarkan melalui start.sh dari luar direktori projek.
- 94/94 semakan integrasi lulus, 47 bagi setiap runtime.
- Halaman utama, dashboard, login, CSS, JavaScript dan OpenAPI dihantar melalui HTTP.
- API key salah dengan pelbagai panjang ditolak tanpa menjatuhkan server.
- Toggle 13 status, pembacaan status dan reset berfungsi.
- JSON rosak, jenis data salah, body terlalu besar dan Content-Type salah ditolak.
- SSE initial snapshot, event toggle dan event reset diterima.
- Relay UDP dua klien diasingkan; balasan tidak bocor antara klien.
- Relay UDP binari 51,200 byte dan TCP 204,800 byte disemak byte demi byte.
- Half-close TCP, timeout sesi, statistik trafik dan SIGTERM dengan SSE aktif lulus.
- Konfigurasi tanpa key berfungsi; port tidak sah ditolak dengan mesej jelas.
- Semakan sintaks JavaScript, Python, JSON dan Bash lulus.
- Preflight installer --check lulus; ia mengesan runtime dan systemctl.
- Semua 13 fail dataset UDP dan happ.json sepadan byte demi byte dengan ZIP sumber.
- Tiada dependency npm/pip luaran untuk server. Lockfile npm dibina secara offline.

Arahan ujian:

~~~bash
python3 tests/smoke.py --runtime both
bash Server/vps_install.sh --check
~~~

## Belum disahkan

- Ujian browser tests/ui.py tersekat sebelum halaman dibuka: launcher
  /usr/bin/chromium menunjuk ke binary /usr/lib/chromium/chromium yang tiada.
  Semakan HTTP aset dan sintaks JavaScript lulus; ia tidak membuktikan rendering.
- Installer systemd belum dipasang pada VPS pengguna.
- Upstream VPN/Xray/Hysteria sebenar belum disambungkan.
- Tiada game Free Fire atau protokol game tersedia untuk semakan.
  Dataset kekal synthetic dan toggle ialah status aplikasi.

Arahan ujian UI serta dependency pilihan tersedia dalam README.md.
