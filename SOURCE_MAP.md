# Pemetaan source

| VOLT_FULL asal | Lokasi dalam Phantom |
| --- | --- |
| nodejs/server.js | Backend/server.js, Api/router.js, Wire/udp.js, Wire/tcp.js, Login/auth.js, Features/store.js, Server/config.js |
| nodejs/package.json | package.json dan package-lock.json di root |
| python/server.py | Backend/server.py dan Wire/relay.py |
| web/index.html | Frontend/index.html, Frontend/style.css, Dashboard/app.js, Login/browser.js |
| udp/udp_*.txt | Udp/udp_*.txt, tidak diubah |
| config/happ.json | Server/happ.json, tidak diubah |
| tests/smoke.py | tests/smoke.py, diganti ujian dengan upstream echo sendiri |
| scripts/vps_install.sh | Server/vps_install.sh, deploy aplikasi systemd dari direktori projek sebenar |
| README.md | README.md, arahan dan struktur dikemas kini |

Direktori kosong {nodejs,python,vps-ui,udp,tests,scripts} dalam ZIP VOLT
tidak dibawa. Kesemua 176 fail .txt kosong dalam templat Phantom dibuang.

Pembaikan: perbandingan panjang API key tidak lagi menjatuhkan Node.js;
SSE Python menggunakan queue; respons UDP diasingkan mengikut klien;
sambungan TCP mempunyai cleanup sekali dan half-close; path fail Linux
disesuaikan dengan huruf besar/kecil struktur Phantom; input JSON disemak;
launcher dan installer tidak bergantung kepada /tmp/volt_src.
