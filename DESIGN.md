# Arkgate: Smart WAF di atas Pingora

| | |
| --- | --- |
| Status | Draft untuk review. Keputusan review ada di bagian 25. Belum ada kode. |
| Tanggal | 2026-12-15 |
| Lisensi | Apache-2.0 |
| Cakupan dokumen | Arsitektur, policy, CRS, benchmark, milestone, keputusan terbuka |

Label yang dipakai di dokumen ini:

- **[FIX]** keputusan dari brief, tidak dibahas ulang.
- **[USUL]** rekomendasi desain, berlaku kalau draft ini disetujui.
- **[ASUMSI]** angka atau fakta yang belum ada datanya. Cara validasinya ada di bagian 22.
- **[CHALLENGE]** bagian brief yang menurut gue perlu diubah atau dipersempit.

## 1. Ringkasan

Arkgate adalah reverse proxy keamanan berbasis Rust yang menggantikan Coraza di jalur `Cloudflare → Arkgate → KrakenD → GKE`. Proxy dan routing memakai Pingora. Engine WAF (normalisasi, rule, rate limit, scoring, keputusan) ditulis sendiri sebagai crate murni yang tidak tahu apa pun soal Pingora.

Arkgate adalah middleware mandiri dengan tiga mode per listener: `waf` (di depan gateway lain seperti KrakenD atau Envoy, tanpa routing sendiri), `waf+gateway` (tanpa gateway lain di belakangnya), dan `gateway` (routing saja). Posisinya bebas: di belakang Cloudflare, di depan Cloudflare, atau tanpa CDN sama sekali.

Rekomendasi: **satu binary dengan dua peran, `proxy` dan `admin`.** Peran `proxy` adalah data plane Pingora dengan engine sebagai library. Peran `admin` melayani admin API dan web UI, menyimpan versi policy, dan mendistribusikan snapshot ke semua replica. Di satu mesin keduanya bisa jalan dalam satu proses. Di Kubernetes keduanya jadi workload terpisah. Tiga seam dijaga: engine tanpa dependensi proxy, policy sebagai snapshot terkompilasi ber-hash, dan state store di balik trait.

Tiga hal yang paling menentukan berhasil atau tidaknya proyek ini, urut dari yang paling berat:

1. Paritas deteksi dengan Coraza + CRS. Ini sekitar separuh pekerjaan dan bukan bagian yang "smart".
2. Perbedaan cara parse HTTP antara Arkgate dan KrakenD. Di sinilah bypass WAF biasanya hidup.
3. Jumlah orang yang memelihara. WAF buatan sendiri di jalur produksi butuh jalur rollback ke Coraza yang tetap hidup lama.

## 2. Fakta yang diverifikasi

Diverifikasi 2026-12-15 ke sumber resmi.

| Komponen | Versi | Catatan |
| --- | --- | --- |
| KDL | 2.0.0, rilis 2024-12-21 | kdl.dev/spec menyebutnya versi stabil terkini. |
| crate `kdl` (kdl-rs) | 6.7.1 | Parser resmi kdl-org, mendukung KDL v2. |
| Pingora | 0.9.1, rilis 2026-11-03 | Masih pra-1.0. Tiga CVE request smuggling (CVE-2026-2833, 2835, 2836) diperbaiki di 0.8.0. |
| OWASP CRS | 4.31.0, LTS 4.25.2 | LTS 4.25.x dapat security fix sampai Q3 2027. |
| Coraza | 3.8.1 | Pembanding benchmark. |

Fakta Pingora yang memengaruhi desain, dari dokumentasi fase resminya:

- `request_filter()` berjalan sebelum `upstream_peer()`. Kalau filter menulis respons dan mengembalikan `true`, koneksi ke upstream tidak pernah dibuat.
- Fitur cargo `early_body_buffer` membaca dan mem-buffer seluruh body sebelum pemilihan upstream, dengan limit ukuran dan timeout. Body tersedia di `request_filter()`. Ini yang memungkinkan rule body memblokir sebelum ada byte yang sampai ke upstream.
- `request_body_filter()` biasa berjalan setelah koneksi upstream terbentuk, jadi tidak boleh dipakai untuk keputusan block.

## 3. Challenge terhadap brief

Bagian ini sengaja keras. Tiap poin punya posisi gue dan konsekuensinya.

### 3.1 "Bukan API gateway" bertabrakan dengan "routing dengan semua yang dimiliki Pingora"

Brief awal bilang fokus WAF, routing secukupnya. Pesan berikutnya minta semua kemampuan Pingora. Kalau dua-duanya diambil mentah tanpa batas, Arkgate jadi gateway kedua yang tumpang tindih dengan KrakenD.

**Diputuskan:** Arkgate dinamis. Mode dipilih per listener, dan satu proses boleh punya beberapa listener dengan mode berbeda.

| Mode | Engine WAF | Routing | Contoh penempatan |
| --- | --- | --- | --- |
| `waf` | Aktif | Satu upstream tetap, plus upstream honeypot | Di depan KrakenD, Envoy, Istio, NGINX |
| `waf+gateway` | Aktif | Penuh | Langsung di depan service, tanpa gateway lain |
| `gateway` | Mati, kecuali validasi HTTP ketat dan resolve identitas | Penuh | Jalur internal yang tidak butuh inspeksi |

**Diputuskan pada review kedua:** verifikasi JWT, agregasi dan transformasi, inspeksi respons, dan cache semuanya masuk MVP. Dengan itu mode `gateway` memang bisa menggantikan KrakenD. Desainnya ada di bagian 14.

Pagar yang tetap berlaku:

- Validasi HTTP ketat dan resolve identitas tidak bisa dimatikan di mode mana pun. Keduanya bukan fitur WAF, keduanya syarat keamanan proxy.
- Engine WAF selalu berjalan sebelum cache dan sebelum agregasi. Respons dari cache tidak pernah melewati keputusan WAF.
- Agregasi dan transformasi bersifat deklaratif. Tidak ada scripting yang dieksekusi di jalur request.
- Urutan kerja tetap menaruh jalur ganti Coraza lebih dulu (bagian 24). Fitur gateway tidak boleh menunda paritas.

### 3.2 "Engine dibangun sendiri" tidak berlaku untuk parser HTTP, dan itu justru titik rawannya

Engine rule memang ditulis sendiri. Tapi parsing HTTP, framing, dan HTTP/2 ada di Pingora, yang masih pra-1.0, API-nya berubah tiap rilis minor, dan tahun ini punya tiga CVE smuggling. WAF yang membaca request berbeda dari backend di belakangnya bisa dilewati tanpa menyentuh satu rule pun.

**[USUL]**

- `arkgate-engine` tidak boleh `use pingora`. Engine menerima `RequestView` yang sudah dinormalisasi. Adapter Pingora tipis dan bisa diganti.
- Mode ketat di adapter: tolak request ambigu (Content-Length ganda, CL bersama TE, header dengan whitespace tidak sah, path dengan encoding tidak valid) sebelum engine jalan. Ditolak, bukan dinormalisasi diam-diam.
- Uji diferensial terhadap KrakenD masuk CI sebagai fixture (bagian 20).
- Pin versi Pingora, review changelog tiap naik versi, dan catat sebagai risiko nomor dua.

### 3.3 "Super smart" bukan yang membuat penggantian Coraza aman

Yang membuat aman adalah bukti bahwa request yang diblokir Coraza hari ini tetap diblokir. Deteksi adaptif dan AI adalah nilai tambah setelah itu. Kalau urutannya dibalik, cutover terjadi dengan cakupan yang turun dan tidak ada yang sadar.

**[USUL]** Cutover dari Coraza hanya berdasarkan bukti paritas (bagian 18 dan 19). Fitur smart masuk mode shadow dulu, dan semua keputusan harus deterministik serta bisa dijelaskan lewat reason code. Definisi "smart" di proyek ini: skor lintas-request yang bisa diaudit, bukan model yang tidak bisa dijelaskan.

### 3.4 Empat jalur konfigurasi berarti empat sumber kebenaran

Usul awal gue adalah KDL saja dengan UI ditunda. **Diputuskan:** KDL, JSON, TOML, dan web UI yang bisa menulis, semuanya ada sejak MVP. Supaya itu tidak menghasilkan drift, empat aturan ini mengikat:

1. **Satu model, banyak pintu.** Hanya ada satu skema konfigurasi (`arkgate-config`). KDL, JSON, dan TOML hanyalah tiga serialisasi dari model yang sama. Tidak ada fitur yang hanya ada di satu format. Tes round-trip di CI menjaga ketiganya setara.
2. **Satu compiler.** File dan UI masuk ke jalur validasi, compile, dan tes yang sama. UI tidak punya jalan pintas ke proses yang berjalan.
3. **Satu sumber aktif per deployment.** `source "file"` berarti file (biasanya dari git) adalah kebenaran, dan UI hanya bisa melihat serta mengekspor usulan perubahan. `source "managed"` berarti admin API adalah kebenaran, dan file hanya untuk impor serta ekspor. Dua sumber tulis sekaligus tidak didukung.
4. **Admin plane diperlakukan sebagai target utama serangan.** Listener terpisah dan tidak pernah di port publik, autentikasi wajib (OIDC untuk produksi, akun lokal dengan password ter-hash untuk instalasi tanpa IdP), peran minimal `viewer`, `editor`, `approver`, perubahan enforce butuh approver yang berbeda dari penulisnya, dan semua aksi admin masuk audit log tersendiri.

Konsekuensi yang harus diterima: UI tulis ditambah banyak replica berarti butuh distribusi policy. Itu sebabnya rekomendasi desain bergeser dari proxy murni ke satu binary dengan peran `proxy` dan `admin` (bagian 5), dan ada milestone tersendiri untuk itu (bagian 24).

### 3.5 "Testing static saja" bertabrakan dengan benchmark dan bukti non-forwarding

Bukti bahwa request yang diblokir tidak sampai upstream tidak bisa didapat dari analisis statik. Benchmark di runner GitHub yang dipakai bersama juga terlalu bising untuk angka absolut.

**Diputuskan:** "static" berarti hermetik. Semua tes jalan di GitHub CI tanpa sistem live, tanpa jaringan keluar, tanpa secret. Itu mencakup tes integrasi dengan upstream tiruan di loopback dan tes end-to-end lewat Docker Compose. Benchmark berjalan di GitHub CI dengan durasi terbatas sesuai [ADR 0009](docs/adr/0009-ci-only-verification.md).

### 3.6 Identitas "akun terverifikasi" butuh verifikasi, bukan sekadar baca header

Kalau Arkgate memakai klaim JWT atau header tenant sebagai key rate limit tanpa memverifikasi tanda tangan, penyerang tinggal mengganti nilainya tiap request dan selalu dapat bucket baru.

**Diputuskan:** verifikasi JWT masuk MVP (bagian 14). Aturan kerasnya tetap: **identitas yang belum diverifikasi hanya boleh memperketat, tidak pernah melonggarkan.** Klaim dari token yang lolos verifikasi boleh dipakai sebagai key akun atau tenant dan boleh membawa limit yang lebih longgar. Token yang gagal verifikasi diperlakukan sebagai tidak ada identitas.

### 3.7 Divert ke honeypot bisa membocorkan kredensial user sah

Setiap false positive yang di-divert mengirim cookie dan token user asli ke honeypot.

**[USUL]** Default divert membuang `Authorization`, `Cookie`, dan header kredensial yang didaftarkan. Honeypot wajib di jaringan tanpa rute ke produksi. Divert hanya boleh dipicu rule dengan confidence tinggi atau rule yang sudah lewat masa shadow.

### 3.8 Batas di bawah satu detik hanya masuk akal untuk enforcement lokal

Cloudflare menyebar burst ke N replica, jadi tiap replica melihat 1/N. Deteksi global tidak bisa lebih cepat dari interval sinkronisasi. Brief sudah minta keduanya diukur terpisah, dan targetnya memang harus terpisah (bagian 9).

## 4. Tujuan dan non-tujuan

Tujuan:

- Mengganti Coraza tanpa menurunkan cakupan deteksi yang dipakai hari ini, dengan bukti.
- Keputusan inline: allow, shadow, block, respons kustom, divert.
- Rate limit dinamis lintas replica dengan perilaku gagal yang terdefinisi.
- Custom rule setara kebutuhan Cloudflare custom rules.
- Tidak bergantung pada Cloudflare. Bisa di depan Envoy, Istio, NGINX, Apache, atau backend HTTP lain. **[FIX]**

Non-tujuan:

- Pengganti otorisasi aplikasi. WAF tidak tahu siapa pemilik objek.
- Pengganti pembatasan query dan privilege di Elasticsearch atau backend lain.
- Penyerapan serangan volumetrik di lapisan jaringan (L3 dan L4). Itu kerja CDN atau load balancer di depan.
- Scripting atau plugin yang dieksekusi di jalur request.
- Bot management berbasis JavaScript challenge.

## 5. Perbandingan desain

| | A. Proxy Pingora mandiri, engine sebagai library | B. Filter di proxy yang ada (Envoy ext_proc atau proxy-wasm) | C. Data plane Rust + control plane dan state service terpisah |
| --- | --- | --- | --- |
| Latensi | Satu hop, engine in-process. Paling rendah secara desain, belum diukur. | ext_proc menambah hop gRPC per request. wasm in-process tapi dibatasi sandbox. | Sama dengan A di data plane. |
| Correctness | Arkgate memegang parsing, jadi tanggung jawab penuh atas diferensial parser. | Parsing ikut Envoy yang lebih matang. Buffering body dan urutan filter diatur Envoy, lebih sulit menjamin non-forwarding. | Sama dengan A, ditambah konsistensi distribusi policy. |
| HA | Replica stateless dengan state lokal, store bersama opsional. | Ikut HA Envoy. ext_proc mati berarti butuh kebijakan gagal di Envoy. | Data plane tetap jalan saat control plane mati kalau ada LKG. Lebih banyak komponen yang bisa rusak. |
| Operasional | Satu binary, satu file policy. | Dua sistem yang harus dipahami. Terikat versi Envoy/Istio. | Tiga layanan, API internal, auth antar komponen, UI. |
| Ketergantungan | Pingora pra-1.0. | Envoy dan ABI wasm atau proto ext_proc. | Pingora ditambah store dan protokol distribusi sendiri. |
| Cocok dengan brief | Ya, termasuk permintaan routing Pingora. | Tidak memenuhi "tidak bergantung pada proxy tertentu" dan "routing Pingora". | Ya, tapi terlalu besar untuk tim kecil di awal. |

**Rekomendasi: A untuk data plane, ditambah peran `admin` minimal dari C dalam binary yang sama.** Alasannya keputusan di 3.4: UI tulis dan banyak replica butuh tempat menyimpan versi policy dan cara menyebarkannya. Yang diambil dari C hanya itu. Tidak ada protokol distribusi baru dan tidak ada layanan ketiga.

| Peran | Tugas | Bentuk di Docker Compose | Bentuk di Kubernetes |
| --- | --- | --- | --- |
| `proxy` | Data plane. Melayani traffic, memegang snapshot aktif dan LKG, tidak pernah menerima tulis dari jaringan | Satu service, bisa di-scale | Deployment dengan HPA dan PodDisruptionBudget |
| `admin` | Admin API, web UI, compile, penyimpanan versi policy, penunjuk versi aktif | Service yang sama (`--role all`) atau terpisah | Deployment kecil terpisah, tidak terekspos ke internet |

Distribusi policy: `admin` menulis snapshot terkompilasi yang ditandatangani ke `SnapshotStore`, lalu memindahkan penunjuk versi aktif. Tiap `proxy` memantau penunjuk itu, mengambil snapshot, memverifikasi tanda tangan dan hash, lalu menukar pointer. Implementasi `SnapshotStore`: direktori (satu mesin, Compose, atau volume dari git) dan store kompatibel Redis (yang sudah dipakai untuk rate limit). Kalau `admin` atau store mati, `proxy` terus jalan dengan snapshot terakhirnya.

B tetap terbuka sebagai adapter kedua di masa depan karena engine tidak bergantung pada Pingora. Tiga seam yang dijaga:

1. Engine murni (`RequestView` masuk, `Decision` keluar).
2. Policy aktif adalah snapshot terkompilasi dengan hash dan tanda tangan.
3. Counter, skor, dan snapshot di balik trait (`StateStore`, `SnapshotStore`).

## 6. Arsitektur

```mermaid
flowchart LR
    subgraph Z0["Zona 0: internet, tidak dipercaya"]
        C[Client]
    end
    subgraph Z1["Zona 1: edge, dipercaya setelah diverifikasi"]
        CF[Cloudflare]
    end
    subgraph Z2["Zona 2: Arkgate"]
        direction TB
        AD[Adapter Pingora<br/>TLS, mTLS, strict HTTP, routing]
        EN[Engine<br/>identitas, rule, rate limit, skor, keputusan]
        PS[(Snapshot policy<br/>aktif + LKG)]
        LS[(State lokal<br/>counter, skor)]
        AD --> EN
        EN --- PS
        EN --- LS
    end
    subgraph Z3["Zona 3: internal"]
        KR[KrakenD] --> GKE[Service di GKE]
        ST[(State store bersama<br/>opsional)]
        AI[Penilai AI<br/>opsional, async]
        OBS[Log audit dan metrik]
    end
    subgraph Z4["Zona 4: terisolasi"]
        HP[Honeypot]
    end
    C --> CF -->|mTLS + allowlist peer| AD
    AD -->|allow| KR
    AD -->|divert, kredensial dibuang| HP
    LS <-.->|delta async| ST
    EN -.->|fitur tersanitasi| AI
    EN -.-> OBS
```

Pembagian crate **[USUL]**:

| Crate | Isi | Boleh bergantung pada |
| --- | --- | --- |
| `arkgate-engine` | `RequestView`, normalisasi, evaluator rule, limiter, skor, `Decision` | `regex`, `aho-corasick`, tanpa I/O |
| `arkgate-config` | Satu model konfigurasi, serialisasi KDL, JSON, dan TOML | `kdl`, `serde`, `toml` |
| `arkgate-policy` | Validasi, compiler ke IR, importer SecLang | `arkgate-config`, `arkgate-engine` |
| `arkgate-state` | Trait `StateStore` dan `SnapshotStore`, implementasi lokal dan store bersama | client store |
| `arkgate-proxy` | Peran `proxy`: adapter Pingora, routing, TLS, audit log, metrik | `pingora`, semua crate di atas |
| `arkgate-admin` | Peran `admin`: admin API, autentikasi, peran, audit admin, penyajian UI | `arkgate-policy`, `arkgate-state` |
| `arkgate-ui` | Web UI statis yang hanya berbicara ke admin API | Tidak ada crate Rust |
| `arkgate-cli` | `check`, `test`, `explain`, `import-crs` | `arkgate-policy` |

Library pihak ketiga dan cara menggantinya:

| Library | Dipakai untuk | Trade-off | Jalur ganti |
| --- | --- | --- | --- |
| `pingora` | Proxy HTTP, TLS, LB | Pra-1.0, API berubah, ada riwayat CVE smuggling | Adapter tipis. Pengganti realistis: `hyper` + `tower`, atau adapter ext_proc. |
| `kdl` | Parse policy | Satu implementasi resmi, v2 masih muda | Policy langsung diturunkan ke AST sendiri. Parser tersentuh di satu modul. |
| `regex` | Matching pola | Waktu linear, tanpa lookaround dan backreference | Di balik trait `Matcher`. Rule yang butuh fitur itu ditolak saat compile. |
| `aho-corasick` | Prefilter multi-literal | Tidak ada yang berarti | Sama, di balik `Matcher`. |
| `maxminddb` | Lookup geo dan ASN | Format mmdb, lisensi database urusan operator | Trait `GeoSource`. |
| `arc-swap` | Tukar snapshot policy secara atomik | Tidak ada yang berarti | `RwLock<Arc<_>>` kalau perlu. |

Yang sengaja tidak diserahkan ke library: evaluator rule, limiter, skor, normalisasi, validator skema body, dan pembuat keputusan.

## 7. Alur satu request

```mermaid
sequenceDiagram
    autonumber
    participant CL as Client via ingress
    participant AD as Adapter Pingora
    participant EN as Engine
    participant UP as Upstream
    participant LG as Audit log

    CL->>AD: header request
    AD->>AD: validasi HTTP ketat
    AD->>EN: resolve identitas dari peer terverifikasi
    EN->>EN: cocokkan route, ambil snapshot policy
    EN->>EN: fase 1, rule header, IP, geo, ASN, rate limit
    alt keputusan final di fase 1
        EN-->>AD: block, respons kustom, atau divert
    else route butuh body
        AD->>AD: buffer body sampai limit dan deadline
        AD->>EN: body terparse atau status gagal parse
        EN->>EN: fase 2, skema dan rule body, skor
        EN-->>AD: keputusan
    end
    alt block atau respons kustom
        AD-->>CL: respons lokal, upstream tidak dihubungi
    else allow atau shadow
        AD->>UP: teruskan ke KrakenD
        UP-->>AD: respons
        AD-->>CL: respons
    else divert
        AD->>UP: teruskan ke honeypot tanpa kredensial
    end
    AD->>EN: status respons untuk counter adaptif
    AD->>LG: catatan audit dengan reason code
```

Jaminan non-forwarding: keputusan block diambil di `request_filter()` atau di jalur early body buffer. Keduanya terjadi sebelum `upstream_peer()`. Route yang punya rule body wajib memakai early buffer. Compiler policy menolak rule body di route yang tidak mengaktifkannya.

Semantik mode:

- `shadow`: keputusan dihitung dan dicatat, request tetap diteruskan. Efek samping seperti counter rate limit tetap jalan supaya angkanya realistis.
- Block keras (rule eksplisit, limit terlampaui, skema gagal) tidak bisa dibatalkan oleh skor, pengecualian tanpa expiry, atau AI.

## 8. Trust boundary dan identitas client

Prinsip: identitas ditentukan oleh siapa peer TCP/TLS-nya, bukan oleh isi header.

Algoritma resolve:

1. Ambil alamat peer koneksi.
2. Cocokkan dengan daftar `ingress` terpercaya di policy. Syarat cocok: CIDR peer, dan mTLS kalau dikonfigurasi.
3. Kalau cocok, baca header identitas yang didaftarkan untuk ingress itu saja. Untuk Cloudflare: `CF-Connecting-IP`. Untuk proxy generik: `X-Forwarded-For` dibaca dari kanan dengan jumlah hop terpercaya yang eksplisit.
4. Kalau tidak cocok, IP client adalah alamat peer. Semua header identitas dari request dihapus sebelum diteruskan dan kejadiannya dicatat.
5. Hasil akhir ditulis ke header yang dikontrol Arkgate untuk upstream, dan header versi client selalu ditimpa.

Mode yang didukung:

| Mode | Verifikasi ingress | Sumber IP client |
| --- | --- | --- |
| Di belakang Cloudflare | Allowlist rentang IP Cloudflare yang di-pin di policy, plus Authenticated Origin Pulls (mTLS) | `CF-Connecting-IP` |
| Di belakang LB atau proxy internal | CIDR peer, opsional mTLS | XFF dengan jumlah hop tetap |
| Langsung ke internet | Tidak ada ingress terpercaya | Alamat peer |

Menolak akses langsung ke origin: listener publik mewajibkan mTLS dari ingress. Koneksi tanpa sertifikat valid ditutup saat handshake. Di GKE ini dilapisi firewall rule yang hanya mengizinkan rentang ingress. Dua lapis karena allowlist IP saja tidak cukup: rentang Cloudflare dipakai bersama semua pelanggan Cloudflare.

Audit chain proxy: tiap catatan audit menyimpan alamat peer, ingress yang cocok, nilai mentah header identitas, IP hasil resolve, dan alasan kalau header dibuang. Daftar rentang IP ingress adalah bagian dari policy berversi, jadi perubahannya lewat jalur review yang sama.

Catatan: fingerprint TLS client (JA3/JA4) tidak terlihat oleh Arkgate saat TLS diterminasi di Cloudflare. Kalau Cloudflare meneruskannya lewat header, itu diperlakukan sebagai sinyal dari ingress terpercaya, bukan identitas.

## 9. Rate limiting

Model:

- Key disusun dari dimensi yang tersedia: host, method, route (template, bukan path mentah), IP atau prefix (`/64` untuk IPv6), akun, tenant.
- Algoritma **[USUL]**: GCRA. Satu nilai per key, mendukung burst, murah dihitung.
- Tiap rule punya counter sendiri per endpoint. Tidak ada counter global yang dipakai bersama antar route kecuali diminta eksplisit.

Lintas replica:

- Request path tidak pernah menunggu store. Keputusan selalu dari state lokal.
- Tiap replica mengirim delta dan menarik agregat secara async tiap interval pendek **[ASUMSI: 200 ms]**.
- Overshoot maksimum bisa dihitung: kira-kira `jumlah replica × rate × interval`. Angka ini ditulis di dokumentasi tiap rule `scope="global"`.

Target yang diukur terpisah:

| Ukuran | Target | Status |
| --- | --- | --- |
| Enforcement lokal sejak limit terlampaui | Request berikutnya di replica yang sama | Desain |
| Deteksi burst lokal | < 1 detik | **[FIX]** dari brief |
| Propagasi antar-replica p99 | < 1 detik | **[ASUMSI]**, bergantung interval sync dan latensi store |

Kasus yang harus ditangani:

| Kasus | Penanganan |
| --- | --- |
| Shared NAT, kampus, operator seluler | Limit per IP longgar, limit ketat dipasang di key akun atau tenant. CIDR tertentu bisa diberi kelas limit sendiri dengan expiry. |
| Lonjakan sah (kampanye, tanggal gajian) | Parameter burst, rule baru wajib lewat shadow, override sementara per route dengan expiry dan pemilik. |
| Identitas belum diverifikasi | Hanya memperketat (lihat 3.6). |
| Store bermasalah | Per rule: `on-store-error "local"` (lanjut dengan state lokal, limit dibagi jumlah replica terakhir yang diketahui) atau `"local-full"` (limit penuh per replica). Tidak ada opsi block-all. Kejadian dicatat sebagai metrik dan alert. |
| Replica baru atau restart | Mulai dari state kosong, tarik agregat dari store. Selama itu limit lokal berlaku. |
| Ledakan jumlah key | Batas memori per rule, eviksi key paling lama tidak aktif, metrik eviksi. |

Hot reload dan rollback mengikuti lifecycle policy di bagian 11. Mengubah angka limit tidak mereset counter kalau key rule tidak berubah.

## 10. Custom rule, normalisasi, dan body

Field yang bisa dicocokkan: IP dan CIDR, negara, ASN, host, path, method, header apa pun termasuk `User-Agent`, query, cookie, dan body. Geo dan ASN dari file mmdb yang disediakan operator dan ikut diberi versi bersama policy. Policy yang merujuk geo tanpa database gagal compile.

Normalisasi, dilakukan sekali per request dan hasilnya dipakai semua rule:

- Path: percent-decode satu kali, tolak encoding tidak valid dan byte NUL, rapikan `.` dan `..`, gabung slash ganda. Bentuk mentah tetap tersedia untuk rule yang membutuhkannya.
- Decode ganda tidak dilakukan otomatis. Sisa `%` setelah decode pertama menjadi sinyal skor.
- Header: nama case-insensitive, nilai ganda digabung dengan aturan tetap, panjang dan jumlah dibatasi.
- Query: diparse jadi pasangan key dan value, parameter duplikat dipertahankan sebagai list.
- Unicode: tidak ada normalisasi diam-diam. Rule bisa meminta transform eksplisit (lowercase, NFKC, hapus whitespace).

Body:

| Aspek | Aturan |
| --- | --- |
| Tipe yang didukung MVP | `application/json`, `application/x-www-form-urlencoded` |
| Tipe berikutnya | `multipart/form-data`, XML |
| Batas | Per route: ukuran, kedalaman JSON, jumlah key, waktu inspeksi |
| Lewat batas ukuran | `on-oversize`: block (413) atau teruskan tanpa inspeksi body. Wajib dipilih eksplisit. |
| Gagal parse | `on-unparseable`: block (400) atau teruskan dengan sinyal skor. Wajib dipilih eksplisit. |
| Content-Type tidak cocok dengan deklarasi route | Block secara default |
| Body terkompresi | MVP: ditolak di route yang punya rule body. Dekompresi dengan batas rasio masuk fase berikutnya. |
| Deadline inspeksi terlampaui | Ikut kebijakan gagal route (bagian 15) |

Validasi skema: validator subset JSON Schema milik sendiri (`type`, `required`, `properties`, `additionalProperties`, `enum`, batas angka dan panjang, `pattern`, `items`, `maxItems`). Subset ini dipilih karena waktu evaluasinya bisa dibatasi. Kata kunci di luar subset ditolak saat compile.

Keamanan regex: semua pola dikompilasi saat compile policy dengan engine automata berwaktu linear. Ukuran program dibatasi. Pola yang butuh lookaround atau backreference ditolak dengan pesan jelas. Kumpulan literal dipakai sebagai prefilter supaya regex hanya jalan untuk kandidat.

API di depan Elasticsearch:

- Route mendeklarasikan skema body dan allowlist tipe query, field, serta batas `size` dan `from`.
- Kunci berbahaya ditolak di kedalaman mana pun: `script`, `runtime_mappings`, dan sejenisnya.
- Ini lapisan pertama. Batas sebenarnya tetap di backend: role Elasticsearch dengan privilege minimum, index pattern sempit, batas query di cluster, dan idealnya aplikasi yang menyusun query dari parameter, bukan meneruskan DSL dari client.

## 11. Policy: format, lifecycle, contoh

Dua dokumen konfigurasi, masing-masing bisa ditulis dalam KDL 2.0.0, JSON, atau TOML dari model yang sama (lihat 3.4). Contoh di dokumen ini memakai KDL.

- Konfigurasi proses (`arkgate.kdl`): peran, listener dan modenya, TLS, thread, sumber policy (`file` atau `managed`). Berubah lewat graceful upgrade.
- Policy (`policy.kdl` beserta include): route, rule, limit, trust. Bisa hot reload, dari file atau dari admin API.

```mermaid
stateDiagram-v2
    [*] --> Draft: edit file atau lewat admin API dan UI
    Draft --> Tervalidasi: parse + cek skema dan referensi
    Tervalidasi --> Terkompilasi: jadi IR, regex dan skema dikompilasi
    Terkompilasi --> Teruji: tes yang tertanam di policy lulus
    Teruji --> Kandidat: snapshot ber-hash ditulis ke disk
    Kandidat --> Canary: aktif di sebagian replica
    Canary --> Aktif: guard metrik lolos
    Canary --> LKG: guard gagal, rollback
    Aktif --> LKG: digantikan versi baru
    LKG --> Aktif: rollback manual
    Draft --> Ditolak: gagal di tahap mana pun
    Tervalidasi --> Ditolak
    Terkompilasi --> Ditolak
    Teruji --> Ditolak
    Ditolak --> [*]
```

Aturan lifecycle:

- Tidak ada parsing per request. Request hanya memegang `Arc` ke snapshot yang sudah jadi. Reload menukar pointer secara atomik, request yang sedang berjalan selesai dengan snapshot lamanya.
- Versi policy adalah hash konten ditambah nomor urut. Keduanya muncul di tiap catatan audit dan metrik.
- Snapshot gagal di tahap mana pun tidak pernah menggantikan yang aktif.
- N snapshot terakhir disimpan di disk. Saat boot, kalau snapshot terbaru gagal dimuat, Arkgate memakai LKG dan menyalakan alert.
- Tiap versi mencatat penulis, approver, dan sumbernya (file atau admin API).
- Policy membawa tesnya sendiri: node `test` berisi contoh request dan keputusan yang diharapkan. Compile gagal kalau ada tes yang meleset.
- Pengecualian wajib punya `expires` dan `owner`. Compiler menolak yang tanpa keduanya, dan pengecualian kedaluwarsa otomatis tidak berlaku.

Contoh 1, rate limit autentikasi:

```kdl
trust {
    ingress "cloudflare" {
        peer-cidrs list="cloudflare-ranges"
        mtls ca="/etc/arkgate/origin-pull-ca.pem" required=#true
        client-ip header="CF-Connecting-IP"
    }
}

route "auth-login" {
    match host="api.example.com" method="POST" path="/v1/auth/login"
    upstream "krakend"
    on-engine-error "fail-closed"

    body content-type="application/json" {
        max-bytes 8192
        max-inspect-time "5ms"
        on-oversize "block" status=413
        on-unparseable "block" status=400
    }

    rate-limit "login-per-ip" mode="enforce" {
        key "client.ip"
        limit 10 per="1m" burst=5
        scope "global"
        on-store-error "local"
        action "block" status=429 retry-after=#true reason="RL_LOGIN_IP"
    }

    rate-limit "login-per-account" mode="enforce" {
        key "body.json:/username" transform="lowercase" hash=#true
        limit 5 per="5m"
        scope "global"
        on-store-error "local"
        action "block" status=429 reason="RL_LOGIN_ACCOUNT"
    }

    test "login normal lolos" {
        request method="POST" path="/v1/auth/login" ip="198.51.100.7" body="{\"username\":\"a\",\"password\":\"x\"}"
        expect "allow"
    }
}
```

Contoh 2, filter geo dan header:

```kdl
rule "admin-geo-ua" mode="shadow" {
    when {
        path prefix="/admin"
        any {
            not { geo country="ID" "SG" }
            asn 64496 64511
            header "User-Agent" regex="(?i)\\b(sqlmap|nikto|masscan)\\b"
            header "User-Agent" absent=#true
        }
    }
    action "divert" to="honeypot" strip-credentials=#true reason="ADMIN_GEO_UA"
}

exception "vendor-pentest-q1" expires="2027-01-31" owner="infosec" {
    rule "admin-geo-ua"
    when { ip cidr="203.0.113.0/28" }
}
```

Contoh 3, validasi body JSON untuk endpoint pencarian:

```kdl
route "search" {
    match host="api.example.com" method="POST" path="/v1/search"
    upstream "krakend"
    on-engine-error "fail-open"

    body content-type="application/json" {
        max-bytes 65536
        max-depth 8
        max-inspect-time "5ms"
        on-oversize "block" status=413
        on-unparseable "block" status=400
        schema "schemas/search.v1.json"
    }

    rule "es-query-allowlist" mode="enforce" {
        when { not { json "/query/type" in="match" "term" "range" } }
        action "block" status=422 reason="ES_QUERY_TYPE"
    }

    rule "es-forbidden-keys" mode="enforce" {
        when { json-key-anywhere "script" "runtime_mappings" }
        action "block" status=422 reason="ES_FORBIDDEN_KEY"
    }

    rule "es-page-size" mode="enforce" {
        when { json "/size" gt=100 }
        action "block" status=422 reason="ES_PAGE_SIZE"
    }
}
```

Nama node di atas adalah usulan. Skema KDL final ditetapkan di milestone M1 dan dibekukan lewat ADR.

## 12. Deteksi adaptif

Sinyal yang bisa dilihat WAF, dihitung per identitas dalam jendela geser:

| Pola | Sinyal |
| --- | --- |
| Brute force | Rasio respons gagal di route autentikasi, jumlah username berbeda per IP, jumlah IP berbeda per username |
| Probing | Rasio 404 dan 405, jumlah path berbeda, path yang cocok daftar umpan (`/.env`, `/wp-admin`) |
| Anomali lintas-request | Perubahan mendadak pada ukuran body, method, atau laju dibanding jendela sebelumnya untuk identitas yang sama |
| Kemungkinan penyalahgunaan akses objek | Jumlah ID objek berbeda per identitas per template route, ID berurutan, rasio 403 dan 404 pada route ber-ID |

Yang tidak bisa dilihat WAF: siapa pemilik objek. Enumerasi ID yang semuanya dijawab 200 terlihat sama antara admin yang sah dan penyerang yang berhasil. Sinyal WAF di sini hanya dugaan. Pencegahan IDOR tetap pengecekan kepemilikan di aplikasi, dan idealnya aplikasi mengirim balik sinyal penolakan otorisasi yang konsisten supaya WAF punya bahan.

Mekanisme:

- Tiap sinyal menambah skor identitas dengan bobot dan peluruhan waktu. Skor dan penyebabnya selalu berupa daftar reason code.
- Ambang skor memicu aksi bertingkat: catat, perketat limit, block sementara dengan expiry, divert.
- Aksi dari skor selalu punya expiry. Tidak ada block permanen dari deteksi adaptif.
- Pengecualian sempit: per rule, per route, per identitas, dengan expiry dan pemilik.
- Semua detektor baru mulai di shadow.

MVP hanya memuat brute force dan probing karena keduanya sederhana dan nilainya jelas. Skor gabungan dan sinyal akses objek masuk fase berikutnya.

## 13. AI opsional

| | Async | Inline dengan deadline |
| --- | --- | --- |
| Dampak ke latensi request | Nol | Menambah sampai sebesar deadline pada kasus ambigu |
| Saat provider lambat atau mati | Tidak terasa, hasil terlambat dibuang | Butuh timeout, circuit breaker, dan kebijakan gagal |
| Kegunaan | Menilai identitas, hasilnya memengaruhi request berikutnya | Menilai request ini juga |
| Risiko | Request pertama dari penyerang lolos ke algoritma lokal | Provider jadi bagian jalur kritis |

**Rekomendasi MVP: async, shadow dulu.** Inline dipertimbangkan hanya setelah ada data latensi dan akurasi provider dari masa shadow.

Kontrak yang tidak boleh dilanggar:

- Algoritma lokal selalu memutuskan lebih dulu dan tidak pernah menunggu AI.
- AI hanya boleh menaikkan skor atau mengusulkan block sementara ber-expiry. Tidak bisa menurunkan skor, membatalkan block keras, atau membuat pengecualian.
- Payload ke provider hanya fitur turunan: reason code, hitungan, template route, kelas status, bucket ukuran, kelas User-Agent. Tidak ada nilai header, token, cookie, body, query mentah, atau identitas pelanggan. IP dan akun dikirim sebagai hash ber-salt yang dirotasi.
- Provider di balik trait `Judge` dengan respons bertipe (label, skor, confidence). Model keputusan bertipe seperti Clef atau Jev cocok dengan bentuk ini, dan urutan fallback antar provider diatur di konfigurasi.
- Semua penilaian AI dicatat berdampingan dengan keputusan lokal supaya tingkat setuju dan tidak setuju bisa diukur sebelum ada yang di-enforce.

## 14. Routing dan fitur gateway

| Fitur | Mode `waf` | Mode `waf+gateway` dan `gateway` |
| --- | --- | --- |
| Upstream tetap dan upstream honeypot | MVP | MVP |
| Route berdasarkan host, path, method, header | Hanya untuk memilih policy | MVP |
| Load balancing, health check, retry dan failover saat gagal konek | Planned, lihat [ADR 0052](docs/adr/0052-upstream-pools.md) | Planned, lihat [ADR 0052](docs/adr/0052-upstream-pools.md) |
| Circuit breaker per upstream dan pengeluaran peer yang sering gagal | Planned, lihat [ADR 0052](docs/adr/0052-upstream-pools.md) | Planned, lihat [ADR 0052](docs/adr/0052-upstream-pools.md) |
| Timeout per upstream, connection pool bersama antar thread | MVP | MVP |
| TLS termination dan mTLS downstream | MVP | MVP |
| TLS ke upstream | Planned | Planned |
| HTTP/1.1 | MVP | MVP |
| HTTP/2 dari klien | Experimental, lihat [ADR 0034](docs/adr/0034-experimental-http2-to-clients.md) | Sama |
| WebSocket | Passthrough, inspeksi hanya pada handshake | Sama |
| gRPC | Menunggu HTTP/2 | Menunggu HTTP/2 |
| Graceful upgrade tanpa putus koneksi | MVP | MVP |
| Verifikasi JWT | MVP | MVP |
| Inspeksi respons | MVP, opt-in per route | MVP, opt-in per route |
| Rewrite header dan path, CORS | Tidak berlaku | MVP |
| Agregasi backend | Tidak berlaku | Planned |
| Transformasi body | Tidak berlaku | Experimental, lihat [ADR 0041](docs/adr/0041-body-transformation.md) |
| Cache | Tidak berlaku | MVP, opt-in per route |
| Traffic split berbobot | Tidak berlaku | Planned, lihat [ADR 0052](docs/adr/0052-upstream-pools.md) |
| Kompresi respons | Berikutnya | Berikutnya |

Catatan: WebSocket dan stream gRPC setelah handshake tidak diinspeksi. Itu batasan yang harus tertulis di dokumentasi operator.

### 14.1 Verifikasi JWT

- Memeriksa tanda tangan, `exp`, `nbf`, `iss`, dan `aud`. Algoritma harus ada di allowlist per issuer. `none` dan algoritma yang tidak cocok dengan tipe kunci selalu ditolak.
- Kunci diambil dari JWKS di background dan di-cache. Jalur request tidak pernah menunggu pengambilan JWKS.
- JWKS tidak terjangkau: kunci terakhir tetap dipakai sampai umur maksimum, setelah itu ikut kebijakan gagal route.
- Ini autentikasi token, bukan otorisasi. Arkgate tidak memutuskan siapa boleh mengakses objek apa.
- Operasi kriptografi memakai library yang sudah diaudit luas. Tidak ada kriptografi yang ditulis sendiri.

### 14.2 Inspeksi respons

- Header respons selalu bisa diperiksa. Body respons hanya di-buffer di route yang memintanya, sampai batas ukuran.
- Konsekuensi yang harus diketahui operator: route dengan inspeksi body respons kehilangan streaming dan waktu ke byte pertama naik. Respons lewat batas ukuran diteruskan tanpa inspeksi atau diblokir, sesuai pilihan eksplisit di route.
- Respons yang diblokir diganti respons error lokal. Tidak ada sebagian body yang sudah terkirim ke client.
- Ini membuka rule CRS fase respons (bagian 18).

### 14.3 Agregasi dan transformasi

- Satu endpoint bisa memanggil beberapa backend secara paralel, masing-masing dengan timeout, lalu menggabungkan hasil JSON.
- Kebijakan respons parsial dipilih per endpoint: gagal semua kalau satu backend gagal, atau kembalikan yang ada dengan penanda.
- Transformasi deklaratif: allowlist dan denylist field, ganti nama, bungkus, dan pindah field. Tidak ada scripting.
- Request client diinspeksi WAF satu kali sebelum fan-out. Sub-request disusun Arkgate dari template, bukan diteruskan mentah.
- Ukuran respons gabungan dan jumlah backend per endpoint dibatasi.

### 14.4 Cache

- Mati secara default, dinyalakan per route.
- Urutan tetap: validasi HTTP, identitas, WAF, baru lookup cache. Request yang diblokir tidak pernah menyentuh cache.
- Key cache: host, path ternormalisasi, query ternormalisasi, dan header `Vary` yang didaftarkan. Header yang tidak masuk key tidak boleh memengaruhi respons yang di-cache.
- Request ber-`Authorization` atau ber-cookie tidak di-cache kecuali route menyatakan sebaliknya dan identitas masuk ke key.
- Menghormati `Cache-Control` dari upstream. Respons dengan `Set-Cookie` tidak di-cache.
- Penjaga cache deception: respons yang tipe kontennya tidak cocok dengan pola route tidak di-cache.
- Penyimpanan MVP: memori dengan batas ukuran. Kematangan `pingora-cache` harus dinilai di awal milestone gateway. Kalau belum layak, cache ditulis di balik trait sendiri.

## 15. Matriks kegagalan

Kebijakan gagal ditetapkan per route lewat `on-engine-error`. Default **[USUL]**: `fail-closed` untuk route autentikasi dan admin, `fail-open` dengan log untuk sisanya.

| Kegagalan | Perilaku | Sinyal |
| --- | --- | --- |
| Policy baru gagal validasi, compile, atau tes | Ditolak, snapshot aktif tetap | Exit code CLI, metrik reload gagal |
| Snapshot rusak saat boot | Pakai LKG. Kalau LKG tidak ada, proses menolak start | Alert |
| Engine panic atau error di satu request | Ikut `on-engine-error` route | Reason `ENGINE_ERROR`, metrik |
| Deadline inspeksi terlampaui | Ikut `on-engine-error` route | Reason `INSPECT_TIMEOUT` |
| Body lewat batas atau gagal parse | Ikut `on-oversize` dan `on-unparseable` | Reason code spesifik |
| State store tidak terjangkau | Limiter jalan lokal sesuai `on-store-error` | Metrik, alert |
| Database geo hilang atau kedaluwarsa | Reload ditolak. Database lama tetap dipakai, umur database jadi metrik | Alert |
| Provider AI lambat, error, atau mati | Tidak ada efek ke keputusan | Metrik |
| KrakenD tidak sehat | Failover ke peer sehat. Kalau habis, 502 atau 503 | Metrik health check |
| Honeypot mati | Divert turun jadi block | Reason `DIVERT_FALLBACK_BLOCK` |
| Sink audit log penuh atau lambat | Buffer terbatas, lalu drop catatan allow lebih dulu. Catatan block tidak pernah di-drop tanpa metrik | Metrik drop |
| Tekanan memori dari counter | Eviksi key tidak aktif | Metrik eviksi |
| Satu replica mati | LB ingress mengalihkan. State lokalnya hilang, agregat global tetap | Health check |
| Arkgate rusak total | Jalur rollback: arahkan origin kembali ke Coraza | Runbook |

## 16. Operasional

Audit log:

- JSON per baris. Isi: timestamp, ID request, versi policy, route, peer, ingress, IP hasil resolve, keputusan, mode, daftar reason code, rule yang cocok, skor, latensi engine.
- Redaksi di sumber, bukan di hilir. `Authorization`, `Cookie`, `Set-Cookie`, dan field yang didaftarkan tidak pernah ditulis. Body tidak pernah ditulis. Yang dicatat untuk rule body hanya pointer field dan nama rule.
- Tes CI khusus: fixture berisi secret palsu dijalankan lewat semua jalur log, lalu output dicari. Satu kecocokan berarti gagal.

Metrik (format Prometheus): jumlah keputusan per route, mode, dan reason, histogram latensi engine dan total, status reload, versi policy aktif, lag sync store, eviksi counter, umur database geo, drop audit.

Skala dan deployment. Replica `proxy` tidak menyimpan state yang tidak bisa dibangun ulang, jadi skala horizontal tinggal menambah replica.

| Target | Isi | Untuk |
| --- | --- | --- |
| Docker Compose `dev` | Arkgate `--role all`, upstream tiruan, honeypot tiruan, store kompatibel Redis | Pengembangan lokal dan tes end-to-end di CI |
| Docker Compose `prod` | Peran `proxy` dan `admin` terpisah, TLS, volume snapshot, healthcheck, batas resource | Deployment satu atau beberapa mesin tanpa Kubernetes |
| Kubernetes | Helm chart: Deployment `proxy` dengan HPA, PodDisruptionBudget, anti-affinity antar zona, probe readiness yang baru hijau setelah snapshot termuat. Deployment `admin` terpisah dengan Service internal saja. NetworkPolicy membatasi siapa yang boleh bicara ke `admin` dan ke store | Produksi **[ASUMSI: GKE]** |

Aturan yang berlaku di semua target:

- Minimal tiga replica `proxy` untuk produksi.
- Image container minimal, jalan sebagai non-root, filesystem read-only.
- Admin API dan UI tidak pernah di listener yang sama dengan traffic publik.
- `proxy` hanya menerima snapshot yang tanda tangannya valid.

Target skala: jutaan request bersamaan pada level produksi. Belum ada angka kapasitas per replica sampai benchmark jalan, jadi dokumen ini tidak mengklaim apa pun. Yang ditetapkan di sini adalah pilihan desain dan cara membuktikannya.

Cara proxy lain menangani skala, dan apa yang diambil. Ringkasan ini dari dokumentasi dan tulisan publik masing-masing proyek (lihat Sumber).

| Sistem | Cara kerjanya | Kelemahan yang dihindari | Yang diambil Arkgate |
| --- | --- | --- | --- |
| NGINX | Beberapa proses worker, tiap worker satu event loop non-blocking. Rate limit di shared memory | Connection pool ke upstream terpisah per worker, jadi reuse koneksi turun saat worker banyak. Satu request berat menahan worker-nya | I/O non-blocking berbasis event. Counter di memori lokal |
| Envoy | Tiap thread worker punya event loop, konfigurasi disalin ke tiap thread dan diganti tanpa lock. Overload manager dan circuit breaker bawaan | Rate limit global memanggil layanan eksternal di jalur request, jadi latensi dan ketersediaannya ikut layanan itu | Snapshot konfigurasi tanpa lock. Overload manager bertingkat. Circuit breaker dan pengeluaran peer buruk |
| Kong | NGINX + Lua. Mode hybrid memisah control plane dan data plane, data plane tetap jalan saat control plane mati | Plugin Lua di jalur request menambah biaya per request | Pemisahan peran `admin` dan `proxy`, data plane mandiri |
| KrakenD | Stateless, tanpa koordinasi antar node, konfigurasi tidak berubah saat jalan | Limit per instance tanpa koordinasi tidak akurat secara global | Replica identik tanpa state bersama yang wajib, skala linear dengan menambah node |
| Cloudflare (WAF dan Pingora) | Rule dikompilasi jadi rencana eksekusi. Runtime multi-thread dengan connection pool bersama. Counter rate limit dihitung async dan hasil mitigasi di-cache | Counter bersifat per lokasi, bukan global persis | Kompilasi rule. Pool koneksi bersama. Hitung async dan cache verdict |

Pilihan Arkgate, dengan tambahan di atas pola yang diambil:

| Area | Pilihan |
| --- | --- |
| Model eksekusi | Runtime multi-thread Pingora dengan connection pool ke upstream yang dipakai bersama semua thread. Mode tanpa work-stealing ikut diuji di benchmark, yang lebih baik jadi default. |
| Jalur request | Tidak ada lock global, tidak ada I/O ke store, tidak ada parsing konfigurasi. Snapshot policy dibaca lewat pointer atomik. |
| Evaluasi rule | Rule dikompilasi jadi rencana eksekusi. Tambahan: rule diindeks per field supaya request hanya mengevaluasi rule yang mungkin cocok, satu lintasan multi-pola sebagai prefilter, field diekstrak hanya kalau ada rule yang memakainya, dan pengecekan murah dijalankan lebih dulu. |
| Counter | Ter-shard per core. Sync ke store per batch tiap interval, biayanya mengikuti jumlah key aktif, bukan jumlah request. |
| Verdict | Tambahan: begitu sebuah key melewati limit, verdict ber-expiry disimpan sehingga request berikutnya ditolak lewat satu lookup. Verdict disebar ke replica lain lewat kanal prioritas, terpisah dari sync counter, supaya propagasi block lebih cepat daripada propagasi hitungan. |
| Memori per koneksi | Dibatasi dan diukur. Koneksi idle harus murah supaya jutaan koneksi keep-alive tidak menghabiskan memori. |
| Buffer body | Anggaran memori global untuk body yang sedang diinspeksi. Kalau habis, request baru ke route ber-body ditolak dengan 503. |
| Kardinalitas key | Tiap rule punya batas jumlah key dan eviksi. Jutaan IP berbeda tidak boleh menumbuhkan memori tanpa batas. |
| Audit log | Tulis async dengan buffer terbatas. Catatan allow boleh di-sampling, catatan block tidak. |
| Beban berlebih | Overload manager bertingkat berdasarkan memori, koneksi, dan antrean: pertama matikan keep-alive dan persingkat timeout, lalu tolak request ber-body, lalu tolak koneksi baru. Ditambah batas koneksi dan stream HTTP/2 per client serta timeout terhadap client lambat. |
| Perlindungan upstream | Batas koneksi dan request tertunda per upstream, circuit breaker, dan pengeluaran peer yang sering gagal, supaya Arkgate tidak ikut menjatuhkan backend. |
| Skala horizontal | Replica `proxy` identik. HPA memakai CPU dan jumlah koneksi aktif. Load balancer L4 di depan menyebar koneksi. |
| Shutdown | Drain: berhenti menerima koneksi baru, selesaikan yang berjalan sampai batas waktu, baru keluar. |

Definisi target, tiga ukuran yang diuji terpisah karena batasnya berbeda:

| Ukuran | Dibatasi oleh | Target |
| --- | --- | --- |
| Request per detik | CPU | Ukuran utama untuk menghitung jumlah replica. Kapasitas per core diukur dengan p99 di dalam anggaran. |
| Koneksi terbuka | Memori dan file descriptor | Memori per koneksi idle diukur, lalu batas koneksi per replica ditetapkan dari situ. |
| Request yang sedang diproses | Kecepatan backend dan batas upstream | Dibatasi secara eksplisit oleh overload manager, tidak dibiarkan tumbuh. |

**[ASUMSI A10]** Target cluster awal: satu juta request per detik dan satu juta koneksi terbuka, dicapai dengan menambah replica. Jumlah replica dihitung dari hasil ukur, ditambah cadangan untuk kehilangan satu zona. Serangan volumetrik L3 dan L4 tetap harus diserap di depan Arkgate.

Cara membuktikan, semuanya syarat sebelum cutover produksi:

1. Kapasitas per replica diukur (bagian 19): request per detik dan koneksi bersamaan tertinggi dengan p99 di dalam anggaran. Jumlah replica untuk target dihitung dari angka itu ditambah cadangan untuk kehilangan satu zona.
2. Uji koneksi bersamaan: jumlah koneksi dinaikkan bertahap sampai target per replica, memori per koneksi dicatat.
3. Sampel beban tetap di GitHub CI mencatat tren memori dan latensi selama interval yang dilaporkan.
4. Uji kegagalan di bawah beban: matikan store, matikan `admin`, matikan satu replica, putus upstream, reload policy berulang. Tiap kasus harus berperilaku seperti matriks bagian 15.
5. Uji beban berlebih: beban di atas kapasitas harus menghasilkan penolakan cepat dan pemulihan sendiri setelah beban turun, bukan proses yang mati.

Canary dan rollback:

1. Shadow di depan Coraza: `Cloudflare → Arkgate (shadow) → Coraza → KrakenD`. Arkgate tidak memblokir apa pun. Keputusan Arkgate dibandingkan dengan log Coraza.
2. Enforce sebagian: sebagian traffic atau sebagian host lewat Arkgate dalam mode enforce, Coraza masih di belakangnya.
3. Coraza dilepas dari jalur, tetap ter-deploy dan siap.
4. Rollback policy: satu perintah ke snapshot sebelumnya. Rollback sistem: arahkan origin kembali ke Coraza. Keduanya ditulis sebagai runbook dan dilatih sebelum langkah 3.

## 17. MVP, berikutnya, di luar scope

| Area | MVP | Berikutnya | Di luar scope |
| --- | --- | --- | --- |
| Keputusan | allow, shadow, block, respons kustom, divert | Throttle (delay) | JavaScript challenge, CAPTCHA |
| Rate limit | GCRA lokal, sync global async, per host, method, route, IP, key dari body | Key akun terverifikasi JWT, baseline adaptif | Kuota billing |
| Rule | IP, CIDR, geo, ASN, host, path, method, header, query, body JSON dan form, inspeksi respons | Multipart, XML, dekompresi | DLP penuh |
| Identitas | Ingress terpercaya, mTLS, XFF berbasis hop, verifikasi JWT | PROXY protocol | Otorisasi user, penerbitan token |
| Adaptif | Brute force, probing | Skor gabungan, sinyal akses objek | Deteksi yang butuh data kepemilikan |
| AI | Trait dan skema payload saja | Penilaian async dalam shadow | Inline, enforce dari AI |
| CRS | Importer subset PL1 fase request dan respons, `@detectSQLi` dan `@detectXSS` ditulis ulang di Rust | PL2 ke atas, lebih banyak operator | Klaim kompatibel penuh sebelum syarat terpenuhi |
| Routing | Tiga mode, agregasi, transformasi, cache, lihat bagian 14 | Traffic split, kompresi | Scripting dan plugin di jalur request |
| Konfigurasi | KDL, JSON, TOML dari satu model, satu sumber tulis aktif per deployment. CLI, hot reload, LKG. Admin API dan web UI tulis dengan OIDC atau akun lokal, peran, dan approval | Riwayat dan diff visual di UI, usulan perubahan sebagai PR git | UI yang menulis langsung ke proses tanpa compile |
| Deployment | Docker Compose `dev` dan `prod`, Helm chart | Operator Kubernetes, CRD | Multi-tenant SaaS |
| Operasional | Audit log, audit admin, metrik, canary manual | Auto-rollback berbasis guard metrik | |

## 18. Keputusan CRS

Posisi: Arkgate **tidak** menjalankan SecLang saat runtime. `arkgate import-crs` menerjemahkan rule CRS ke IR Arkgate saat compile dan menghasilkan laporan: rule mana yang berhasil, mana yang dilewati, dan alasannya.

Titik awal **[USUL]**:

- Pin ke CRS LTS 4.25.x supaya target tidak bergerak.
- Paranoia level 1, fase request dan fase respons.
- Model anomaly scoring CRS dipetakan ke skor Arkgate, termasuk ambang inbound.

Yang belum didukung di awal dan harus tertulis di laporan importer:

| Fitur CRS atau SecLang | Status awal |
| --- | --- |
| Rule fase respons (keluarga 95x) | Didukung di route yang mengaktifkan inspeksi respons |
| `@detectSQLi` dan `@detectXSS` (libinjection) | Ditulis ulang di Rust, tanpa binding C. Diuji dengan korpus tes libinjection dan dibandingkan dengan hasil Coraza. Sampai lulus, rule yang memakainya dilewati dan dihitung. |
| Aksi `ctl` yang mengubah engine saat runtime | Sebagian, dipetakan ke pengecualian statis |
| Koleksi persisten (`IP`, `SESSION`) dan `initcol` | Tidak didukung, digantikan limiter Arkgate |
| Paranoia level 2 sampai 4 | Tidak didukung di awal |
| Multipart dan XML | Menunggu parser body-nya |
| Plugin CRS | Tidak didukung |
| Pola regex di luar kemampuan engine linear | Ditolak per rule, dilaporkan |

Konsekuensi yang harus diterima terbuka: sampai tokenizer SQLi dan XSS versi Rust lulus korpusnya, sebagian rule paling efektif di CRS tidak ikut. Cutover dari Coraza baru boleh setelah itu lulus.

Syarat sebelum boleh menyebut "kompatibel CRS":

1. Versi CRS dan paranoia level disebut eksplisit. Klaimnya selalu "kompatibel dengan CRS X pada PL Y" beserta fase yang dicakup.
2. Suite regresi resmi CRS untuk versi itu dijalankan di CI, dan angka lulus dipublikasikan per keluarga rule.
3. Semua tes yang gagal atau dilewati terdaftar satu per satu dengan alasan. Tidak ada yang diabaikan diam-diam.
4. Ambang lulus **[ASUMSI: ≥ 95% tes PL1 fase request, 100% untuk rule yang diklaim didukung]** disetujui sebelum hasil keluar, bukan sesudahnya.
5. Hasil diferensial terhadap Coraza dengan rule set yang sama tersedia (bagian 19).

Sebelum kelima syarat terpenuhi, kata yang dipakai adalah "mendukung subset CRS yang terdokumentasi".

## 19. Rencana benchmark melawan Coraza

Prinsip: belum ada klaim lebih cepat. Dokumen ini hanya menetapkan cara mengukurnya.

Lingkungan:

- Generator beban, WAF dan upstream tiruan berjalan terisolasi di satu runner GitHub Actions. Catat spesifikasi, batas resource, durasi efektif dan potensi kontensi.
- Gunakan Coraza lokal dengan versi dan konfigurasi fixture yang dicatat. Paritas produksi tetap menunggu konfirmasi A1, A2 dan A7.
- Batas CPU dan memori identik. Tiap skenario dijalankan beberapa kali, dan sebaran hasil dilaporkan, bukan satu angka terbaik.
- Upstream tiruan menjawab cepat dan konstan, serta mencatat ID tiap request yang ia terima.

Cakupan rule, tiga tingkat, selalu setara di kedua sisi:

| Tingkat | Arkgate | Coraza |
| --- | --- | --- |
| T0 | Tanpa rule, proxy saja | Tanpa rule |
| T1 | Subset CRS hasil importer | CRS versi sama, hanya rule yang juga didukung Arkgate |
| T2 | T1 + custom rule + rate limit | T1 + rule setara dalam SecLang |

Angka T1 hanya membandingkan subset yang sama. Laporan wajib menyebut bahwa Coraza dengan CRS penuh mengerjakan lebih banyak.

Traffic sintetis:

- Campuran GET kecil dan POST JSON 1 KB, 16 KB, 64 KB. Proporsinya **[ASUMSI]** sampai ada data produksi.
- Laju kedatangan konstan (open loop) supaya tidak kena coordinated omission.
- Korpus benign: request sintetis yang dibuat dari contoh OpenAPI, tanpa data pelanggan.
- Korpus terdeteksi: payload dari suite regresi publik CRS. Tidak ada pembuatan exploit baru dan tidak ada pengujian ke sistem live.

Yang diukur:

| Metrik | Cara |
| --- | --- |
| Tambahan latensi p50, p95, p99 | Selisih terhadap jalur langsung ke upstream tiruan pada laju yang sama |
| Throughput | Laju tertinggi dengan p99 di bawah ambang dan error nol |
| CPU dan RAM | Diambil dari cgroup selama pengujian, termasuk puncak |
| Waktu block | Dari request pertama yang melampaui limit sampai respons 429 pertama |
| Propagasi antar-replica | Burst ke replica A, probe ke replica B, catat waktu sampai B menolak |
| False positive | Persentase korpus benign yang diblokir, per rule |
| False negative relatif | Payload korpus terdeteksi yang diblokir Coraza tapi lolos di Arkgate, dan sebaliknya |
| Bukti non-forwarding | Tiap request punya ID unik. Irisan antara himpunan ID yang diblokir dan ID yang tercatat di upstream harus kosong. |
| Reload | Latensi dan error selama hot reload di bawah beban |
| Koneksi bersamaan | Jumlah koneksi dinaikkan bertahap, catat memori per koneksi dan titik mulai menolak |
| Stabilitas singkat | Beban tetap berdurasi terbatas di CI, catat durasi, tren memori, file descriptor dan latensi |
| Beban berlebih | Laju di atas kapasitas, catat perilaku penolakan dan waktu pulih |
| Skala horizontal | Ulangi dengan 1, 2, dan 4 replica, catat apakah throughput naik mendekati linear |

Keluaran: laporan dengan angka mentah, konfigurasi, versi, dan skrip untuk mengulang.

## 20. Testing dan CI

Semua hermetik: tanpa jaringan keluar, tanpa secret, tanpa sistem live.

| Lapisan | Isi | Di GitHub CI |
| --- | --- | --- |
| Statik | `cargo fmt`, `clippy` dengan deny warnings, `cargo deny` (lisensi dan advisory), larangan `unsafe` di engine | Ya, tiap PR |
| Unit dan property | Normalisasi, evaluator, GCRA, validator skema. Property test untuk idempotensi normalisasi | Ya |
| Golden policy | Korpus KDL valid dan tidak valid dengan output compiler dan pesan error yang diharapkan | Ya |
| Tes tertanam policy | Node `test` di contoh policy | Ya |
| Integrasi in-process | Proxy + upstream tiruan di loopback. Memuat bukti non-forwarding dan tes redaksi log | Ya |
| Kesetaraan format | Tiap contoh konfigurasi di-round-trip KDL, JSON, TOML dan harus menghasilkan IR dengan hash sama | Ya |
| End-to-end Compose | Profil `dev` dinyalakan di runner: reload dari file, tulis lewat admin API, distribusi snapshot ke dua replica, rate limit lintas replica | Ya |
| Admin plane | Autentikasi, peran, approval, dan audit admin. Permintaan tanpa kredensial harus ditolak di semua endpoint | Ya |
| Manifest | Lint Helm chart dan validasi skema manifest hasil render | Ya |
| Diferensial parser | Fixture request ambigu, hasil yang diharapkan: ditolak | Ya |
| Regresi CRS | Suite resmi terhadap subset hasil importer | Ya, laporan sebagai artifact |
| Fuzz | Parser policy, normalisasi, parser body. Singkat di PR, panjang terjadwal | Ya |
| Benchmark relatif | Mikro-benchmark engine untuk menangkap regresi | Ya, tanpa ambang absolut |
| Benchmark terbatas dengan Coraza lokal | Bagian 19 | Ya, GitHub Actions |

## 21. Metode kerja dan proses engineering

**Diputuskan:** tiga artefak, tidak lebih. icm-architect sudah dipelajari: itu metode menata folder untuk alur kerja agent, bukan pengganti dokumen desain, jadi tidak dipakai di repo ini.

1. `DESIGN.md` (dokumen ini): gambaran utuh, berubah jarang.
2. `docs/adr/NNNN-judul.md`: satu halaman per keputusan yang mahal dibalik. ADR awal: mode deployment, engine terpisah dari proxy, satu model konfigurasi dengan tiga format, peran `proxy` dan `admin`, model CRS, state lintas replica, kebijakan gagal.
3. `BUILD.md`: milestone dengan acceptance criteria yang masing-masing menunjuk ke tes CI. Milestone selesai kalau CI hijau.

Aturan anti-looping: perubahan desain setelah dokumen ini disetujui hanya lewat ADR baru.

Proses engineering:

| Hal | Aturan |
| --- | --- |
| Branching | Trunk-based. `main` selalu bisa dirilis dan dilindungi. Kerja di branch pendek: `feat/`, `fix/`, `docs/`, `chore/`, `release/`. |
| Pull request | Semua perubahan ke `main` lewat PR dengan CI hijau, termasuk dokumen desain pertama. Squash merge, satu PR satu perubahan logis. |
| Commit | Conventional Commits, bahasa Inggris. |
| Versi | Semantic Versioning 2.0.0, dimulai saat kode pertama dirilis. Selama `0.y.z`, perubahan yang memutus kompatibilitas menaikkan `y`. Skema konfigurasi punya nomor versinya sendiri. Dokumen tidak diberi nomor versi, riwayatnya ada di git. |
| Rilis | Tag `vX.Y.Z` memicu CI yang membangun binary, image container, checksum, dan SBOM. `CHANGELOG.md` mengikuti format Keep a Changelog. |
| Dependensi | `Cargo.lock` di-commit, MSRV dinyatakan dan diuji di CI, `cargo deny` di tiap PR. |
| Tulisan | Tanpa em-dash. Tanpa tanda tangan atau atribusi alat bantu di commit, PR, komentar, dan isi file. |
| Keamanan | `SECURITY.md` dengan jalur pelaporan privat. Perbaikan keamanan dirilis sebagai patch. |

Dokumen repo yang disiapkan di M0: `README.md` (apa itu Arkgate, status proyek yang jujur, mode deployment, quick start dengan Docker Compose, contoh konfigurasi, tautan ke desain, batasan yang diketahui, cara berkontribusi), `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md`, template issue dan PR. README tidak memuat klaim performa atau kompatibilitas sebelum ada laporan yang bisa ditautkan.

## 22. Asumsi dan cara validasi

| # | Asumsi | Cara validasi |
| --- | --- | --- |
| A1 | Arkgate dan Coraza berjalan sebagai workload di GKE di belakang LB | Cek manifest deployment Coraza sekarang |
| A2 | Bentuk deployment Coraza (proxy mandiri, plugin, atau filter) | Sama dengan A1. Menentukan konfigurasi pembanding benchmark. |
| A3 | Cloudflare bisa mengaktifkan Authenticated Origin Pulls ke origin | Cek paket dan konfigurasi zona |
| A4 | Puncak traffic dan proporsi method serta ukuran body | Ambil dari metrik ingress 30 hari, di luar periode insiden |
| A5 | Anggaran tambahan latensi: p99 ≤ 2 ms untuk rule header, ≤ 5 ms dengan body JSON 16 KB | Tetapkan dari SLO layanan paling ketat, lalu ukur di benchmark |
| A6 | Interval sync 200 ms dan propagasi p99 < 1 detik | Ukur di benchmark dengan store yang dipilih |
| A7 | Coraza produksi setara CRS LTS 4.25.x pada PL1 tanpa rule kustom yang berarti | Ekspor konfigurasi Coraza: versi CRS, paranoia level, pengecualian, rule kustom. Wajib sebelum M5. |
| A8 | Store bersama yang tersedia (misalnya layanan kompatibel Redis yang dikelola) | Konfirmasi dengan tim platform |
| A9 | Ambang lulus regresi CRS 95% | Disetujui sebelum M4 dimulai |
| A10 | Target cluster awal satu juta request per detik dan satu juta koneksi terbuka, dicapai lewat skala horizontal | Bandingkan dengan puncak nyata dari metrik ingress, lalu koreksi angka target sebelum M4. Kapasitas per replica dari benchmark menentukan jumlah replica. |

A7 paling penting. Sampai tervalidasi, "paritas dengan Coraza" berarti paritas terhadap asumsi ini, bukan terhadap produksi.

## 23. Risiko terbesar

| # | Risiko | Dampak | Mitigasi |
| --- | --- | --- | --- |
| R1 | Cakupan deteksi turun dibanding Coraza + CRS | Serangan yang dulu diblokir jadi lolos | Shadow di depan Coraza, diferensial keputusan, cutover bersyarat, celah libinjection ditutup sebelum Coraza dilepas |
| R2 | Diferensial parser atau bug smuggling di Pingora | Bypass total | Mode HTTP ketat, fixture diferensial, pin versi, pantau advisory |
| R3 | Bus factor dan beban pemeliharaan | WAF produksi tanpa pemelihara | Scope MVP ketat, runbook rollback ke Coraza tetap hidup, dokumentasi lewat ADR |
| R4 | False positive saat enforce | Transaksi sah gagal | Shadow wajib, tes tertanam, canary, rollback satu perintah, pengecualian ber-expiry |
| R5 | Arkgate sendiri jadi permukaan serangan | DoS lewat body besar, regex, atau ledakan key | Batas di semua parser, regex linear, eviksi counter, fuzzing, engine tanpa `unsafe` |
| R6 | Scope MVP sekarang memuat tiga mode, tiga format, UI tulis, JWT, inspeksi respons, agregasi, transformasi, dan cache | MVP jauh lebih lama, paritas dengan Coraza tertunda | Urutan milestone menaruh jalur ganti Coraza (M1 sampai M5) lebih dulu, admin, UI, dan fitur gateway di milestone tersendiri sesudahnya, fitur di luar daftar bagian 14 butuh ADR |
| R10 | Cache atau agregasi membuka jalan melewati WAF | Respons terlarang tersaji dari cache, atau sub-request membawa input yang belum diperiksa | WAF selalu sebelum cache dan fan-out, aturan key cache di 14.4, tes khusus cache poisoning dan cache deception dengan fixture lokal |
| R8 | Admin plane diambil alih | Penyerang mematikan WAF atau memasang pengecualian | Listener terpisah, autentikasi wajib, approval dua orang untuk enforce, audit admin, snapshot bertanda tangan, NetworkPolicy |
| R9 | Target skala tidak tercapai atau proses mati saat beban berlebih | Arkgate jadi titik gagal tunggal untuk semua traffic | Aturan desain skala di bagian 16, anggaran memori eksplisit, uji soak dan beban berlebih sebagai syarat cutover, Coraza tetap siap sebagai rollback |
| R7 | Pingora pra-1.0 berubah | Biaya upgrade berulang | Adapter tipis, engine bebas dari Pingora |

## 24. Milestone dan acceptance criteria

| Milestone | Isi | Selesai kalau |
| --- | --- | --- |
| M0 Desain dan repo | Dokumen ini disetujui, ADR awal, README dan dokumen repo, kerangka CI, perlindungan branch | Dokumen repo di bagian 21 ada. CI statik hijau. Asumsi A1 dan A2 tervalidasi. |
| M1 Engine dan policy | `arkgate-engine`, `arkgate-config`, `arkgate-policy`, CLI `check`, `test`, `explain`. Belum ada jaringan. | Tiga contoh di bagian 11 lolos compile dan tes tertanamnya dalam KDL, JSON, dan TOML dengan hash IR yang sama. Korpus golden lulus. Konfigurasi tidak valid ditolak dengan pesan yang menunjuk lokasi. Fuzz parser berjalan tanpa crash. |
| M2 Proxy | Adapter Pingora, tiga mode listener, trust dan identitas, lima jenis keputusan, audit log, metrik, hot reload, LKG, Compose `dev` | Tes integrasi membuktikan irisan request diblokir dan request di upstream kosong. Header identitas palsu dari peer tidak terpercaya diabaikan. Tes redaksi lulus. Reload di bawah beban tanpa error. Boot dengan snapshot rusak jatuh ke LKG. |
| M3 Rate limit, body, identitas | GCRA lokal dan global, cache verdict, inspeksi JSON dan form, validator skema, geo dan ASN, verifikasi JWT | Deteksi burst lokal < 1 detik di tes. Limiter tetap jalan saat store dimatikan. Body lewat batas dan gagal parse mengikuti policy. Semua batas parser punya tes. |
| M4 CRS dan benchmark | Importer subset, inspeksi respons, tokenizer SQLi dan XSS di Rust, harness regresi, benchmark terbatas di GitHub CI, Compose `prod` dan Helm chart untuk peran `proxy` | Laporan importer terbit. Angka regresi CRS per keluarga rule terbit. Laporan benchmark T0 sampai T2 terbit dengan data mentah, termasuk throughput teramati per replica, uji koneksi bersamaan, sampel stabilitas terbatas di CI, beban berlebih, dan skala horizontal. Hasil CI tidak menentukan kapasitas produksi. Tidak ada klaim performa di README tanpa tautan ke laporan itu. |
| M5 Shadow dan cutover | Shadow di depan Coraza, canary, runbook rollback, deteksi adaptif dasar | Diferensial keputusan dengan Coraza ditinjau selama periode yang disepakati. False positive di bawah ambang yang disepakati. Latihan rollback ke Coraza berhasil. Uji kegagalan di bawah beban sesuai matriks bagian 15. Baru setelah itu Coraza dilepas dari jalur. |
| M5a Admin dan UI | Peran `admin`, admin API, autentikasi dan peran, approval, audit admin, `SnapshotStore`, web UI tulis, peran `admin` di Compose `prod` dan Helm chart | Tes end-to-end Compose lulus: perubahan lewat UI sampai ke dua replica. Semua endpoint admin menolak permintaan tanpa kredensial. Enforce tanpa approver kedua ditolak. Snapshot bertanda tangan salah ditolak `proxy`. `proxy` tetap melayani saat `admin` dimatikan. Lint chart lulus. |
| M5b Gateway | Agregasi, transformasi, cache, rewrite, CORS | Tes end-to-end Compose untuk tiap fitur. Request yang diblokir tidak pernah menyentuh cache atau memicu fan-out. Tes cache poisoning dan cache deception lulus. Batas ukuran dan jumlah backend ditegakkan. |
| M6 Lanjutan | Skor gabungan, AI async dalam shadow, traffic split | Ditetapkan ulang setelah M5 berdasarkan data. |

## 25. Catatan keputusan

Diputuskan pada review pertama, 2026-12-15.

| # | Topik | Keputusan |
| --- | --- | --- |
| 1 | Scope routing | Dinamis. Tiga mode per listener: `waf`, `waf+gateway`, `gateway`. Posisi bebas terhadap CDN dan gateway lain. |
| 2 | Cutover dari Coraza | Hanya setelah paritas terbukti, termasuk celah libinjection ditutup dan latihan rollback berhasil. |
| 3 | State lintas replica | Lokal lebih dulu dengan sync async ke store kompatibel Redis. |
| 4 | Konfigurasi | KDL, JSON, TOML, dan web UI tulis sejak MVP, dari satu model dan satu compiler. |
| 5 | Deployment | Harus bisa di-scale dan jalan di Kubernetes. Docker Compose untuk `dev` dan `prod`. |
| 6 | Testing | Hermetik di GitHub CI, termasuk loopback dan Compose. Benchmark terbatas di GitHub Actions. |
| 7 | Metode | `DESIGN.md` + ADR + `BUILD.md`. |
| 8 | Proses | Branching dan PR yang proper, Semantic Versioning, tanpa em-dash, tanpa atribusi alat bantu, push ke `main` hanya setelah disetujui. |
| 10 | Skala | Target jutaan request bersamaan pada level produksi, dicapai lewat skala horizontal dan dibuktikan dengan uji di bagian 16 dan 19. Tidak ada klaim sebelum hasil ada. |
| 9 | Target paritas | Konfigurasi Coraza produksi belum tersedia. Sementara memakai asumsi CRS LTS 4.25.x pada PL1 (A7), dikoreksi begitu konfigurasi asli ada. |

Diputuskan pada review kedua, 2026-12-15.

| # | Topik | Keputusan |
| --- | --- | --- |
| 11 | Definisi skala | Ambil pola terbaik dari NGINX, Envoy, Kong, KrakenD, dan Cloudflare lalu tambah (bagian 16). Tiga ukuran diuji terpisah. |
| 12 | Fitur MVP | Verifikasi JWT, agregasi dan transformasi, inspeksi respons, dan cache masuk MVP. |
| 13 | Urutan | Jalur ganti Coraza lebih dulu, lalu admin dan UI, lalu fitur gateway. |
| 14 | Autentikasi admin | OIDC ditambah akun lokal. |
| 15 | SQLi dan XSS | Tokenizer ditulis ulang di Rust, tanpa binding C. |
| 16 | Sumber tulis | Satu sumber aktif per deployment: file atau admin API. |
| 17 | Alur push | PR lalu squash merge, termasuk untuk dokumen ini. |
| 18 | Atribusi | Aturan tanpa atribusi alat bantu berlaku untuk repo ini. |

Masih terbuka: tidak ada keputusan baru yang menghalangi M0. Asumsi di bagian 22 tetap harus divalidasi sebelum milestone yang bergantung padanya.

## Sumber

Diverifikasi 2026-12-15.

- KDL 2.0.0: https://kdl.dev/spec dan https://github.com/kdl-org/kdl/releases
- kdl-rs: https://github.com/kdl-org/kdl-rs
- Pingora, rilis: https://github.com/cloudflare/pingora/releases
- Pingora, fase request: https://github.com/cloudflare/pingora/blob/main/docs/user_guide/phase.md
- Pingora, perbaikan request smuggling: https://blog.cloudflare.com/pingora-oss-smuggling-vulnerabilities
- OWASP CRS, rilis: https://github.com/coreruleset/coreruleset/releases
- CRS 4.25 LTS: https://coreruleset.org/20260321/announcing-crs-v4-25-lts/
- Coraza, rilis: https://github.com/corazawaf/coraza/releases

Rujukan untuk perbandingan skala di bagian 16. Halaman dicek bisa diakses pada 2026-12-15, isinya dirangkum dari pemahaman umum atas dokumen tersebut dan perlu dibaca ulang saat menulis ADR terkait.

- Pingora, latar belakang dan model koneksi: https://blog.cloudflare.com/how-we-built-pingora-the-proxy-that-connects-cloudflare-to-the-internet/
- Cloudflare, penghitungan rate limit: https://blog.cloudflare.com/counting-things-a-lot-of-different-things/
- Cloudflare, eksekusi rule firewall: https://blog.cloudflare.com/building-fast-interpreters-in-rust/
- Envoy, overload manager: https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/operations/overload_manager
- Kong, mode hybrid: https://docs.konghq.com/gateway/latest/production/deployment-topologies/hybrid-mode/
- KrakenD, throttling: https://www.krakend.io/docs/throttling/
- NGINX, limit_req: https://nginx.org/en/docs/http/ngx_http_limit_req_module.html
