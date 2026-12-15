# Arkgate: Smart WAF di atas Pingora

| | |
| --- | --- |
| Status | Draft v0, menunggu review. Belum ada kode. |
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

Rekomendasi: **Desain A, satu binary proxy Pingora dengan engine sebagai library, plus tiga seam yang membuatnya bisa tumbuh ke control plane terpisah tanpa menulis ulang.** Seam itu adalah engine tanpa dependensi proxy, policy sebagai snapshot terkompilasi yang berbentuk file, dan state store di balik trait.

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

Brief awal bilang fokus WAF, routing secukupnya. Pesan terakhir minta semua kemampuan Pingora. Kalau dua-duanya diambil mentah, hasilnya dua gateway berurutan (Arkgate lalu KrakenD) dengan fungsi yang tumpang tindih, dan Arkgate pelan-pelan jadi KrakenD kedua.

**[USUL]** Tarik garisnya begini:

- Masuk: primitif proxy yang memang gratis begitu pakai Pingora. Multi-upstream, load balancing, health check, retry/failover, timeout, connection pool, TLS termination dan mTLS, HTTP/1.1 + HTTP/2 + gRPC + WebSocket passthrough, graceful upgrade.
- Tidak masuk: agregasi dan transformasi respons, penerbitan token, service discovery kompleks, plugin bisnis. Itu tetap kerja KrakenD.
- Ditunda: cache. Cache di depan WAF membuka kelas bug sendiri (cache poisoning, cache deception) dan `pingora-cache` menambah permukaan yang tidak dibutuhkan untuk mengganti Coraza.

Kalau tujuan jangka panjangnya memang mengganti KrakenD juga, itu keputusan produk yang berbeda dan harus ditulis eksplisit. Lihat keputusan 1.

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

JSON, KDL, TOML, dan web UI sekaligus akan menghasilkan drift, empat validator, dan empat tempat bug.

**[USUL]**

- KDL 2.0.0 satu-satunya format yang ditulis manusia. **[FIX]**
- JSON hanya format mesin: IR terkompilasi, output `arkgate explain`, dan payload admin API. Deterministik supaya bisa di-diff.
- TOML ditolak. Tidak menambah kemampuan apa pun di atas KDL.
- Web UI ditunda sampai setelah MVP. Versi pertama read-only (lihat policy aktif, keputusan, metrik). Versi tulis menghasilkan KDL dan melewati jalur compile yang sama, idealnya lewat PR git. Alasannya: admin plane WAF yang bisa menulis adalah target paling bernilai di seluruh sistem. Satu sesi UI yang bocor sama dengan WAF mati.

### 3.5 "Testing static saja" bertabrakan dengan benchmark dan bukti non-forwarding

Bukti bahwa request yang diblokir tidak sampai upstream tidak bisa didapat dari analisis statik. Benchmark di runner GitHub yang dipakai bersama juga terlalu bising untuk angka absolut.

**[USUL]** Gue baca "static" sebagai hermetik: semua tes jalan di GitHub CI tanpa sistem live, tanpa jaringan keluar, tanpa secret. Itu masih mencakup tes integrasi in-process dengan mock upstream di loopback. Benchmark resmi lawan Coraza dijalankan manual di hardware khusus, CI hanya menjaga regresi relatif. Kalau maksudnya benar-benar tanpa proses yang berjalan, beberapa acceptance criteria di bagian 24 tidak bisa dibuktikan dan harus dicoret. Lihat keputusan 5.

### 3.6 Identitas "akun terverifikasi" butuh verifikasi, bukan sekadar baca header

Kalau Arkgate memakai klaim JWT atau header tenant sebagai key rate limit tanpa memverifikasi tanda tangan, penyerang tinggal mengganti nilainya tiap request dan selalu dapat bucket baru.

**[USUL]** Aturan keras: **identitas yang belum diverifikasi hanya boleh memperketat, tidak pernah melonggarkan.** Limit per akun selalu tambahan di atas limit per IP, bukan pengganti. Verifikasi JWT (tanda tangan dan `exp` lewat JWKS, tanpa otorisasi) masuk fase berikutnya. MVP memakai hash kredensial sebagai key tambahan.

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
- API gateway (lihat 3.1).
- Inspeksi respons di MVP.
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

**Rekomendasi: A dengan seam ke C.** B tetap terbuka sebagai adapter kedua di masa depan karena engine tidak bergantung pada Pingora. C tidak dibangun sekarang, tapi tiga hal ini dijaga supaya C tinggal menambah komponen:

1. Engine murni (`RequestView` masuk, `Decision` keluar).
2. Policy aktif adalah snapshot file terkompilasi dengan hash. Control plane nanti hanya distributor snapshot.
3. Counter dan skor di balik trait `StateStore`.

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
| `arkgate-policy` | Parser KDL, validasi, compiler ke IR, importer SecLang | `kdl`, `arkgate-engine` |
| `arkgate-state` | Trait `StateStore`, implementasi lokal dan store bersama | client store |
| `arkgate-proxy` | Adapter Pingora, routing, TLS, audit log, metrik, admin socket | `pingora`, semua crate di atas |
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

Dua file KDL:

- `arkgate.kdl`: konfigurasi proses (listener, TLS, thread, admin socket). Berubah lewat graceful upgrade.
- `policy.kdl` beserta include: route, rule, limit, trust. Bisa hot reload.

```mermaid
stateDiagram-v2
    [*] --> Draft: edit KDL, review di git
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

## 14. Routing dan fitur Pingora

| Fitur | Status |
| --- | --- |
| Route berdasarkan host, path, method, header | MVP |
| Beberapa upstream bernama, termasuk honeypot | MVP |
| Load balancing, health check, retry dan failover saat gagal konek | MVP |
| Timeout per upstream, connection pool | MVP |
| TLS termination, mTLS downstream, TLS ke upstream | MVP |
| HTTP/1.1 dan HTTP/2 | MVP |
| gRPC dan WebSocket | Passthrough di MVP, inspeksi hanya pada header dan handshake |
| Graceful upgrade tanpa putus koneksi | MVP |
| Traffic split berbobot untuk canary upstream | Berikutnya |
| Kompresi respons | Berikutnya |
| Cache | Di luar scope sampai ada kebutuhan yang ditulis |
| Rewrite dan transformasi body | Di luar scope |

Catatan: WebSocket dan stream gRPC setelah handshake tidak diinspeksi. Itu batasan yang harus tertulis di dokumentasi operator.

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

Deployment HA **[ASUMSI: Arkgate berjalan sebagai Deployment di GKE]**:

- Minimal tiga replica, tersebar antar zona, PodDisruptionBudget, readiness baru hijau setelah snapshot policy termuat.
- Policy dikirim sebagai artifact berversi dari git. Arkgate tidak menarik policy dari sumber yang tidak ditandatangani atau tidak di-review.
- Admin API hanya di unix socket atau localhost. Tidak ada listener admin di jaringan pada MVP.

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
| Rule | IP, CIDR, geo, ASN, host, path, method, header, query, body JSON dan form | Multipart, XML, dekompresi | Inspeksi respons, DLP |
| Identitas | Ingress terpercaya, mTLS, XFF berbasis hop | Verifikasi JWT, PROXY protocol | Autentikasi dan otorisasi user |
| Adaptif | Brute force, probing | Skor gabungan, sinyal akses objek | Deteksi yang butuh data kepemilikan |
| AI | Trait dan skema payload saja | Penilaian async dalam shadow | Inline, enforce dari AI |
| CRS | Importer subset request-side, PL1 | PL2, libinjection, lebih banyak operator | Klaim kompatibel penuh sebelum syarat terpenuhi |
| Routing | Lihat bagian 14 | Traffic split, kompresi | Cache, transformasi, agregasi |
| Konfigurasi | KDL, CLI, hot reload, LKG | Web UI read-only, lalu tulis lewat git | TOML, UI yang menulis langsung ke proses |
| Operasional | Audit log, metrik, canary manual | Auto-rollback berbasis guard metrik, control plane | Multi-tenant SaaS |

## 18. Keputusan CRS

Posisi: Arkgate **tidak** menjalankan SecLang saat runtime. `arkgate import-crs` menerjemahkan rule CRS ke IR Arkgate saat compile dan menghasilkan laporan: rule mana yang berhasil, mana yang dilewati, dan alasannya.

Titik awal **[USUL]**:

- Pin ke CRS LTS 4.25.x supaya target tidak bergerak.
- Paranoia level 1, fase request saja.
- Model anomaly scoring CRS dipetakan ke skor Arkgate, termasuk ambang inbound.

Yang belum didukung di awal dan harus tertulis di laporan importer:

| Fitur CRS atau SecLang | Status awal |
| --- | --- |
| Rule fase respons (keluarga 95x) | Tidak didukung |
| `@detectSQLi` dan `@detectXSS` (libinjection) | Tidak didukung di MVP. Rule yang memakainya dilewati dan dihitung. |
| Aksi `ctl` yang mengubah engine saat runtime | Sebagian, dipetakan ke pengecualian statis |
| Koleksi persisten (`IP`, `SESSION`) dan `initcol` | Tidak didukung, digantikan limiter Arkgate |
| Paranoia level 2 sampai 4 | Tidak didukung di awal |
| Multipart dan XML | Menunggu parser body-nya |
| Plugin CRS | Tidak didukung |
| Pola regex di luar kemampuan engine linear | Ditolak per rule, dilaporkan |

Konsekuensi yang harus diterima terbuka: tanpa libinjection, sebagian rule SQLi dan XSS paling efektif di CRS tidak ikut. Artinya **paritas dengan Coraza belum tercapai di MVP**, dan cutover penuh baru boleh setelah milestone yang menutup celah itu.

Syarat sebelum boleh menyebut "kompatibel CRS":

1. Versi CRS dan paranoia level disebut eksplisit. Klaimnya selalu "kompatibel dengan CRS X pada PL Y, fase request".
2. Suite regresi resmi CRS untuk versi itu dijalankan di CI, dan angka lulus dipublikasikan per keluarga rule.
3. Semua tes yang gagal atau dilewati terdaftar satu per satu dengan alasan. Tidak ada yang diabaikan diam-diam.
4. Ambang lulus **[ASUMSI: ≥ 95% tes PL1 fase request, 100% untuk rule yang diklaim didukung]** disetujui sebelum hasil keluar, bukan sesudahnya.
5. Hasil diferensial terhadap Coraza dengan rule set yang sama tersedia (bagian 19).

Sebelum kelima syarat terpenuhi, kata yang dipakai adalah "mendukung subset CRS yang terdokumentasi".

## 19. Rencana benchmark melawan Coraza

Prinsip: belum ada klaim lebih cepat. Dokumen ini hanya menetapkan cara mengukurnya.

Lingkungan:

- Tiga mesin terpisah dengan tipe sama: generator beban, WAF yang diuji, upstream tiruan. **[ASUMSI: 4 vCPU, 8 GB, jaringan satu zona]**
- Coraza dijalankan dalam bentuk deployment yang sama dengan produksi sekarang **[ASUMSI: bentuknya belum diketahui, lihat bagian 22]**, versi 3.8.1 atau versi produksi.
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
| Diferensial parser | Fixture request ambigu, hasil yang diharapkan: ditolak | Ya |
| Regresi CRS | Suite resmi terhadap subset hasil importer | Ya, laporan sebagai artifact |
| Fuzz | Parser policy, normalisasi, parser body. Singkat di PR, panjang terjadwal | Ya |
| Benchmark relatif | Mikro-benchmark engine untuk menangkap regresi | Ya, tanpa ambang absolut |
| Benchmark resmi lawan Coraza | Bagian 19 | Tidak, manual di hardware khusus |

## 21. Metode kerja

Pilihan yang dibandingkan:

| Pilihan | Penilaian |
| --- | --- |
| PRD + ADR | PRD tidak menambah banyak karena brief sudah berfungsi sebagai PRD dan tidak ada stakeholder produk terpisah. ADR-nya berguna. |
| SDD penuh (spec, plan, tasks per fitur) | Paling terstruktur, tapi paling banyak siklus dokumen. Bertentangan dengan target sedikit looping. |
| `BUILD.md` saja | Paling ringan, tapi keputusan yang mahal dibalik (format policy, model CRS, kebijakan gagal) akan hilang alasannya. |
| icm-architect | Gue tidak menemukan definisinya di arkspace, jadi belum bisa dinilai. Kalau ini metode yang lu pakai di tempat lain, tunjukkan referensinya dan gue bandingkan ulang. |

**Rekomendasi: tiga artefak, tidak lebih.**

1. `DESIGN.md` (dokumen ini): gambaran utuh, berubah jarang.
2. `docs/adr/NNNN-judul.md`: satu halaman per keputusan yang mahal dibalik. Perkiraan awal enam ADR: scope routing, engine terpisah dari proxy, skema KDL, model CRS, state lintas replica, kebijakan gagal.
3. `BUILD.md`: milestone dengan acceptance criteria yang masing-masing menunjuk ke tes CI. Milestone selesai kalau CI hijau, bukan kalau terasa selesai.

Aturan anti-looping: satu putaran review untuk dokumen ini, keputusan di bagian 25 dijawab sekali, lalu perubahan desain berikutnya hanya lewat ADR baru.

## 22. Asumsi dan cara validasi

| # | Asumsi | Cara validasi |
| --- | --- | --- |
| A1 | Arkgate dan Coraza berjalan sebagai workload di GKE di belakang LB | Cek manifest deployment Coraza sekarang |
| A2 | Bentuk deployment Coraza (proxy mandiri, plugin, atau filter) | Sama dengan A1. Menentukan konfigurasi pembanding benchmark. |
| A3 | Cloudflare bisa mengaktifkan Authenticated Origin Pulls ke origin | Cek paket dan konfigurasi zona |
| A4 | Puncak traffic dan proporsi method serta ukuran body | Ambil dari metrik ingress 30 hari, di luar periode insiden |
| A5 | Anggaran tambahan latensi: p99 ≤ 2 ms untuk rule header, ≤ 5 ms dengan body JSON 16 KB | Tetapkan dari SLO layanan paling ketat, lalu ukur di benchmark |
| A6 | Interval sync 200 ms dan propagasi p99 < 1 detik | Ukur di benchmark dengan store yang dipilih |
| A7 | Rule Coraza yang aktif hari ini: versi CRS, paranoia level, pengecualian, rule kustom | Ekspor konfigurasi Coraza. Ini menentukan target paritas yang sebenarnya. |
| A8 | Store bersama yang tersedia (misalnya layanan kompatibel Redis yang dikelola) | Konfirmasi dengan tim platform |
| A9 | Ambang lulus regresi CRS 95% | Disetujui sebelum M4 dimulai |

A7 paling penting. Tanpa itu, "menggantikan Coraza" tidak punya definisi yang bisa diuji.

## 23. Risiko terbesar

| # | Risiko | Dampak | Mitigasi |
| --- | --- | --- | --- |
| R1 | Cakupan deteksi turun dibanding Coraza + CRS | Serangan yang dulu diblokir jadi lolos | Shadow di depan Coraza, diferensial keputusan, cutover bersyarat, celah libinjection ditutup sebelum Coraza dilepas |
| R2 | Diferensial parser atau bug smuggling di Pingora | Bypass total | Mode HTTP ketat, fixture diferensial, pin versi, pantau advisory |
| R3 | Bus factor dan beban pemeliharaan | WAF produksi tanpa pemelihara | Scope MVP ketat, runbook rollback ke Coraza tetap hidup, dokumentasi lewat ADR |
| R4 | False positive saat enforce | Transaksi sah gagal | Shadow wajib, tes tertanam, canary, rollback satu perintah, pengecualian ber-expiry |
| R5 | Arkgate sendiri jadi permukaan serangan | DoS lewat body besar, regex, atau ledakan key | Batas di semua parser, regex linear, eviksi counter, fuzzing, engine tanpa `unsafe` |
| R6 | Scope melebar ke arah API gateway dan UI | MVP tidak pernah selesai | Matriks bagian 17 dan ADR scope |
| R7 | Pingora pra-1.0 berubah | Biaya upgrade berulang | Adapter tipis, engine bebas dari Pingora |

## 24. Milestone dan acceptance criteria

| Milestone | Isi | Selesai kalau |
| --- | --- | --- |
| M0 Desain | Dokumen ini disetujui, ADR awal ditulis, kerangka CI | Lima keputusan di bagian 25 terjawab. Asumsi A1, A2, A7 tervalidasi. |
| M1 Engine dan policy | `arkgate-engine`, `arkgate-policy`, CLI `check`, `test`, `explain`. Belum ada jaringan. | Tiga contoh KDL di bagian 11 lolos compile dan tes tertanamnya. Korpus golden lulus. Policy tidak valid ditolak dengan pesan yang menunjuk baris. Fuzz parser berjalan tanpa crash. |
| M2 Proxy | Adapter Pingora, trust dan identitas, lima jenis keputusan, audit log, metrik, hot reload, LKG | Tes integrasi membuktikan irisan request diblokir dan request di upstream kosong. Header identitas palsu dari peer tidak terpercaya diabaikan. Tes redaksi lulus. Reload di bawah beban tanpa error. Boot dengan snapshot rusak jatuh ke LKG. |
| M3 Rate limit dan body | GCRA lokal dan global, inspeksi JSON dan form, validator skema, geo dan ASN | Deteksi burst lokal < 1 detik di tes. Limiter tetap jalan saat store dimatikan. Body lewat batas dan gagal parse mengikuti policy. Semua batas parser punya tes. |
| M4 CRS dan benchmark | Importer subset, harness regresi, benchmark resmi | Laporan importer terbit. Angka regresi CRS per keluarga rule terbit. Laporan benchmark T0 sampai T2 terbit dengan data mentah. Tidak ada klaim performa di README tanpa tautan ke laporan itu. |
| M5 Shadow dan cutover | Shadow di depan Coraza, canary, runbook rollback, deteksi adaptif dasar | Diferensial keputusan dengan Coraza ditinjau selama periode yang disepakati. False positive di bawah ambang yang disepakati. Latihan rollback ke Coraza berhasil. Baru setelah itu Coraza dilepas dari jalur. |
| M6 Lanjutan | libinjection atau penggantinya, verifikasi JWT, skor gabungan, AI async dalam shadow, UI read-only | Ditetapkan ulang setelah M5 berdasarkan data. |

## 25. Keputusan yang perlu diambil

Maksimal lima, masing-masing dengan rekomendasi.

1. **Scope routing.** Arkgate tetap di depan KrakenD sebagai proxy keamanan dengan primitif routing Pingora (rekomendasi), atau diarahkan untuk suatu saat menggantikan KrakenD. Pilihan kedua mengubah matriks bagian 17 dan menambah beberapa bulan.
2. **Syarat cutover dari Coraza.** Setuju bahwa Coraza baru dilepas setelah M5, termasuk celah libinjection ditutup dan target paritas diambil dari konfigurasi Coraza hari ini (rekomendasi), atau cutover lebih awal dengan menerima cakupan yang lebih sempit.
3. **State lintas replica.** Lokal lebih dulu dengan sync async ke store kompatibel Redis yang opsional (rekomendasi), atau lokal saja di MVP dengan limit dibagi jumlah replica. Pilihan kedua lebih sederhana tapi tidak punya limit global yang akurat.
4. **Jalur konfigurasi.** KDL satu-satunya format tulis, JSON hanya untuk mesin, TOML ditolak, web UI ditunda dan mulai dari read-only (rekomendasi). Kalau UI tulis wajib ada sejak awal, itu menambah milestone sendiri beserta autentikasi dan audit admin.
5. **Metode dan arti "testing static".** `DESIGN.md` + ADR + `BUILD.md`, dengan "static" dibaca sebagai hermetik di GitHub CI termasuk tes integrasi loopback, dan benchmark resmi dijalankan manual (rekomendasi). Kalau yang dimaksud analisis statik murni, bukti non-forwarding dan benchmark harus dipindah ke luar definisi selesai.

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
