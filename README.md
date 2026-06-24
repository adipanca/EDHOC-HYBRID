# EDHOC Hybrid Benchmark

Proyek ini adalah harness benchmark handshake EDHOC-style berbasis C untuk membandingkan varian klasik, post-quantum, dan hybrid, lengkap dengan pengukuran waktu proses, waktu jaringan, overhead, ukuran paket, estimasi energi, serta analisis jaringan lossy dan interoperabilitas dengan implementasi EDHOC nyata.

## 1. Arsitektur Software dan Struktur Direktori

### Arsitektur Software

Komponen utama:

1. Layer protokol handshake
- Implementasi 6 varian handshake ada di `src/proto.c`.
- Keystore setup dan pertukaran public material antar peer juga dikelola di sini.

2. Layer kriptografi terinstrumentasi
- Wrapper operasi kripto ada di `src/crypto.c`.
- Mapping algoritma:
  - libsodium: X25519, Ed25519, SHA-256, HKDF
  - PQClean: ML-KEM-768, ML-DSA-44
  - mbedTLS: AES-128-GCM
- Seluruh operasi direkam ke accumulator untuk statistik benchmark.

3. Layer transport jaringan
- Transport P2P TCP framed message (length-prefixed) ada di `src/net.c`.
- Pemisahan waktu tx/rx (`txrx_us`) dari waktu komputasi (`processing_us`).

4. Layer benchmark dan ekspor hasil
- Agregasi metric handshake, per operasi, dan writer CSV ada di `src/bench.c`.
- Hasil ditulis ke folder `results/`.

5. Driver executable
- Inisiator: `src/p2p_initiator.c`
- Responder: `src/p2p_responder.c`

6. Automation script
- `scripts/measure_network.sh`: sweep delay/loss dengan `tc netem`.
- `scripts/measure_interop.sh`: uji interoperabilitas dengan `uoscore-uedhoc`.
- `scripts/analyze_results.py`: analisis CSV dan ringkasan hasil.

### Struktur Direktori

Struktur penting yang dipakai:

```text
edhoc-hybrid/
├── Makefile
├── include/
│   └── edhoc_bench.h
├── src/
│   ├── bench.c
│   ├── crypto.c
│   ├── net.c
│   ├── p2p_initiator.c
│   ├── p2p_responder.c
│   └── proto.c
├── scripts/
│   ├── measure_network.sh
│   ├── measure_interop.sh
│   └── analyze_results.py
├── results/
└── third_party/
    ├── libsodium/
    ├── mbedtls/
    ├── PQClean/
    └── uoscore-uedhoc/
```

## 2. Algorithm yang Digunakan

Varian handshake:

1. Type0_classic
- Ephemeral X25519 + autentikasi Ed25519 signature.

2. Type3_classic
- Ephemeral X25519 + static X25519 DH authentication.

3. Paper22
- Ephemeral ML-KEM-768 + autentikasi ML-DSA-44 + certificate verification model.

4. Paper211
- KEM-based authentication (ML-KEM-768 static + ephemeral), 5-message flow.

5. Paper212
- Optimized KEM-based authentication (ML-KEM-768), 4-message flow.

6. Hybrid
- Ephemeral gabungan X25519 + ML-KEM-768 + static X25519 auth.

Primitive kriptografi:

- X25519
- Ed25519
- ML-KEM-768
- ML-DSA-44
- SHA-256
- HKDF-SHA256
- AES-128-GCM

## 3. Instalasi Dependency

### Dependency sistem (Ubuntu/Debian)

```bash
sudo apt update
sudo apt install -y \
  build-essential make gcc g++ git \
  autoconf automake libtool pkg-config \
  python3 iproute2 sudo bc
```

Keterangan singkat:
- `autoconf automake libtool`: dibutuhkan saat build libsodium dari source.
- `iproute2`: menyediakan `tc` untuk emulasi jaringan lossy.
- `python3`: menjalankan script analisis.

## 4. Third Party yang Digunakan

Hanya third-party yang benar-benar dipakai oleh proyek ini:

1. libsodium
- Dipakai untuk: X25519, Ed25519, SHA-256, HKDF.

2. mbedTLS (libmbedcrypto)
- Dipakai untuk: AES-128-GCM.

3. PQClean
- Dipakai untuk: ML-KEM-768 dan ML-DSA-44 (clean reference implementation).

4. uoscore-uedhoc
- Dipakai untuk: pengujian interoperabilitas EDHOC nyata pada script `scripts/measure_interop.sh`.

Catatan penting tentang uoscore-uedhoc:
- uoscore-uedhoc tidak menjadi dependency runtime untuk binary utama benchmark P2P (`build/p2p_initiator` dan `build/p2p_responder`).
- Alur P2P utama di proyek ini memakai implementasi internal pada `src/proto.c`, `src/net.c`, `src/crypto.c`, lalu link ke libsodium + mbedTLS + PQClean (sesuai Makefile).
- uoscore-uedhoc hanya dipakai saat mode interoperabilitas melalui script `scripts/measure_interop.sh`, yaitu untuk menjalankan implementasi EDHOC referensi (RFC 9528) sebagai pembanding/validasi kompatibilitas.
- Jadi saat menjalankan benchmark P2P biasa (initiator/responder internal), uoscore-uedhoc tidak digunakan.

Catatan:
- Library/contoh lain yang hanya menjadi base sample dan tidak digunakan langsung oleh harness ini tidak dimasukkan.

## 5. Cara Clone dan Install

```bash
git clone --recurse-submodules <URL_REPO_ANDA> edhoc-hybrid
cd edhoc-hybrid

# pastikan submodule third-party sinkron
git submodule update --init --recursive

# build semua binary utama
make
```

Output binary:
- `build/p2p_responder`
- `build/p2p_initiator`

## 6. Cara Run

### A. Run benchmark handshake utama (lokal)

Terminal 1:

```bash
./build/p2p_responder 19501
```

Terminal 2:

```bash
./build/p2p_initiator 127.0.0.1 19501 30 5
```

Parameter initiator:
- arg3 = jumlah iterasi benchmark (default: 100)
- arg4 = warmup iteration (default: 5)

CSV hasil akan muncul di `results/`.

### B. Ukur performa pada jaringan lossy

```bash
sudo ITERS=15 WARMUP=2 ./scripts/measure_network.sh
```

Output:
- `results/benchmark_lossy_network.csv`

### C. Uji interoperabilitas dengan implementasi EDHOC nyata

```bash
sudo RUNS=20 RUN_TIMEOUT=4 ./scripts/measure_interop.sh
```

Output:
- `results/benchmark_interop_edhoc.csv`

### D. Generate analisis hasil pengukuran

```bash
python3 scripts/analyze_results.py
```

Output:
- `results/benchmark_mtu_fragmentation.csv`
- `results/analysis_summary.md`

---

## Ringkas Alur Cepat

```bash
# 1) build
make

# 2) benchmark utama (2 terminal)
./build/p2p_responder 19501
./build/p2p_initiator 127.0.0.1 19501 30 5

# 3) skenario lossy + interop
sudo ./scripts/measure_network.sh
sudo ./scripts/measure_interop.sh

# 4) analisis
python3 scripts/analyze_results.py
```
