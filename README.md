# Agentic Threat & Anomaly Simulator untuk API

[![CI](https://github.com/nazaa-arch/agentic-api-threat-simulator/actions/workflows/ci.yml/badge.svg)](https://github.com/nazaa-arch/agentic-api-threat-simulator/actions/workflows/ci.yml) ![Update](https://img.shields.io/badge/label-update%20%7C%202026--12--19-2ea44f) ![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

Zero-dependency Python security simulator untuk menguji ketahanan endpoint API dan autentikasi aplikasi terhadap pola serangan otonom terkoordinasi (selaras dengan mitigasi ancaman agentic AI **Komdigi & BSSN** serta **OWASP API Security Top 10**).

## Tujuan

Membantu tim keamanan dan pengembang backend menguji apakah rate-limiter, kontrol otorisasi objek (BOLA/IDOR), validasi paginasi, dan filter payload prompt-injection mampu menahan serangan otomatis sebelum rilis ke produksi.

> **Keamanan & Etika**: Secara bawaan simulator hanya mengizinkan target `localhost` / `127.0.0.1` dan menolak host eksternal kecuali flag `--allow-external` diberikan secara eksplisit untuk aset yang diizinkan.

## Fitur Utama

- **Coordinated Auth Burst**: Menguji rate limiting (`HTTP 429`) saat agen merotasi header `X-Forwarded-For`.
- **Autonomous BOLA / IDOR Enumeration**: Menguji proteksi kepemilikan objek pada endpoint `/api/orders/{id}`.
- **Agentic Prompt & Tool-Abuse Probe**: Menguji penolakan payload injeksi prompt / eskalasi tool pada endpoint AI.
- **Unbounded Pagination Wave**: Menguji batas `limit` paginasi untuk mencegah konsumsi sumber daya berlebih.
- **Built-in Sandbox Lab**: Server target lokal dengan profil `hardened` dan `vulnerable` untuk latihan dan uji CI.

## Instalasi

```bash
git clone https://github.com/nazaa-arch/agentic-api-threat-simulator.git
cd agentic-api-threat-simulator
python --version  # Python 3.10+ (hanya Python stdlib)
```

## Contoh Penggunaan

```bash
# 1. Jalankan lab sandbox lokal (profil hardened vs vulnerable)
python -m threat_sim.cli lab --profile hardened
python -m threat_sim.cli lab --profile vulnerable --format json

# 2. Uji API staging lokal Anda
python -m threat_sim.cli simulate http://127.0.0.1:8000 --concurrency 4

# 3. Lihat daftar skenario simulasi
python -m threat_sim.cli list-scenarios
```

## Pengujian

```bash
python -m unittest discover -s tests -v
```

## Lisensi

[MIT](LICENSE)
