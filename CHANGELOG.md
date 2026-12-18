# Changelog

Все значимые изменения проекта CryptoCore.

Формат — [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/),
версионирование — [SemVer](https://semver.org/).

## [1.0.0] — 2024-12-11

### Добавлено
- **Sprint 7:** PBKDF2-HMAC-SHA256 (`derive`), иерархия ключей (`derive_key`).
- **Sprint 7:** `--password-file`, `--password-env` для `derive`.
- **Sprint 6:** AES-GCM (AEAD) с GF(2¹²⁸), GHASH, AAD, тег аутентификации.
- **Sprint 6:** `--aad` в CLI, формат `<nonce||ct||tag>`.
- **Sprint 6:** Encrypt-then-MAC (CTR + HMAC-SHA256) в `src/aead/`.
- **Sprint 5:** HMAC-SHA256 (RFC 2104), `--hmac`, `--verify`.
- **Sprint 5:** идемпотентный `HMACStream.digest()`.
- **Sprint 4:** SHA-256 с нуля (FIPS 180-4), SHA3-256, команда `dgst`.
- **Sprint 3:** CSPRNG (`os.urandom`), NIST STS результаты.
- **Sprint 2:** CBC, CFB, OFB, CTR, авто-генерация IV.
- **Sprint 1:** ECB + PKCS#7.

### Изменено
- Версия синхронизирована: `setup.py` и `pyproject.toml` → `1.0.0`.
- README дополнен разделами GCM, KDF, примерами.
- Тесты реструктурированы: `tests/unit/`, `tests/integration/`, `tests/vectors/`.

### Исправлено
- `HMACStream.digest()` теперь идемпотентен (баг V5).
- Удалены тестовые артефакты (`data.hmac`, `test*.txt`) из репозитория.

---

## [0.6.0] — 2024-11 (Sprint 6)

### Добавлено
- AES-GCM: `src/modes/gcm.py`.
- `--aad` в CLI.
- NIST SP 800-38D test vectors.
- 9 GCM-тестов (tamper, wrong AAD, nonce uniqueness).
- Encrypt-then-MAC (`src/aead/encrypt_then_mac.py`).

---

## [0.5.0] — 2024-11 (Sprint 5)

### Добавлено
- HMAC-SHA256 (RFC 2104) в `src/mac/hmac.py`.
- `HMACStream` (потоковый HMAC).
- `--hmac`, `--verify` для `dgst`.
- RFC 4231 test vectors.

### Исправлено
- `HMACStream.digest()` — идемпотентный.

---

## [0.4.0] — 2024-11 (Sprint 4)

### Добавлено
- SHA-256 с нуля (`src/hash/sha256.py`).
- SHA3-256 через `hashlib`.
- Команда `dgst` для хеширования.
- NIST test vectors.

---

## [0.3.0] — 2024-11 (Sprint 3)

### Добавлено
- CSPRNG (`src/csprng.py`, `os.urandom`).
- Автогенерация ключа при шифровании без `--key`.
- NIST STS результаты в `TESTING.md`.

---

## [0.2.0] — 2024-10 (Sprint 2)

### Добавлено
- Режимы CBC, CFB, OFB, CTR.
- Автогенерация IV, запись IV в начало файла.
- OpenSSL interop-тесты.

---

## [0.1.0] — 2024-10 (Sprint 1)

### Добавлено
- ECB + PKCS#7.
- CLI: `--algorithm`, `--mode`, `--encrypt`, `--decrypt`, `--key`, `--input`, `--output`.
- pycryptodome для AES.
- Базовые тесты.