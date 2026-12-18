# API CryptoCore

Полная документация публичного API библиотеки.

## Содержание

- [Модуль `cryptocore.modes`](#модуль-cryptocoremodes)
- [Модуль `cryptocore.hash`](#модуль-cryptocorehash)
- [Модуль `cryptocore.mac`](#модуль-cryptocoremac)
- [Модуль `cryptocore.kdf`](#модуль-cryptocorekdf)
- [Модуль `cryptocore.csprng`](#модуль-cryptocorecsprng)
- [Модуль `cryptocore.file_io`](#модуль-cryptocorefile_io)
- [Модуль `cryptocore.aead`](#модуль-cryptocoreaead)
---

## Модуль `cryptocore.modes`

### `get_mode(name: str) -> ModeBase`

Возвращает экземпляр режима шифрования по его имени.

**Параметры:**
- `name` (str): имя режима — `"ecb"`, `"cbc"`, `"cfb"`, `"ofb"`, `"ctr"`, `"gcm"`

**Возвращает:** `ModeBase` — экземпляр режима.

**Вызывает:** `ValueError`, если режим неизвестен.

**Пример:**
    ```bash
        from src.modes import get_mode 
        mode = get_mode("cbc")
        ciphertext = mode.encrypt(plaintext, key, iv)```
        
`ModeBase.encrypt(plaintext, key, iv=None, aad=b"") -> bytes`
Шифрует данные.

**Параметры:**
- `plaintext` (bytes): открытый текст
- `key` (bytes): 16-байтный ключ (AES-128)
- `iv` (bytes | None): IV (16 байт) или nonce (12 байт для GCM)
- `aad` (bytes): `associated data` (только GCM)
*Возвращает*: `bytes` — шифртекст (без IV). Для GCM: nonce || ciphertext || tag.
*Вызывает*: `ValueError` при неверной длине ключа/IV.

`ModeBase.decrypt(ciphertext, key, iv=None, aad=b"") -> bytes`
*Возвращает:* bytes — открытый текст.

*Вызывает:*

- `ValueError` при неверных параметрах

- `AuthenticationError` (GCM) при несовпадении тега

## Модуль cryptocore.hash
`get_hasher(name: str) -> Hasher`
*Параметры:* `name` — `sha256` или `sha3-256`.

**Пример:**
    ```bash
    from src.hash import get_hasher
    h = get_hasher("sha256")
    h.update(b"hello")
    print(h.hexdigest())```

## SHA256 (класс)
Реализация SHA-256 по FIPS 180-4.

*Методы:*
- `update(data: bytes)` — обновляет состояние
- `digest() -> bytes` — возвращает хеш (идемпотентно)
- `hexdigest() -> str` — hex-строка хеша
- `_clone() -> SHA256` — копия состояния

## Модуль cryptocore.mac
`HMAC(key: bytes, hash_cls=SHA256)`
`HMAC-SHA256 по RFC 2104.`

*Методы:*
- `compute(message: bytes) -> bytes`
- `hexdigest(message: bytes) -> str`

*Пример:*
    ```bash
    from src.mac.hmac import HMAC
    hmac = HMAC(b"key")
    print(hmac.hexdigest(b"message"))```

`HMACStream(key: bytes, hash_cls=SHA256)`
Потоковый HMAC.

*Методы:*
- `update(data: bytes)`
- `digest() -> bytes` — идемпотентный
- `hexdigest() -> str`

## Модуль cryptocore.kdf
`pbkdf2_hmac_sha256(password, salt, iterations, dklen) -> bytes`
`PBKDF2-HMAC-SHA256 по RFC 2898.`
*Параметры:*
- `password (bytes | str | bytearray)`
- `salt (bytes | str)`
- `iterations (int) — ≥ 1`
- `dklen (int)` — желаемая длина ключа в байтах (≥ 1)

*Возвращает:* bytes длины dklen.
*Вызывает:* ValueError при iterations < 1 или dklen < 1.

*Пример:*
    ```bash
    from src.kdf import pbkdf2_hmac_sha256
    key = pbkdf2_hmac_sha256(b"password", b"salt", 100000, 32)
    ```
`derive_key(master_key, context, length=32) -> bytes`

*Иерархия ключей:* детерминированное получение ключа из master_key.

*Параметры:*
- `master_key (bytes)`
- `context (str)` — уникальный идентификатор назначения ("encryption", "authentication")
- `length (int)` — длина ключа

*Возвращает:* bytes длины length.
*Пример:*
    ```bash
    from src.kdf import derive_key
    key_enc  = derive_key(master, "encryption", 32)
    key_auth = derive_key(master, "authentication", 32)```

## Модуль cryptocore.csprng
`generate_random_bytes(num_bytes: int) -> bytes`
Криптографически стойкая случайная строка.

*Параметры:* `num_bytes (int) — ≥ 0`.
*Возвращает:* `bytes`.
*Вызывает:* `TypeError`, `ValueError`, `CSPRNGError`.

*Пример:*
    ```bash
    from src.csprng import generate_random_bytes
    key = generate_random_bytes(16)```

`generate_key(key_size=16) -> bytes и generate_iv() -> bytes`
Утилиты для генерации ключа и IV.

## Модуль cryptocore.file_io
`read_file(filepath: str) -> bytes`
`write_file(filepath: str, data: bytes) -> None`
`get_default_output_path(input_path: str, encrypt: bool) -> str`
Чтение/запись файлов с обработкой ошибок.

## Модуль `cryptocore.aead`

Модуль реализует парадигму **Encrypt-then-MAC** (AEAD-1): шифрование AES-CTR + аутентификация HMAC-SHA256. Ключи шифрования и MAC выводятся из одного мастер-ключа через KDF (`derive_key`) — разные ключи для разных целей.

### `encrypt_then_mac_encrypt(plaintext: bytes, master_key: bytes, aad: bytes = b"") -> bytes`

Шифрует данные и вычисляет MAC над шифртекстом (Encrypt-then-MAC).

**Параметры:**
- `plaintext` (bytes): открытый текст
- `master_key` (bytes): 16-байтный мастер-ключ
- `aad` (bytes): associated data (не шифруется, но аутентифицируется)

**Возвращает:** `bytes` — `nonce (8 байт) || ciphertext || tag (32 байта)`.

**Внутренняя логика:**
1. Из `master_key` через `derive_key` выводятся `enc_key` (16 байт, контекст `"encryption"`) и `mac_key` (32 байта, контекст `"authentication"`).
2. Генерируется случайный `nonce` (8 байт, `os.urandom`).
3. `ciphertext = AES-CTR(enc_key, nonce, plaintext)`.
4. `tag = HMAC-SHA256(mac_key, nonce || ciphertext || aad)`.
5. Возвращается `nonce || ciphertext || tag`.

**Пример:**
    ```python
    from src.aead.encrypt_then_mac import encrypt_then_mac_encrypt
    master_key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    ct = encrypt_then_mac_encrypt(b"Secret message", master_key, b"header")
    print(ct.hex())```
*Замечания по безопасности:*
- MAC вычисляется после шифрования (Encrypt-then-MAC) — это защищает от padding oracle и позволяет проверить аутентификацию до расшифрования.
- Ключи шифрования и MAC разные (derived via KDF) — компрометация одного не раскрывает другой.
- `nonce` случаен (8 байт) — при повторном использовании ключа вероятность коллизии мала, но для долгосрочных ключей рекомендуется GCM с 12-байтным nonce.
- 
`encrypt_then_mac_decrypt(data: bytes, master_key: bytes, aad: bytes = b"") -> bytes`
Проверяет MAC до расшифрования. При несовпадении тега выбрасывает `EncryptThenMACError` и не возвращает открытый текст.

Параметры:
- `data` (bytes): `nonce || ciphertext || tag`
- `master_key` (bytes): 16-байтный мастер-ключ
- `aad` (bytes): associated data (должен совпадать с тем, что использовался при шифровании)

*Возвращает:* `bytes` — открытый текст.
*Вызывает:*
- `ValueError`: если data короче 8 + 32 байт
- `EncryptThenMACError`: если MAC не совпадает (неверный ключ, AAD или подменённый шифртекст)
Пример:
    ```bash
    from src.aead.encrypt_then_mac import (
        encrypt_then_mac_encrypt,
        encrypt_then_mac_decrypt,
        EncryptThenMACError,
    )
    
    master_key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    ct = encrypt_then_mac_encrypt(b"Secret", master_key, b"header")
    
    # Корректное расшифрование
    pt = encrypt_then_mac_decrypt(ct, master_key, b"header")
    assert pt == b"Secret"
    
    # Неверный AAD → ошибка
    try:
        encrypt_then_mac_decrypt(ct, master_key, b"wrong")
    except EncryptThenMACError:
        print("Authentication failed")```

*Замечания по безопасности:*
- Проверка MAC выполняется до расшифрования — при провале открытый текст не возвращается.
- Сравнение тега — `constant-time` (_constant_time_eq), защита от timing attacks.
- При провале аутентификации не создавайте выходной файл (в CLI это обрабатывается: sys.exit(1) до write_file).

## EncryptThenMACError
Исключение, выбрасываемое при провале аутентификации в encrypt_then_mac_decrypt.
*Наследование:* `ValueError` → `EncryptThenMACError`.

Пример обработки:
    ```bash
    from src.aead.encrypt_then_mac import EncryptThenMACError
    
    try:
        pt = encrypt_then_mac_decrypt(ct, master_key, aad)
    except EncryptThenMACError as e:
        print(f"[ERROR] {e}")
        # Не записывать pt в файл!```

## Вспомогательные функции (внутренние)
- `_derive_keys(master_key: bytes) -> tuple[bytes, bytes]` — выводит enc_key (16 байт) и mac_key (32 байта) через derive_key.
- `_hmac_sha256(key: bytes, data: bytes) -> bytes` — HMAC-SHA256 через HMAC из src/mac/hmac.py.
- `_constant_time_eq(a: bytes, b: bytes) -> bool` — constant-time сравнение.
# Граф зависимостей
    ```bash
    src.cli_parser
        ├── src.modes (get_mode)
        │   ├── src.modes.gcm (GCMMode)
        │   ├── src.modes.ecb / cbc / cfb / ofb / ctr
        │   └── src.modes.base (ModeBase, pkcs7_pad/unpad)
        ├── src.hash (get_hasher)
        │   ├── src.hash.sha256 (SHA256)
        │   └── src.hash.sha3_256 (SHA3_256)
        ├── src.mac.hmac (HMAC, HMACStream)
        │   └── src.hash.sha256
        ├── src.kdf
        │   ├── src.kdf.pbkdf2 (pbkdf2_hmac_sha256)
        │   │   └── src.mac.hmac
        │   └── src.kdf.hkdf (derive_key)
        │       └── src.mac.hmac
        ├── src.csprng (generate_random_bytes, generate_key, generate_iv)
        └── src.file_io (read_file, write_file, get_default_output_path)
    ```

# Версия и совместимость
- *Версия:* 1.0.0
- *Python:* ≥ 3.10
- *Зависимости:* `pycryptodome >= 3.19.0`

