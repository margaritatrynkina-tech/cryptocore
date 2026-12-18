# CryptoCore — Руководство пользователя

## Установка

### Windows
    ```bash
    python -m venv venv
    venv\Scripts\activate
    pip install -e ```

### Linux / macOS
    ```bash
    python3 -m venv venv
    source venv/bin/activate
    pip install -e```

## Шифрование и расшифрование файлов
### Базовое шифрование (CBC)
    ```bash
    cryptocore --algorithm aes --mode cbc --encrypt \
      --key 000102030405060708090a0b0c0d0e0f \
      --input secret.txt --output secret.enc```

### Расшифрование
    ```bash
    cryptocore --algorithm aes --mode cbc --decrypt \
      --key 000102030405060708090a0b0c0d0e0f \
      --input secret.enc --output secret.dec```

### Все режимы
| Режим | Padding | IV          | Особенности                          |
|-------|---------|-------------|--------------------------------------|
| ecb   | PKCS#7  | Не нужен    | Небезопасен, для учебных целей       |
| cbc   | PKCS#7  | Обязателен  | Цепочка блоков                       |
| cfb   | Не нужен| Обязателен  | Потоковый, 128-битный сегмент        |
| ofb   | Не нужен| Обязателен  | Потоковый, симметричен               |
| ctr   | Не нужен| Обязателен  | Потоковый, счётчик, симметричен      |
| gcm   | Не нужен| 12 байт     | AEAD: конфиденциальность + целостность|
### Хеширование файлов (dgst)
    ```bash
    cryptocore dgst --algorithm sha256 --input document.pdf
    # → <hex>  document.pdf```
Поддерживается sha256 и sha3-256.

## HMAC (аутентификация)
### Генерация
    ```bash
    cryptocore dgst --algorithm sha256 --hmac \
      --key 0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b \
      --input message.txt```
### Проверка
    ```bash
    cryptocore dgst --algorithm sha256 --hmac --key ... \
      --input message.txt --verify expected.hmac
    # → [OK] HMAC verification successful```

## GCM с AAD
    ```bash
    # Шифрование
    cryptocore --algorithm aes --mode gcm --encrypt \
      --key 00112233445566778899aabbccddeeff \
      --input database.sql --output database.enc \
      --aad "database_version_3.2"
    
    # Расшифрование
    cryptocore --algorithm aes --mode gcm --decrypt \
      --key 00112233445566778899aabbccddeeff \
      --input database.enc --output database.dec \
      --aad "database_version_3.2"```
*Важно:* если AAD не совпадает, инструмент завершится с ошибкой и не создаст выходной файл.

## Получение ключей из паролей (derive)

### Базовое использование
    ```bash
    cryptocore derive --password "MyPassword" \
      --salt a1b2c3d4e5f601234567890123456789 \
      --iterations 100000 --length 32
    # → <key_hex>  <salt_hex>```
### С автоматическим salt
    ```bash
    cryptocore derive --password "MyPassword" --iterations 100000 --length 32```
### Из файла / переменной окружения
    ```bash
    cryptocore derive --password-file ./password.txt --iterations 100000
    cryptocore derive --password-env APP_PASSWORD --iterations 100000```
### Сохранение в файл (бинарно)
    ```bash
    cryptocore derive --password "app_key" --iterations 10000 --length 32 --output app.key```

## Устранение неполадок
| Ошибка                                              | Причина                              | Решение                                     |
|-----------------------------------------------------|--------------------------------------|---------------------------------------------|
| Неверный формат ключа                               | Ключ не hex или нечётная длина       | Проверьте hex-строку (32 символа)           |
| Для AES-128 ключ должен быть 16 байт                | Ключ не 16 байт                      | Используйте 32 hex-символа                  |
| Ошибка: входной файл слишком короткий               | Файл меньше 16 байт (CBC)            | Проверьте файл                              |
| Authentication failed                               | Неверный AAD, подменённый шифртекст  | Проверьте ключ / AAD / файл                 |
| File not found                                      | Неверный путь                        | Проверьте --input                           |
| --iv не должен использоваться при шифровании       | Передан --iv при --encrypt           | Уберите --iv (генерируется автоматически)   |
| --iv (nonce) должен быть hex-строкой                | Неверный формат --iv для GCM         | Передайте 24 hex-символа (12 байт)          |

## Лучшие практики
### Управление ключами
- Никогда не хардкодьте ключи в коде.
- При шифровании без --key ключ генерируется и печатается в stdout — сохраните его.
- Ключ не записывается в выходной файл.
- Используйте derive для получения ключа из пароля (PBKDF2, ≥ 100 000 итераций).

### Выбор режима
| Сценарий                                      | Режим          |
|-----------------------------------------------|----------------|
| Учебные цели                                  | ecb (небезопасен!) |
| Общее шифрование с аутентификацией            | gcm            |
| Потоковое шифрование                          | ctr, cfb, ofb  |
| Совместимость с legacy                        | cbc            |
Никогда не используйте ECB для реальных данных — он раскрывает паттерны.

### Безопасность паролей
- Минимум 100 000 итераций PBKDF2 (OWASP 2023).
- Используйте случайный salt (генерируется автоматически).
- Не используйте один пароль для разных систем.

## Шпаргалка
    ```bash
    # Шифрование
    cryptocore --algorithm aes --mode gcm --encrypt --key <hex> --input <in> --output <out> --aad <hex>
    
    # Расшифрование
    cryptocore --algorithm aes --mode gcm --decrypt --key <hex> --input <in> --output <out> --aad <hex>
    
    # Хеш
    cryptocore dgst --algorithm sha256 --input <file>
    
    # HMAC
    cryptocore dgst --algorithm sha256 --hmac --key <hex> --input <file>
    
    # Verify
    cryptocore dgst --algorithm sha256 --hmac --key <hex> --input <file> --verify <hmac_file>
    
    # Derive
    cryptocore derive --password <pw> --salt <hex> --iterations <N> --length <bytes>
    
    # Derive из файла/env
    cryptocore derive --password-file <file> --iterations <N>
    cryptocore derive --password-env <ENV> --iterations <N>```

## Сравнение с OpenSSL
| Операция   | CryptoCore                         | OpenSSL                                     |
|------------|------------------------------------|---------------------------------------------|
| AES-CBC    | cryptocore --mode cbc              | openssl enc -aes-128-cbc                    |
| AES-GCM    | cryptocore --mode gcm              | openssl enc -aes-128-gcm (не поддерживается) |
| SHA-256    | cryptocore dgst --algorithm sha256 | sha256sum / openssl dgst -sha256            |
| HMAC       | cryptocore dgst --hmac             | openssl dgst -hmac                          |
| PBKDF2     | cryptocore derive                  | openssl kdf                                 |