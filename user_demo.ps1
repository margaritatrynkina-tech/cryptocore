[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$env:PYTHONIOENCODING = "utf-8"

# --- Подготовка ---
"=== Подготовка: создаём секретный файл ==="
"Это секретное сообщение для демонстрации CryptoCore." | Out-File -Encoding utf8 secret.txt
"Файл secret.txt создан ($( (Get-Item secret.txt).Length ) байт)"
""


#  СЦЕНАРИЙ 1: GCM + AAD (конфиденциальность + целостность)
"=== Сценарий 1: AES-GCM с Associated Data ==="
""

# 1. Шифруем с AAD
"1) Шифруем secret.txt с AAD = 'version_1.0'"
cryptocore --algorithm aes --mode gcm --encrypt `
    --key 00112233445566778899aabbccddeeff `
    --aad 76657273696f6e5f312e30 `
    --input secret.txt --output secret.enc
""

# 2. Расшифровываем с правильным AAD — работает
"2) Расшифровываем с тем же AAD = 'version_1.0'"
cryptocore --algorithm aes --mode gcm --decrypt `
    --key 00112233445566778899aabbccddeeff `
    --aad 76657273696f6e5f312e30 `
    --input secret.enc --output secret.dec
"Получено: $([System.IO.File]::ReadAllText('secret.dec'))"
""

# 3. Подменяем AAD — расшифровка НЕ проходит
"3) Пытаемся расшифровать с НЕВЕРНЫМ AAD = 'version_2.0'"
cryptocore --algorithm aes --mode gcm --decrypt `
    --key 00112233445566778899aabbccddeeff `
    --aad 76657273696f6e5f322e30 `
    --input secret.enc --output secret_fail.txt
"Файл secret_fail.txt создан? $(Test-Path secret_fail.txt)"
"Вывод: при неверном AAD расшифровка отклоняется, выходной файл НЕ создаётся."
""

#  СЦЕНАРИЙ 2: Подмена шифртекста (обнаружение)
"=== Сценарий 2: Подмена шифртекста ==="
""

$data = [System.IO.File]::ReadAllBytes("secret.enc")
$data[20] = $data[20] -bxor 0x01
[System.IO.File]::WriteAllBytes("secret_tampered.enc", $data)
"Один байт в secret.enc изменён → secret_tampered.enc"
""

"Пытаемся расшифровать подменённый файл:"
cryptocore --algorithm aes --mode gcm --decrypt `
    --key 00112233445566778899aabbccddeeff `
    --aad 76657273696f6e5f312e30 `
    --input secret_tampered.enc --output secret_tampered.dec
"Файл secret_tampered.dec создан? $(Test-Path secret_tampered.dec)"
"Вывод: подмена шифртекста обнаружена, расшифровка отклонена."
""


#  СЦЕНАРИЙ 3: HMAC (аутентификация файла)
"=== Сценарий 3: HMAC-SHA256 ==="
""

"1) Создаём HMAC для secret.txt"
cryptocore dgst --algorithm sha256 --hmac `
    --key 00112233445566778899aabbccddeeff `
    --input secret.txt --output secret.hmac
""

"2) Проверяем исходный файл"
cryptocore dgst --algorithm sha256 --hmac `
    --key 00112233445566778899aabbccddeeff `
    --input secret.txt --verify secret.hmac
""

"3) Изменяем файл и проверяем снова"
"Изменённое содержимое" | Out-File -Encoding utf8 secret.txt
cryptocore dgst --algorithm sha256 --hmac `
    --key 00112233445566778899aabbccddeeff `
    --input secret.txt --verify secret.hmac
"Вывод: изменение файла обнаружено — HMAC verification failed (exit code 1)."
""

#  СЦЕНАРИЙ 4: PBKDF2 — ключ из пароля
"=== Сценарий 4: Ключ из пароля (PBKDF2) ==="
""

"1) Получаем ключ из пароля (одинаковые параметры → одинаковый ключ)"
cryptocore derive --password "MyPassword123" --salt 00112233445566778899aabbccddeeff --iterations 100000 --length 32
cryptocore derive --password "MyPassword123" --salt 00112233445566778899aabbccddeeff --iterations 100000 --length 32
"Вывод: два запуска дают одинаковый ключ (детерминированность)."
""

"2) Сохраняем ключ в файл (сырые 32 байта)"
cryptocore derive --password "MyPassword123" --salt 00112233445566778899aabbccddeeff --iterations 100000 --length 32 --output my.key
"Размер my.key: $( (Get-Item my.key).Length ) байт"
""


#  СЦЕНАРИЙ 5: Тесты и документация
"=== Сценарий 5: Тесты ==="
""

python tests/run_tests.py --coverage

""
"=== Документация ==="
"docs/API.md       — API по модулям"
"docs/USERGUIDE.md — руководство пользователя"
"docs/DEVELOPMENT.md — руководство разработчика"