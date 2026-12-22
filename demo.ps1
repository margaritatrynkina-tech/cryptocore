[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$env:PYTHONIOENCODING = "utf-8"

# --- Sprint 1: ECB + PKCS#7 ---
"=== Sprint 1: ECB + PKCS#7 ==="
[System.IO.File]::WriteAllBytes("plain.txt", [System.Text.Encoding]::ASCII.GetBytes("CryptoCore demo"))
$size_plain = (Get-Item plain.txt).Length
cryptocore --algorithm aes --mode ecb --encrypt `
    --key 000102030405060708090a0b0c0d0e0f `
    --input plain.txt --output cipher.bin
$size_cipher = (Get-Item cipher.bin).Length
cryptocore --algorithm aes --mode ecb --decrypt `
    --key 000102030405060708090a0b0c0d0e0f `
    --input cipher.bin --output decrypted.txt
$recovered = [System.IO.File]::ReadAllText("decrypted.txt")
Write-Host "Plain: $size_plain bytes | Cipher: $size_cipher bytes | Recovered: $recovered"


# --- Sprint 2: CBC / CFB / OFB / CTR ---
"`n=== Sprint 2: AES modes ==="
foreach ($mode in @("cbc","cfb","ofb","ctr")) {
    cryptocore --algorithm aes --mode $mode --encrypt `
        --key 000102030405060708090a0b0c0d0e0f `
        --input plain.txt --output "enc_$mode.bin"
    cryptocore --algorithm aes --mode $mode --decrypt `
        --key 000102030405060708090a0b0c0d0e0f `
        --input "enc_$mode.bin" --output "dec_$mode.txt"
    $ok = ([System.IO.File]::ReadAllBytes("dec_$mode.txt") -join ",") -eq ([System.IO.File]::ReadAllBytes("plain.txt") -join ",")
    Write-Host "$mode : round-trip = $ok"
}


# --- Sprint 3: Автогенерация ключа (CSPRNG) ---
"`n=== Sprint 3: Random key ==="
# Парсим ключ из вывода
$out = cryptocore --algorithm aes --mode ctr --encrypt --input plain.txt --output auto_key.bin | Out-String
$out | Write-Host
if ($out -match '([0-9a-f]{32})') {
    $random_key = $Matches[1]
}
Write-Host "Extracted key: $random_key"
cryptocore --algorithm aes --mode ctr --decrypt `
    --key $random_key --input auto_key.bin --output dec_auto.txt
$ok = ([System.IO.File]::ReadAllBytes("dec_auto.txt") -join ",") -eq ([System.IO.File]::ReadAllBytes("plain.txt") -join ",")
Write-Host "Round-trip with generated key = $ok"


# --- Sprint 4: Хеши ---
"`n=== Sprint 4: Hashes ==="
cryptocore dgst --algorithm sha256 --input plain.txt | Out-File -Encoding ascii my_hash.txt
$my_hash = (Get-Content my_hash.txt).Split(" ")[0]
$sys_hash = (Get-FileHash plain.txt -Algorithm SHA256).Hash.ToLower()
Write-Host "CryptoCore SHA-256: $my_hash"
Write-Host "PowerShell SHA-256: $sys_hash"
Write-Host "Match: $($my_hash -eq $sys_hash)"
cryptocore dgst --algorithm sha3-256 --input plain.txt


# --- Sprint 5: HMAC ---
"`n=== Sprint 5: HMAC ==="
cryptocore dgst --algorithm sha256 --hmac `
    --key 00112233445566778899aabbccddeeff `
    --input plain.txt --output hmac.txt
cryptocore dgst --algorithm sha256 --hmac `
    --key 00112233445566778899aabbccddeeff `
    --input plain.txt --verify hmac.txt
# Изменяем файл
[System.IO.File]::WriteAllBytes("plain.txt", [System.Text.Encoding]::ASCII.GetBytes("Tampered demo!"))
cryptocore dgst --algorithm sha256 --hmac `
    --key 00112233445566778899aabbccddeeff `
    --input plain.txt --verify hmac.txt
# (ожидается exit code 1 и [ERROR])
# Восстанавливаем оригинал
[System.IO.File]::WriteAllBytes("plain.txt", [System.Text.Encoding]::ASCII.GetBytes("CryptoCore demo"))


# --- Sprint 6: GCM + AAD ---
"`n=== Sprint 6: GCM и AAD ==="
[System.IO.File]::WriteAllBytes("gcm_plain.txt", [System.Text.Encoding]::ASCII.GetBytes("GCM secret payload"))
cryptocore --algorithm aes --mode gcm --encrypt `
    --key 00112233445566778899aabbccddeeff `
    --aad 6865616465725f7631 `
    --input gcm_plain.txt --output gcm_enc.bin

cryptocore --algorithm aes --mode gcm --decrypt `
    --key 00112233445566778899aabbccddeeff `
    --aad 6865616465725f7631 `
    --input gcm_enc.bin --output gcm_dec.txt
Write-Host "Recovered: $([System.IO.File]::ReadAllText('gcm_dec.txt'))"

cryptocore --algorithm aes --mode gcm --decrypt `
    --key 00112233445566778899aabbccddeeff `
    --aad 6865616465725f7632 `
    --input gcm_enc.bin --output gcm_fail.txt
Write-Host "gcm_fail.txt exists: $(Test-Path gcm_fail.txt)"

# --- Sprint 7: KDF (PBKDF2) ---
"`n=== Sprint 7: PBKDF2 ==="
$salt = "00112233445566778899aabbccddeeff"
$out1 = cryptocore derive --password "StrongPassword123" --salt $salt --iterations 100000 --length 32
$out2 = cryptocore derive --password "StrongPassword123" --salt $salt --iterations 100000 --length 32
Write-Host "Run 1: $out1"
Write-Host "Run 2: $out2"
Write-Host "Deterministic: $($out1 -eq $out2)"
cryptocore derive --password "StrongPassword123" --salt $salt --iterations 100000 --length 32 --output derived.key
$size = (Get-Item derived.key).Length
Write-Host "derived.key size: $size bytes (должно быть 32)"


# --- Sprint 8: Тесты ---
"`n=== Sprint 8: Tests ==="
python tests/run_tests.py --coverage
# открыть README и docs
Start-Process notepad README.md
Start-Process explorer docs