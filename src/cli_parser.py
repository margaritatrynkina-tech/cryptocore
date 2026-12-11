from __future__ import annotations
from src.hash import get_hasher
import argparse
import sys
from src.modes.gcm import AuthenticationError
from src.csprng import generate_iv, generate_key
from src.file_io import read_file, write_file, get_default_output_path
from src.modes import get_mode
from src.modes.base import BLOCK_SIZE, KEY_SIZE


def parse_hex_key(hex_string: str) -> bytes:
    try:
        return bytes.fromhex(hex_string.strip())
    except ValueError:
        print(
            f"Ошибка: Неверный формат ключа. "
            f"Ожидается hex-строка (символы 0-9, a-f), получено: '{hex_string}'",
            file=sys.stderr,
        )
        sys.exit(1)


def validate_key_length(key_bytes: bytes) -> None:
    if len(key_bytes) != KEY_SIZE:
        print(
            f"Ошибка: Для AES-128 ключ должен быть {KEY_SIZE} байт "
            f"({KEY_SIZE * 2} hex-символов). "
            f"Получено: {len(key_bytes)} байт ({len(key_bytes) * 2} hex-символов)",
            file=sys.stderr,
        )
        sys.exit(1)


def parse_hex_iv(hex_string: str) -> bytes:
    try:
        iv = bytes.fromhex(hex_string.strip())
    except ValueError:
        print(
            f"Ошибка: Неверный формат IV. "
            f"Ожидается hex-строка, получено: '{hex_string}'",
            file=sys.stderr,
        )
        sys.exit(1)

    if len(iv) != BLOCK_SIZE:
        print(
            f"Ошибка: IV должен быть {BLOCK_SIZE} байт "
            f"({BLOCK_SIZE * 2} hex-символов). Получено: {len(iv)} байт",
            file=sys.stderr,
        )
        sys.exit(1)

    return iv


def is_weak_key(key: bytes) -> tuple[bool, str]:
    if len(key) == 0:
        return True, "пустой ключ"

    # All bytes identical (all zeros, all 0xFF, etc.)
    if len(set(key)) == 1:
        return True, f"все байты одинаковые (0x{key[0]:02x})"

    # Sequential bytes (00 01 02 ... or ff fe fd ...)
    is_ascending = all((key[i + 1] - key[i]) % 256 == 1 for i in range(len(key) - 1))
    is_descending = all((key[i] - key[i + 1]) % 256 == 1 for i in range(len(key) - 1))
    if is_ascending or is_descending:
        return True, "байты идут последовательно"

    return False, ""


def warn_if_weak_key(key: bytes) -> None:
    weak, reason = is_weak_key(key)
    if weak:
        print(
            f"Предупреждение: ключ выглядит слабым ({reason}). "
            f"Для реального использования сгенерируйте случайный ключ "
            f"(не передавайте --key при шифровании).",
            file=sys.stderr,
        )


def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cryptocore",
        description="CryptoCore — инструмент для шифрования/расшифрования файлов",
        epilog=(
            "Пример: cryptocore --algorithm aes --mode cbc --encrypt "
            "--key 000102030405060708090a0b0c0d0e0f "
            "--input plaintext.txt --output ciphertext.bin\n"
            "Пример без --key (ключ генерируется автоматически): "
            "cryptocore --algorithm aes --mode cbc --encrypt "
            "--input plaintext.txt --output ciphertext.bin"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    parser.add_argument(
        "--algorithm",
        required=True,
        choices=["aes"],
        help="Алгоритм шифрования (поддерживается: aes)",
    )

    parser.add_argument(
        "--mode",
        required=True,
        choices=["ecb", "cbc", "cfb", "ofb", "ctr", "gcm"],
        help="Режим работы шифра",
    )

    op = parser.add_mutually_exclusive_group(required=True)
    op.add_argument("--encrypt", action="store_true", help="Режим шифрования")
    op.add_argument("--decrypt", action="store_true", help="Режим расшифрования")

    parser.add_argument(
        "--key",
        default=None,
        help=(
            f"Ключ в hex-формате ({KEY_SIZE * 2} hex-символов). "
            f"При шифровании необязателен: если не задан, "
            f"ключ генерируется и выводится в stdout. "
            f"При расшифровании обязателен."
        ),
    )

    parser.add_argument(
        "--iv",
        default=None,
        help=(
            f"IV в hex-формате ({BLOCK_SIZE * 2} hex-символов). "
            "Используется только при расшифровании. "
            "Если не задан — IV читается из первых 16 байт входного файла."
        ),
    )

    parser.add_argument(
        "--input",
        required=True,
        dest="input_file",
        help="Путь к входному файлу",
    )

    parser.add_argument(
        "--output",
        dest="output_file",
        help="Путь к выходному файлу (если не указан — формируется автоматически)",
    )

    parser.add_argument(
        "--aad",
        default=None,
        help="Associated Data для GCM (hex-строка). Необязательно.",
    )
    return parser


def main() -> None:
    if len(sys.argv) > 1 and sys.argv[1] == "dgst":
        main_dgst(sys.argv[2:])
        return
    if len(sys.argv) > 1 and sys.argv[1] == "derive":
        main_derive(sys.argv[2:])
        return

    parser = create_parser()
    args = parser.parse_args()

    # --- Ключ ---
    if args.encrypt:
        if args.key is not None:
            key_bytes = parse_hex_key(args.key)
            validate_key_length(key_bytes)
            warn_if_weak_key(key_bytes)
        else:
            key_bytes = generate_key(KEY_SIZE)
            print(f"Сгенерирован случайный ключ: {key_bytes.hex()}")
    else:
        if args.key is None:
            print(
                "Ошибка: для расшифрования необходимо указать --key "
                "(ключ нельзя сгенерировать — он должен совпадать "
                "с ключом, использованным при шифровании).",
                file=sys.stderr,
            )
            sys.exit(1)
        key_bytes = parse_hex_key(args.key)
        validate_key_length(key_bytes)

    mode = get_mode(args.mode)   # <-- ВОТ ЗДЕСЬ мы получили mode

    # --- AAD (только для AEAD) ---
    aad = b""
    if args.aad is not None:
        try:
            aad = bytes.fromhex(args.aad)
        except ValueError:
            print("Ошибка: --aad должен быть hex-строкой", file=sys.stderr)
            sys.exit(1)
    elif mode.is_aead:
        aad = b""

    # --- IV / nonce из CLI ---
    iv_from_cli: bytes | None = None
    if args.iv is not None:
        if args.encrypt:
            print(
                "Ошибка: --iv не должен использоваться при шифровании "
                "(IV генерируется автоматически).",
                file=sys.stderr,
            )
            sys.exit(1)
        # Для GCM --iv означает nonce (12 байт), для остальных — IV (16 байт)
        if mode.is_aead:
            try:
                iv_from_cli = bytes.fromhex(args.iv.strip())
            except ValueError:
                print("Ошибка: --iv (nonce) должен быть hex-строкой", file=sys.stderr)
                sys.exit(1)
            if len(iv_from_cli) != 12:
                print("Ошибка: для GCM nonce должен быть 12 байт (24 hex-символа)", file=sys.stderr)
                sys.exit(1)
        else:
            iv_from_cli = parse_hex_iv(args.iv)

    output_path = args.output_file or get_default_output_path(
        args.input_file, encrypt=args.encrypt
    )

    input_data = read_file(args.input_file)

    try:
        if args.encrypt:
            if mode.is_aead:
                # GCM: encrypt() сам генерирует nonce и возвращает nonce||ct||tag
                output_data = mode.encrypt(input_data, key_bytes, None, aad)
                write_file(output_path, output_data)
                print(f"Зашифровано: {args.input_file} -> {output_path}")
                print(f"Режим: {mode.name.upper()} (AEAD)")
                print(f"Nonce (hex): {output_data[:12].hex()}")
            else:
                iv = generate_iv() if mode.needs_iv else None
                ciphertext = mode.encrypt(input_data, key_bytes, iv, aad)
                output_data = (iv + ciphertext) if iv is not None else ciphertext
                write_file(output_path, output_data)
                print(f"Зашифровано: {args.input_file} -> {output_path}")
                print(f"Режим: {mode.name.upper()}")
                if iv is not None:
                    print(f"IV (hex): {iv.hex()}")
        else:
            if mode.is_aead:
                # GCM: decrypt() берёт nonce из данных или из --iv
                try:
                    plaintext = mode.decrypt(input_data, key_bytes, iv_from_cli, aad)
                except ValueError as e:
                    print(f"[ERROR] {e}", file=sys.stderr)
                    # НЕ пишем выходной файл — аутентификация не прошла
                    sys.exit(1)
                write_file(output_path, plaintext)
                print(f"Расшифровано: {args.input_file} -> {output_path}")
                print(f"Режим: {mode.name.upper()} (AEAD)")
            else:
                if mode.needs_iv:
                    if iv_from_cli is not None:
                        iv = iv_from_cli
                        ciphertext = input_data
                    else:
                        if len(input_data) < BLOCK_SIZE:
                            print(
                                f"Ошибка: входной файл слишком короткий "
                                f"({len(input_data)} байт), не содержит IV "
                                f"(нужно минимум {BLOCK_SIZE} байт).",
                                file=sys.stderr,
                            )
                            sys.exit(1)
                        iv = input_data[:BLOCK_SIZE]
                        ciphertext = input_data[BLOCK_SIZE:]
                else:
                    iv = None
                    ciphertext = input_data

                plaintext = mode.decrypt(ciphertext, key_bytes, iv, aad)
                write_file(output_path, plaintext)
                print(f"Расшифровано: {args.input_file} -> {output_path}")
                print(f"Режим: {mode.name.upper()}")

    except AuthenticationError as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        sys.exit(1)
    except ValueError as e:
        print(f"Ошибка криптографии: {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Неожиданная ошибка: {e}", file=sys.stderr)
        sys.exit(1)

def main_dgst(args_list: list[str]) -> None:
    """Handle `cryptocore dgst ...` command."""
    parser = argparse.ArgumentParser(
        prog="cryptocore dgst",
        description="Вычислить хеш или HMAC файла",
    )
    parser.add_argument("--algorithm", required=True, choices=["sha256", "sha3-256"])
    parser.add_argument("--input", required=True, dest="input_file")
    parser.add_argument("--output", default=None)
    parser.add_argument("--hmac", action="store_true", help="Вычислить HMAC")
    parser.add_argument("--key", help="Ключ для HMAC (hex-строка)")
    parser.add_argument("--verify", help="Файл с ожидаемым хешем/HMAC для проверки")

    args = parser.parse_args(args_list)

    # CLI-2: --key is required when --hmac is used
    if args.hmac:
        if not args.key:
            print("Ошибка: --key обязателен при использовании --hmac", file=sys.stderr)
            sys.exit(1)
        try:
            key_bytes = bytes.fromhex(args.key)
        except ValueError:
            print("Ошибка: --key должен быть hex-строкой", file=sys.stderr)
            sys.exit(1)

        from src.mac.hmac import HMACStream
        from src.hash.sha256 import SHA256
        hasher = HMACStream(key_bytes, SHA256)
        prefix = "HMAC"
    else:
        if args.key:
            print("Предупреждение: --key игнорируется без --hmac", file=sys.stderr)
        from src.hash import get_hasher
        hasher = get_hasher(args.algorithm)
        prefix = args.algorithm.upper()

    # IO-1: Read in chunks
    try:
        with open(args.input_file, "rb") as f:
            while True:
                chunk = f.read(8192)
                if not chunk:
                    break
                hasher.update(chunk)
    except OSError as e:
        print(f"Ошибка чтения файла: {e}", file=sys.stderr)
        sys.exit(1)

    digest_hex = hasher.hexdigest()
    result = f"{digest_hex}  {args.input_file}\n"

    if args.verify:
        try:
            with open(args.verify, "r", encoding="utf-8") as f:
                expected_line = f.read().strip()

            # Flexible parsing: extract the first hex string
            expected_digest = expected_line.split()[0].strip()

            if expected_digest == digest_hex:
                print("[OK] HMAC verification successful" if args.hmac else "[OK] Hash verification successful")
                sys.exit(0)
            else:
                print(
                    f"[ERROR] HMAC verification failed (expected {expected_digest}, got {digest_hex})" if args.hmac else "[ERROR] Hash mismatch",
                    file=sys.stderr)
                sys.exit(1)
        except OSError as e:
            print(f"Ошибка чтения файла проверки: {e}", file=sys.stderr)
            sys.exit(1)

    # Regular output
    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(result)
            print(f"Записан {prefix} в {args.output}")
        except OSError as e:
            print(f"Ошибка записи: {e}", file=sys.stderr)
            sys.exit(1)
    else:
        print(result, end="")

def main_derive(args_list: list[str]) -> None:
    """Handle `cryptocore derive ...` command."""
    import argparse
    import os
    from src.kdf import pbkdf2_hmac_sha256
    from src.csprng import generate_random_bytes

    parser = argparse.ArgumentParser(
        prog="cryptocore derive",
        description="Получить ключ из пароля (PBKDF2-HMAC-SHA256)",
    )
    parser.add_argument("--password", default=None, help="Пароль (строка)")
    parser.add_argument("--password-file", default=None, help="Файл с паролем")
    parser.add_argument("--password-env", default=None, help="Имя переменной окружения с паролем")
    parser.add_argument("--salt", default=None, help="Salt (hex). Если не указан — генерируется.")
    parser.add_argument("--iterations", type=int, default=100000)
    parser.add_argument("--length", type=int, default=32)
    parser.add_argument("--algorithm", default="pbkdf2", choices=["pbkdf2"])
    parser.add_argument("--output", default=None)

    args = parser.parse_args(args_list)

    # --- Пароль: --password, --password-file или --password-env ---
    password: str | None = None
    if args.password is not None:
        password = args.password
    elif args.password_file is not None:
        try:
            with open(args.password_file, "r", encoding="utf-8") as f:
                password = f.read().rstrip("\n")
        except OSError as e:
            print(f"Ошибка чтения файла пароля: {e}", file=sys.stderr)
            sys.exit(1)
    elif args.password_env is not None:
        password = os.environ.get(args.password_env)
        if password is None:
            print(f"Ошибка: переменная окружения {args.password_env} не задана", file=sys.stderr)
            sys.exit(1)
    else:
        print("Ошибка: укажите --password, --password-file или --password-env", file=sys.stderr)
        sys.exit(1)

    if not password:
        print("Ошибка: пароль не может быть пустым", file=sys.stderr)
        sys.exit(1)

    # --- Salt ---
    if args.salt is not None:
        try:
            salt = bytes.fromhex(args.salt)
        except ValueError:
            print("Ошибка: --salt должен быть hex-строкой", file=sys.stderr)
            sys.exit(1)
    else:
        salt = generate_random_bytes(16)

    # --- Пароль в bytearray + очистка (IO-4) ---
    password_bytes = bytearray(password.encode("utf-8"))
    try:
        key = pbkdf2_hmac_sha256(password_bytes, salt, args.iterations, args.length)
    except ValueError as e:
        print(f"Ошибка: {e}", file=sys.stderr)
        sys.exit(1)
    finally:
        for i in range(len(password_bytes)):
            password_bytes[i] = 0

    # --- Вывод ---
    if args.output:
        try:
            with open(args.output, "wb") as f:
                f.write(key)
            print(f"Записан ключ в {args.output} ({len(key)} байт)")
            print(f"Salt (hex): {salt.hex()}")
        except OSError as e:
            print(f"Ошибка записи: {e}", file=sys.stderr)
            sys.exit(1)
    else:
        print(f"{key.hex()}  {salt.hex()}")

if __name__ == "__main__":
    main()