# CryptoCore — Руководство разработчика

## Структура проекта
    ```bash
    cryptocore/
    ├── src/
    │ ├── init.py
    │ ├── cli_parser.py # CLI: парсинг аргументов + main
    │ ├── file_io.py # Чтение/запись файлов
    │ ├── csprng.py # CSPRNG (os.urandom)
    │ ├── modes/ # Режимы шифрования
    │ │ ├── base.py # ModeBase, pkcs7_pad/unpad
    │ │ ├── ecb.py
    │ │ ├── cbc.py
    │ │ ├── cfb.py
    │ │ ├── ofb.py
    │ │ ├── ctr.py
    │ │ └── gcm.py # AES-GCM (AEAD)
    │ ├── hash/ # Хеш-функции
    │ │ ├── sha256.py
    │ │ └── sha3_256.py
    │ ├── mac/
    │ │ └── hmac.py # HMAC-SHA256
    │ ├── kdf/
    │ │ ├── pbkdf2.py # PBKDF2-HMAC-SHA256
    │ │ └── hkdf.py # Иерархия ключей
    │ └── aead/
    │ └── encrypt_then_mac.py # Encrypt-then-MAC (CTR + HMAC)
    ├── tests/
    │ ├── unit/ # Модульные тесты
    │ ├── integration/ # Интеграционные
    │ ├── vectors/ # KAT (NIST, RFC)
    │ └── run_tests.py # Запускатель
    ├── docs/
    │ ├── API.md
    │ ├── USERGUIDE.md
    │ ├── DEVELOPMENT.md
    │ └── examples/
    ├── pyproject.toml
    ├── README.md
    ├── CHANGELOG.md
    ├── CONTRIBUTING.md
    └── SECURITY.md
    ```
## Установка для разработки
    ```bash
    git clone https://github.com/ВАШ-ЛОГИН/cryptocore.git
    cd cryptocore
    python -m venv venv
    source venv/bin/activate   # Windows: venv\Scripts\activate
    pip install -e ".[dev]"```

## Запуск тестов
    ```bash
    # Все тесты
    pytest tests/ -v
    
    # По модулям
    pytest tests/unit/test_hmac.py -v
    pytest tests/integration/ -v
    pytest tests/vectors/ -v
    
    # С покрытием
    pytest tests/ --cov=src --cov-report=html```

## Стиль кода
- *PEP 8* (line length ≤ 100)
- *Type hints* для всех публичных функций
- *Docstring* в формате Google / reStructuredText
- *Имена:* snake_case для функций/переменных, PascalCase для классов

## Как добавить новый режим
1. Создайте src/modes/new_mode.py, унаследуйте от ModeBase.
2. Зарегистрируйте в src/modes/__init__.py (MODES).
3. Добавьте в cli_parser.create_parser() в choices.
4. Напишите тесты в tests/unit/test_new_mode.py.
5. Обновите docs/API.md и docs/USERGUIDE.md.

## Зависимости
- *Runtime:* pycryptodome >= 3.19.0 (только примитив AES)
- *Dev:* pytest >= 7.4.0, pytest-cov >= 5.0.0

## Версионирование
Следуем Semantic Versioning:
- *MAJOR* — несовместимые изменения API
- *MINOR* — новая функциональность (обратная совместимость)
- *PATCH* — исправления багов
Текущая версия — *1.0.0.*
