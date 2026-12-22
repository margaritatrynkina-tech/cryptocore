"""Запускатель всех тестов CryptoCore."""

import sys
import pytest


def main() -> int:
    args = [
        "tests/unit",
        "tests/integration",
        "tests/vectors",
        "-v",
        "--tb=short",
    ]
    if "--coverage" in sys.argv:
        args += [
            "--cov=src",
            "--cov-branch",
            "--cov-report=term-missing",
        ]
    return pytest.main(args)
    rc = pytest.main(args)
    if "--coverage" in sys.argv:
        print("\nBranch coverage включён: --cov-branch (см. столбец Cover)")
    return rc

if __name__ == "__main__":
    sys.exit(main())