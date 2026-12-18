import sys
import pytest


def main() -> int:
    return pytest.main([
        "tests/unit",
        "tests/integration",
        "tests/vectors",
        "-v",
        "--tb=short",
    ])


if __name__ == "__main__":
    sys.exit(main())