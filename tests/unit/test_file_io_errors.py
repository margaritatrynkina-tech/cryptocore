import pytest
from src import file_io


class TestReadFileErrors:
    def test_read_directory_as_file(self, tmp_path):
        """Path существует, но это каталог → 'not is_file'."""
        with pytest.raises(SystemExit):
            file_io.read_file(str(tmp_path))

    def test_read_permission_error(self, monkeypatch, tmp_path):
        """PermissionError при чтении."""
        f = tmp_path / "data.txt"
        f.write_bytes(b"data")

        def broken_open(*args, **kwargs):
            raise PermissionError("denied")

        monkeypatch.setattr("builtins.open", broken_open)
        with pytest.raises(SystemExit):
            file_io.read_file(str(f))

    def test_read_generic_exception(self, monkeypatch, tmp_path):
        """Любое другое исключение при чтении."""
        f = tmp_path / "data.txt"
        f.write_bytes(b"data")

        def broken_open(*args, **kwargs):
            raise RuntimeError("boom")

        monkeypatch.setattr("builtins.open", broken_open)
        with pytest.raises(SystemExit):
            file_io.read_file(str(f))


class TestWriteFileErrors:
    def test_write_nonexistent_parent(self, tmp_path):
        """Родительский каталог не существует."""
        out = tmp_path / "no_such_dir" / "out.bin"
        with pytest.raises(SystemExit):
            file_io.write_file(str(out), b"data")

    def test_write_permission_error(self, monkeypatch, tmp_path):
        out = tmp_path / "out.bin"

        def broken_open(*args, **kwargs):
            raise PermissionError("denied")

        monkeypatch.setattr("builtins.open", broken_open)
        with pytest.raises(SystemExit):
            file_io.write_file(str(out), b"data")

    def test_write_generic_exception(self, monkeypatch, tmp_path):
        out = tmp_path / "out.bin"

        def broken_open(*args, **kwargs):
            raise RuntimeError("boom")

        monkeypatch.setattr("builtins.open", broken_open)
        with pytest.raises(SystemExit):
            file_io.write_file(str(out), b"data")