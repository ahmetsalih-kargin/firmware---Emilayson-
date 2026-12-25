"""scripts/tar2db.py: streaming hashes, no swallowed DB errors, exit codes."""

import hashlib
import io
import tarfile

import pytest

pytest.importorskip("psycopg2")
from scripts import tar2db  # noqa: E402


class Cur:
    def __init__(self, db):
        self.db = db
        self.rows = []

    def execute(self, sql, params=None):
        self.db.log.append((sql, params))
        if self.db.fail_on and self.db.fail_on in sql:
            raise RuntimeError("db boom")
        self.rows = []
        if "SELECT id,hash" in sql:
            self.rows = [(7, h) for h in params["hashes"] if h in self.db.known]
        elif "INSERT INTO object (" in sql:
            self.rows = [(100 + len(self.db.log),)]

    def executemany(self, sql, seq):
        seq = list(seq)
        self.db.log.append((sql, seq))
        if self.db.fail_on and self.db.fail_on in sql:
            raise RuntimeError("db boom")

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchall(self):
        return self.rows


class DB:
    def __init__(self, known=(), fail_on=None):
        self.log, self.known, self.fail_on = [], set(known), fail_on
        self.committed = self.rolled_back = self.closed = False

    def cursor(self):
        return Cur(self)

    def commit(self):
        self.committed = True

    def rollback(self):
        self.rolled_back = True

    def close(self):
        self.closed = True


def make_tar(path):
    with tarfile.open(path, "w:gz") as t:
        for name, data in (("./a", b"same"), ("./b", b"same"), ("./c", b"other")):
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
        ln = tarfile.TarInfo("./l")
        ln.type = tarfile.SYMTYPE
        ln.linkname = "a"
        t.addfile(ln)


def test_hashes_are_streamed(tmp_path, monkeypatch):
    p = tmp_path / "x.tar.gz"
    make_tar(p)

    class NoRead(io.BytesIO):
        def read(self, n=-1):
            assert n != -1 and n <= 65536, "whole member read into memory"
            return super().read(n)
    orig = tarfile.TarFile.extractfile
    monkeypatch.setattr(tarfile.TarFile, "extractfile",
                        lambda self, m: NoRead(orig(self, m).read()))
    files, links = tar2db.getFileHashes(str(p))
    assert files[0][1] == hashlib.md5(b"same").hexdigest()
    assert links == [("/l", "a")]


def test_process_keeps_every_name_and_commits(tmp_path, monkeypatch):
    p = tmp_path / "5.tar.gz"
    make_tar(p)
    db = DB()
    monkeypatch.setattr(tar2db.psycopg2, "connect", lambda **kw: db)
    tar2db.process(5, str(p))
    assert db.committed and db.closed
    names = [r["filename"] for sql, seq in db.log if isinstance(seq, list) for r in seq]
    assert sorted(names) == ["/a", "/b", "/c", "/l"]      # duplicates of content kept


def test_queries_are_parametrised_and_idempotent():
    db = DB()
    tar2db.getOids([("/a", "h1", 0, 0, 0)], db.cursor())
    for sql, params in db.log:
        assert "h1" not in sql
    assert any("ON CONFLICT (hash) DO NOTHING" in s for s, _ in db.log)
    db = DB()
    tar2db.insertObjectToImage(1, [(("/a", 0, 0, 0), 2)], [], db.cursor())
    assert "ON CONFLICT (oid, iid, filename) DO NOTHING" in db.log[0][0]


def test_empty_tar_has_valid_sql():
    db = DB()
    assert tar2db.getOids([], db.cursor()) == {}
    assert db.log == []


def test_db_error_rolls_back_and_exits_nonzero(tmp_path, monkeypatch, capsys):
    p = tmp_path / "5.tar.gz"
    make_tar(p)
    db = DB(fail_on="INSERT INTO object_to_image")
    monkeypatch.setattr(tar2db.psycopg2, "connect", lambda **kw: db)
    monkeypatch.setattr("sys.argv", ["tar2db.py", "-f", str(p)])
    assert tar2db.main() == 1
    assert db.rolled_back and not db.committed and db.closed
    assert "db boom" in capsys.readouterr().err


def test_iid_taken_from_file_name(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(tar2db, "process", lambda iid, f: seen.append(iid))
    monkeypatch.setattr("sys.argv", ["tar2db.py", "-f", "images/42.tar.gz"])
    assert tar2db.main() == 0 and seen == [42]


def test_missing_iid_is_usage_error(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["tar2db.py", "-f", "nonumber.tar.gz"])
    assert tar2db.main() == 2
    assert "usage" in capsys.readouterr().err


# ---------------------------------------------------------------- names a text column cannot hold

RAW_NAMES = {                       # name in the tarball (bytes) -> filename in the database
    b"etc/caf\xe9.conf": "/etc/caf\\xe9.conf",                    # Latin-1
    b"www/\xff\xfe": "/www/\\xff\\xfe",
    b"www/\xed\xa0\x80": "/www/\\xed\\xa0\\x80",                  # an encoded surrogate
    "www/ayarlar_\u011f\u00fc\u015f.htm".encode(): "/www/ayarlar_\u011f\u00fc\u015f.htm",
    "www/\U0001f600".encode(): "/www/\U0001f600",
    b"www/a\\xe9b $(x) %s'\"\n": "/www/a\\xe9b $(x) %s'\"\n",      # valid UTF-8: as it is
}


class StrictDB(DB):
    """Refuses what psycopg2 / PostgreSQL refuse in a text value."""

    def cursor(self):
        cur = Cur(self)
        plain = cur.executemany

        def executemany(sql, seq):
            seq = list(seq)
            for row in seq:
                name = row["filename"].encode("utf-8")      # psycopg2: UnicodeEncodeError
                if b"\0" in name:
                    raise ValueError("A string literal cannot contain NUL (0x00) characters.")
                if len(name) > 2684:
                    raise RuntimeError("index row size exceeds btree version 4 maximum 2704")
            plain(sql, seq)
        cur.executemany = executemany
        return cur


def _add(t, name, type_=tarfile.REGTYPE, linkname=""):
    ti = tarfile.TarInfo(name)
    ti.type, ti.linkname = type_, linkname
    t.addfile(ti, io.BytesIO(b"") if type_ == tarfile.REGTYPE else None)


def _stored(path, monkeypatch):
    db = StrictDB()
    monkeypatch.setattr(tar2db.psycopg2, "connect", lambda **kw: db)
    monkeypatch.setattr("sys.argv", ["tar2db.py", "-f", str(path)])
    assert tar2db.main() == 0
    assert db.committed and not db.rolled_back
    return [(r["filename"], r["regular_file"]) for sql, seq in db.log if isinstance(seq, list) for r in seq]


@pytest.mark.parametrize("fmt", [tarfile.PAX_FORMAT, tarfile.GNU_FORMAT])
def test_names_that_are_not_utf8_are_stored_escaped(tmp_path, monkeypatch, fmt):
    """One such name (common in old firmware) made the stage, and so the run, fail."""
    p = tmp_path / "5.tar.gz"
    with tarfile.open(str(p), "w:gz", format=fmt, encoding="utf-8", errors="surrogateescape") as t:
        for raw in RAW_NAMES:
            name = raw.decode("utf-8", "surrogateescape")
            _add(t, "./" + name)
            _add(t, "./l/" + name, tarfile.SYMTYPE, name)      # link name and target
    rows = _stored(p, monkeypatch)
    assert rows == ([(n, True) for n in RAW_NAMES.values()]
                    + [("/l" + n, False) for n in RAW_NAMES.values()])


def test_nul_and_overlong_names_are_stored(tmp_path, monkeypatch):
    long_a, long_b = ("d/" * 1400 + "\u011f" * 200 + end for end in "ab")
    p = tmp_path / "5.tar.gz"
    with tarfile.open(str(p), "w:gz", format=tarfile.PAX_FORMAT) as t:
        _add(t, "nul")
        for name in (long_a, long_b, "x" * 2000):
            _add(t, name)
    real = tarfile.TarFile.next

    def with_nul(self):         # a pax path record can hold a NUL
        m = real(self)
        if m is not None and m.name == "nul":
            m.name = "a\0b"
        return m
    monkeypatch.setattr(tarfile.TarFile, "next", with_nul)
    names = [n for n, _ in _stored(p, monkeypatch)]
    assert names[0] == "/a\\x00b" and names[3] == "/" + "x" * 2000
    assert names[1] != names[2]
    for stored, name in zip(names[1:3], (long_a, long_b)):
        assert len(stored.encode()) <= tar2db.MAX_NAME_BYTES
        head, digest = stored.split("...sha256:")
        assert ("/" + name).startswith(head) and digest == hashlib.sha256(("/" + name).encode()).hexdigest()
