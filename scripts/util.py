#!/usr/bin/env python3

import os
import sys
import psycopg2
import hashlib
from contextlib import closing, contextmanager


def io_md5(target):
    blocksize = 65536
    hasher = hashlib.md5()

    with open(target, "rb") as ifp:
        buf = ifp.read(blocksize)
        while buf:
            hasher.update(buf)
            buf = ifp.read(blocksize)
        return hasher.hexdigest()


def db_port():
    """FIRMAE_DB_PORT, or None when unset/empty: libpq then uses its default
    (PGPORT, else 5432), as before."""
    return os.environ.get("FIRMAE_DB_PORT") or None


def _connect(psql_ip, **options):
    return psycopg2.connect(
        database="firmware", user="firmadyne", password=os.environ.get("FIRMAE_DB_PASSWORD", "firmadyne"), host=psql_ip,
        port=db_port(), **options
    )


def query_(query, psql_ip, params=None):
    """Return the first row, or None when there is no row.

    Database errors (connection, SQL) are raised as psycopg2.Error; they are
    NOT the same thing as "no result".
    """
    dbh = _connect(psql_ip)
    try:
        cur = dbh.cursor()
        try:
            cur.execute(query, params)
            return cur.fetchone()
        finally:
            cur.close()
    finally:
        dbh.close()


def get_iid(infile, psql_ip):
    md5 = io_md5(infile)
    image_id = query_("SELECT id FROM image WHERE hash = %s", psql_ip, (md5,))

    if image_id:
        return image_id[0]
    else:
        return ""


@contextmanager
def _extraction_cursor(psql_ip):
    # The parent holds the extraction lock during these short transactions.
    with closing(_connect(psql_ip, connect_timeout=15)) as db, db, db.cursor() as cur:
        cur.execute("SET LOCAL statement_timeout = '30s'")
        yield cur


def register_image(infile, brand, psql_ip):
    """Reserve the ID for the root-owned copy before launching the extractor."""
    digest = io_md5(infile)
    with _extraction_cursor(psql_ip) as cur:
        # Avoid consuming a new serial number at every stage or retry.
        # ON CONFLICT also handles concurrent first registrations.
        cur.execute("INSERT INTO brand (name) SELECT %s WHERE NOT EXISTS "
                    "(SELECT 1 FROM brand WHERE name=%s) ON CONFLICT (name) DO NOTHING", (brand, brand))
        cur.execute("INSERT INTO image (filename, brand_id, hash) "
                    "SELECT %s, id, %s FROM brand WHERE name=%s "
                    "AND NOT EXISTS (SELECT 1 FROM image WHERE hash=%s) ON CONFLICT (hash) DO NOTHING",
                    (os.path.basename(infile), digest, brand, digest))
        cur.execute("SELECT id FROM image WHERE hash=%s", (digest,))
        row = cur.fetchone()
        if row is None:
            raise psycopg2.DatabaseError("image row missing after registration")
        return str(row[0])


def record_extraction(iid, psql_ip, *, version=None, completed=None):
    with _extraction_cursor(psql_ip) as cur:
        if version is not None:
            cur.execute("UPDATE image SET kernel_version=%s WHERE id=%s", (version, iid))
        if completed == "-nk":
            cur.execute("UPDATE image SET rootfs_extracted=true WHERE id=%s", (iid,))
        elif completed == "-nf":
            cur.execute("UPDATE image SET kernel_extracted=true WHERE id=%s", (iid,))
        if cur.rowcount != 1:
            raise psycopg2.DatabaseError("image row missing while recording extraction")


def get_brand(infile, psql_ip):
    md5 = io_md5(infile)
    brand = query_(
        "SELECT brand.name FROM image JOIN brand ON brand.id = image.brand_id "
        "WHERE image.hash = %s",
        psql_ip,
        (md5,),
    )

    if brand:
        return brand[0]
    else:
        return ""


def printable(text):
    """Untrusted text for a terminal or a log: "?" for every control, format (bidi)
    and other character that str.isprintable() rejects. Unlike hwprofile.sanitize
    it keeps letters outside ASCII (translated database errors, file names)."""
    return "".join(c if c.isprintable() else "?" for c in text)


def check_connection(psql_ip):
    """0, or 1 with the reason in one line on stdout: firmae/pipeline.py puts it
    into its message. libpq's errors do not contain the password; of any other
    exception (e.g. a password that is not UTF-8) only the type is shown."""
    try:
        dbh = _connect(psql_ip)
        dbh.close()
        return 0
    except Exception as e:
        reason = " ".join(str(e).split()) if isinstance(e, psycopg2.Error) else ""
        # long enough for libpq's IPv6 and IPv4 attempts: the last one counts most
        print(printable(reason or type(e).__name__)[:1000])
        return 1


def main(argv):
    [infile, psql_ip] = argv[2:4]
    try:
        if argv[1] == "get_iid":
            print(get_iid(infile, psql_ip))
        if argv[1] == "get_brand":
            print(get_brand(infile, psql_ip))
        if argv[1] == "check_connection":
            return check_connection(psql_ip)
    except (psycopg2.Error, OSError) as e:
        # stdout stays empty so callers can tell "error" from "no record"
        print("util.py: %s failed: %s" % (argv[1], str(e).strip() or type(e).__name__),
              file=sys.stderr)
        return 1
    return 0


# command line
if __name__ == "__main__":
    sys.exit(main(sys.argv))
