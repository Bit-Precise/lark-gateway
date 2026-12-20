#!/usr/bin/env python3
"""Copy a stopped gateway's SQLite data to an empty PostgreSQL database."""

import argparse
import csv
import io
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import urllib.parse


TABLES = (
    ("apps", "id app_id encrypted_secret credential_version status app_name avatar_url deleted_at"),
    ("users", "id issuer subject nickname picture email"),
    ("consumers", "id app_uuid name status secret_hash version allow_response event_types scopes chat_ids deleted_at"),
    ("members", "id consumer_id user_id role deleted_at"),
    ("tenant_tokens", "hash consumer_id version expires"),
    ("event_audit", "id ts app_uuid consumer_id data"),
    ("request_audit", "id ts app_uuid consumer_id data"),
    ("downstream_disconnects", "consumer_id disconnected_at"),
)


def csv_value(value):
    if value is None:
        return ""
    if isinstance(value, bytes):
        value = "\\x" + value.hex()
    field = io.StringIO()
    csv.writer(field, quoting=csv.QUOTE_ALL, lineterminator="\n").writerow([value])
    return field.getvalue()[:-1]


def import_data(source, target):
    sql = target.write
    sql("BEGIN;\n")
    sql("""DO $$ BEGIN
    IF NOT pg_try_advisory_xact_lock(hashtext('lark-gateway'), hashtext(current_schema())) THEN
        RAISE EXCEPTION 'stop the PostgreSQL gateway before importing';
    END IF;
END $$;
""")
    for table, _ in TABLES:
        sql(f"DO $$ BEGIN IF EXISTS (SELECT FROM {table}) THEN "
            f"RAISE EXCEPTION 'destination {table} is not empty'; END IF; END $$;\n")
    for table, columns in TABLES:
        columns = ",".join(columns.split())
        sql(f"COPY {table} ({columns}) FROM STDIN WITH (FORMAT csv);\n")
        count = 0
        for row in source.execute(f"SELECT {columns} FROM {table}"):
            sql(",".join(map(csv_value, row)) + "\n")
            count += 1
        sql("\\.\n")
        sql(f"DO $$ BEGIN IF (SELECT count(*) FROM {table}) <> {count} THEN "
            f"RAISE EXCEPTION 'row count differs for {table}'; END IF; END $$;\n")
    sql("COMMIT;\n")


def pg_environment(url):
    address = urllib.parse.urlsplit(url)
    if address.scheme not in ("postgres", "postgresql") or not address.hostname or not address.path.strip("/"):
        raise ValueError("set LARK_GATEWAY_DATABASE_URL to the empty PostgreSQL database")
    env = {key: value for key, value in os.environ.items() if not key.startswith("PG")}
    env.update(PGHOST=address.hostname, PGPORT=str(address.port or 5432),
               PGUSER=urllib.parse.unquote(address.username or ""),
               PGPASSWORD=urllib.parse.unquote(address.password or ""),
               PGDATABASE=urllib.parse.unquote(address.path[1:]), PGCONNECT_TIMEOUT="10")
    for key, value in urllib.parse.parse_qsl(address.query):
        if key not in ("sslmode", "sslrootcert", "sslcert", "sslkey"):
            raise ValueError("unsupported PostgreSQL URL option for import")
        env["PG" + key.upper()] = value
    if ca := os.environ.get("LARK_GATEWAY_DATABASE_CA"):
        env.update(PGSSLMODE="verify-full", PGSSLROOTCERT=ca)
    return env


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sqlite", type=Path, help="Path to the offline SQLite database")
    args = parser.parse_args()
    uri = args.sqlite.resolve(strict=True).as_uri() + "?mode=ro"
    try:
        env = pg_environment(os.environ.get("LARK_GATEWAY_DATABASE_URL", ""))
    except ValueError as err:
        parser.error(str(err))
    with sqlite3.connect(uri, uri=True) as source, tempfile.TemporaryFile(mode="w+", encoding="utf-8") as sql:
        source.execute("BEGIN")
        import_data(source, sql)
        sql.seek(0)
        # Use libpq's environment so credentials stay out of argv.
        result = subprocess.run(["psql", "-X", "--no-password", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=sqlstate"],
                                env=env, stdin=sql,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if result.returncode:
            # PostgreSQL COPY diagnostics may contain a full source row.
            print("PostgreSQL import failed.", result.stderr.strip(), file=sys.stderr)
            return result.returncode
        for (table, _), line in zip(TABLES, (line for line in result.stdout.splitlines() if line.startswith("COPY ")), strict=True):
            print(f"{table}: {line.split()[-1]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
