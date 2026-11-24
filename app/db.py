import os
import sqlite3
from contextlib import contextmanager

DB_PATH = os.environ.get("NOTAS_DB", "/data/notas.db")


@contextmanager
def conexao():
    """Abre uma conexão, faz commit se tudo der certo e sempre fecha."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    with conexao() as c:
        c.execute(
            "CREATE TABLE IF NOT EXISTS notas ("
            " id INTEGER PRIMARY KEY,"
            " titulo TEXT NOT NULL,"
            " corpo TEXT NOT NULL)"
        )
