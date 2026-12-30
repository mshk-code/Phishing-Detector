import sqlite3
from contextlib import closing
from pathlib import Path

DB = Path(__file__).with_name("scans.db")


def run(sql, args=()):
    with closing(sqlite3.connect(DB)) as con, con:
        con.row_factory = sqlite3.Row
        return [dict(r) for r in con.execute(sql, args).fetchall()]


def init():
    run("""CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY, url TEXT,
           score INTEGER, verdict TEXT, created TEXT DEFAULT CURRENT_TIMESTAMP)""")


def save(url, score, verdict):
    run("INSERT INTO scans (url, score, verdict) VALUES (?, ?, ?)", (url, score, verdict))


def recent(limit=10):
    return run("SELECT url, score, verdict, created FROM scans ORDER BY id DESC LIMIT ?", (limit,))
