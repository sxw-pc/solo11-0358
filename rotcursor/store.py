"""Serialized commands and consistent SQLite snapshots."""
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import sqlite3

from .validation import Rejected, ident

CORE = """
CREATE TABLE IF NOT EXISTS command_journal (
    sequence INTEGER PRIMARY KEY,
    request_id TEXT NOT NULL UNIQUE,
    action TEXT NOT NULL,
    request TEXT NOT NULL,
    outcome TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS journal_head (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    sequence INTEGER NOT NULL,
    digest TEXT NOT NULL
);
INSERT OR IGNORE INTO journal_head VALUES (1, 0, 'genesis');
"""


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


def digest(value):
    return hashlib.sha256(encode(value).encode('ascii')).hexdigest()


@contextmanager
def connect(location, readonly=False):
    target = Path(location).resolve().as_uri() + '?mode=ro' if readonly else location
    db = sqlite3.connect(target, uri=readonly, isolation_level=None, timeout=10)
    try:
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA foreign_keys = ON')
        if readonly:
            db.execute('PRAGMA query_only = ON')
            db.execute('BEGIN')
        yield db
    finally:
        db.close()


def initialize(db):
    domain = Path(__file__).with_name('schema.sql').read_text(encoding='utf-8')
    db.executescript('BEGIN IMMEDIATE;\n' + CORE + domain + '\nCOMMIT;')


def submit(db, handlers, request_id, action, request):
    ident(request_id)
    ident(action)
    payload = encode(request)
    db.execute('BEGIN IMMEDIATE')
    try:
        answered = _submit_locked(db, handlers, request_id, action, request, payload)
        db.execute('COMMIT')
        return answered
    except BaseException:
        db.execute('ROLLBACK')
        raise


def _submit_locked(db, handlers, request_id, action, request, payload):
    previous = db.execute('SELECT action, request, outcome FROM command_journal WHERE request_id = ?',
                          (request_id,)).fetchone()
    if previous is not None:
        if previous['action'] == action and previous['request'] == payload:
            return json.loads(previous['outcome'])
        return {'status': 'rejected', 'code': 'request_id_conflict'}
    db.execute('SAVEPOINT effect')
    try:
        if action not in handlers:
            raise Rejected('unknown_action', action=action)
        outcome = handlers[action](db, request)
    except Rejected as failure:
        db.execute('ROLLBACK TO effect')
        outcome = failure.result
    db.execute('RELEASE effect')
    output = encode(outcome)
    head = db.execute('SELECT sequence, digest FROM journal_head').fetchone()
    sequence = head['sequence'] + 1
    db.execute('INSERT INTO command_journal VALUES (?, ?, ?, ?, ?)',
               (sequence, request_id, action, payload, output))
    link = digest([head['digest'], sequence, request_id, action, payload, output])
    db.execute('UPDATE journal_head SET sequence = ?, digest = ? WHERE singleton = 1', (sequence, link))
    return json.loads(output)


def quote(name):
    return '"' + name.replace('"', '""') + '"'


def table_names(db):
    return tuple(row[0] for row in db.execute(
        "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT GLOB 'sqlite_*' ORDER BY name"
    ))


def projection(db, table):
    name = quote(table)
    columns = db.execute(f'PRAGMA table_info({name})').fetchall()
    primary = [column['name'] for column in sorted(columns, key=lambda c: c['pk']) if column['pk']]
    order = ', '.join(map(quote, primary or [column['name'] for column in columns]))
    return [dict(row) for row in db.execute(f'SELECT * FROM {name} ORDER BY {order}')]


def snapshot(db, table=None):
    names = table_names(db)
    if table is not None:
        if table not in names:
            raise Rejected('unknown_projection', table=table)
        names = (table,)
    return {name: projection(db, name) for name in names}
