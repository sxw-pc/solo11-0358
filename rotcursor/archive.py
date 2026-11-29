"""Immutable line manifests and a chained audit archive checkpoint."""
from . import preservation
from .segments import stream_row
from .store import digest, encode
from .validation import fields, ident, integer, principal, require, result, rows

MAX_RANGE = 1000


def ensure_range(first, last):
    integer(last, first, first + MAX_RANGE - 1)


def manifest(db, stream, first, last):
    ensure_range(first, last)
    records = rows(db, 'SELECT number, payload_hex, spans FROM lines WHERE stream=? AND number BETWEEN ? AND ? '
                   'ORDER BY number', (stream, first, last))
    require(len(records) == last - first + 1, 'unframed_prefix', first=first, last=last)
    return records


def archive_position(db, stream):
    row = db.execute('SELECT through_line, seal_digest FROM archive_heads WHERE stream=?', (stream,)).fetchone()
    return (row['through_line'], row['seal_digest']) if row else (0, 'genesis')


def seal(db, request):
    actor, stream, seal_id, expected, through = fields(
        request, 'actor', 'stream', 'seal', 'expected_through', 'through')
    principal(actor, stream_row(db, stream)['archive_officer'])
    ident(seal_id)
    boundary, prior = archive_position(db, stream)
    require(integer(expected) == boundary, 'stale_archive_head', through=boundary)
    require(db.execute('SELECT 1 FROM archive_seals WHERE stream=? AND seal=?', (stream, seal_id)).fetchone()
            is None, 'seal_exists')
    require(not preservation.open_cases(db, stream), 'quarantine_undisposed',
            loss_ids=[row['loss_id'] for row in preservation.open_cases(db, stream)])
    records = manifest(db, stream, boundary + 1, through)
    case_ids = [row['loss_id'] for row in db.execute(
        'SELECT loss_id FROM oversize_cases WHERE stream=? ORDER BY quarantine_seq', (stream,))]
    preservation_entries = preservation.seal_summary(db, stream, case_ids) if case_ids else []
    signed = digest([stream, seal_id, boundary + 1, through, prior, records, preservation_entries])
    db.execute('INSERT INTO archive_seals VALUES (?, ?, ?, ?, ?, ?, ?)',
               (stream, seal_id, boundary + 1, through, prior, signed, encode(records)))
    db.execute('INSERT INTO archive_heads VALUES (?, ?, ?) ON CONFLICT(stream) DO UPDATE SET '
               'through_line=excluded.through_line, seal_digest=excluded.seal_digest', (stream, through, signed))
    if case_ids:
        preservation.bind_seal(db, stream, seal_id)
    return result('sealed', seal=seal_id, through=through, record_count=len(records), digest=signed)
