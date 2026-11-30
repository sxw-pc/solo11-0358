"""Immutable line manifests and a chained audit archive checkpoint."""
from . import preserve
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
    records = manifest(db, stream, boundary + 1, through)
    provenance = preserve.seal_provenance(db, stream, boundary + 1, through)
    if provenance is None:
        signed = digest([stream, seal_id, boundary + 1, through, prior, records])
        body = encode(records)
    else:
        signed = digest([stream, seal_id, boundary + 1, through, prior, records, provenance])
        body = encode({'lines': records, 'dispositions': provenance})
    db.execute('INSERT INTO archive_seals VALUES (?, ?, ?, ?, ?, ?, ?)',
               (stream, seal_id, boundary + 1, through, prior, signed, body))
    db.execute('INSERT INTO archive_heads VALUES (?, ?, ?) ON CONFLICT(stream) DO UPDATE SET '
               'through_line=excluded.through_line, seal_digest=excluded.seal_digest', (stream, through, signed))
    return result('sealed', seal=seal_id, through=through, record_count=len(records), digest=signed)
