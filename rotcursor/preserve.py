"""Oversize quarantine preservation: durability evidence, disposition, and supplements.

Streams registered with a `preserve` root keep the runtime's original segment files as
the material source for quarantined oversized records. The collector anchors local
persistence boundaries in the ledger with `note-durable` (the durable size proven by the
runtime's fsync marker at that ledger position). `dispose-quarantine` then decides, for a
recorded quarantine, whether the complete original was durable within the chosen cutoff
(`at-quarantine` or `past-newline`) and either archives a supplement bound to the original
segment identities and byte ranges or records a grounded in-boundary-incomplete conclusion.
All evidence lives in the ledger, so the original audit replays every decision without
reading the files the runtime is still writing.
"""
import hashlib
import json
from pathlib import Path

from .segments import segment_row, stream_row
from .store import encode
from .validation import Rejected, choice, fields, ident, integer, one, principal, require, result, rows

AT_QUARANTINE = 'at-quarantine'
PAST_NEWLINE = 'past-newline'


def enabled(db, stream):
    return db.execute('SELECT root FROM preservation WHERE stream=?', (stream,)).fetchone()


def notes_highwater(db, stream):
    return db.execute('SELECT COALESCE(MAX(seq), 0) FROM durable_notes WHERE stream=?',
                      (stream,)).fetchone()[0]


def track_quarantine(db, stream, loss_id, next_line):
    if not enabled(db, stream):
        return
    db.execute('INSERT INTO oversize_quarantines (stream, loss_id, next_line, notes_highwater) '
               'VALUES (?, ?, ?, ?)', (stream, loss_id, next_line, notes_highwater(db, stream)))


def record_newline_crossing(db, stream, crossed):
    if not enabled(db, stream):
        return
    db.execute('UPDATE oversize_quarantines SET newline_ordinal=?, newline_end=?, newline_highwater=? '
               'WHERE stream=? AND newline_highwater IS NULL',
               (crossed[0], crossed[1], notes_highwater(db, stream), stream))


def note_durable(db, request):
    actor, stream, ordinal, fingerprint, durable = fields(
        request, 'actor', 'stream', 'ordinal', 'fingerprint', 'durable_size')
    principal(actor, stream_row(db, stream)['reader'])
    require(enabled(db, stream), 'preservation_not_enabled')
    segment = segment_row(db, stream, integer(ordinal))
    require(ident(fingerprint) == segment['fingerprint'], 'note_identity_conflict')
    durable = integer(durable)
    require(segment['final_size'] is None or durable <= segment['final_size'],
            'durable_past_declared_extent', final_size=segment['final_size'])
    last = db.execute('SELECT durable_size FROM durable_notes WHERE stream=? AND ordinal=? '
                      'ORDER BY seq DESC LIMIT 1', (stream, ordinal)).fetchone()
    require(last is None or durable >= last['durable_size'], 'durable_regressed',
            recorded=last['durable_size'] if last else None)
    db.execute('INSERT INTO durable_notes (stream, ordinal, fingerprint, durable_size) VALUES (?, ?, ?, ?)',
               (stream, ordinal, fingerprint, durable))
    return result('durable_noted', ordinal=ordinal, durable_size=durable)


def chunk_covering(db, stream, ordinal, offset):
    return db.execute('SELECT start, stop, bytes_hex FROM chunks WHERE stream=? AND ordinal=? '
                      'AND start<=? AND stop>? ORDER BY start DESC LIMIT 1',
                      (stream, ordinal, offset, offset)).fetchone()


def range_bytes(db, stream, ordinal, start, stop):
    content = bytearray()
    pos = start
    while pos < stop:
        chunk = chunk_covering(db, stream, ordinal, pos)
        require(chunk is not None, 'original_evidence_gap', ordinal=ordinal, offset=pos)
        take = min(stop, chunk['stop'])
        content += bytes.fromhex(chunk['bytes_hex'])[pos - chunk['start']:take - chunk['start']]
        pos = take
    return bytes(content)


def build_extents(db, stream, spans, end_ordinal, end_offset):
    extents = [list(span) for span in spans]
    while extents[-1][0] < end_ordinal:
        extents[-1][2] = segment_row(db, stream, extents[-1][0])['final_size']
        extents.append([extents[-1][0] + 1, 0, 0])
    extents[-1][2] = end_offset
    return extents


def quarantine_extent(db, stream, loss_id):
    loss = one(db, 'SELECT * FROM losses WHERE stream=? AND loss_id=?', (stream, loss_id),
               'unknown_quarantine')
    require(loss['reason'] == 'line_limit', 'not_oversize_quarantine')
    spans = json.loads(loss['spans'])
    require(spans and spans[-1][0] == loss['ordinal'] and spans[-1][2] == loss['stop'],
            'quarantine_span_inconsistent')
    ordinal, pos = loss['ordinal'], loss['stop']
    while True:
        segment = segment_row(db, stream, ordinal)
        while True:
            chunk = chunk_covering(db, stream, ordinal, pos)
            if chunk is None:
                break
            data = bytes.fromhex(chunk['bytes_hex'])[pos - chunk['start']:]
            newline = data.find(b'\n')
            if newline != -1:
                return build_extents(db, stream, spans, ordinal, pos + newline + 1)
            pos = chunk['stop']
        require(segment['final_size'] is not None and pos >= segment['final_size'],
                'original_newline_unobserved')
        ordinal += 1
        pos = 0
        require(db.execute('SELECT 1 FROM segments WHERE stream=? AND ordinal=?',
                           (stream, ordinal)).fetchone() is not None, 'original_newline_unobserved')


def check_proofs(db, stream, extents, expected, proofs):
    require(isinstance(proofs, list) and len(proofs) == len(extents), 'original_proof_incomplete',
            needed=len(extents))
    for (ordinal, start, stop), content, proof in zip(extents, expected, proofs):
        require(isinstance(proof, dict)
                and set(proof) == {'ordinal', 'fingerprint', 'start', 'stop', 'digest'}, 'invalid_proofs')
        require(integer(proof['ordinal']) == ordinal and integer(proof['start']) == start
                and integer(proof['stop']) == stop, 'original_range_mismatch')
        segment = segment_row(db, stream, ordinal)
        require(isinstance(proof['fingerprint'], str) and proof['fingerprint'] == segment['fingerprint'],
                'original_identity_mismatch')
        claimed = proof['digest']
        require(isinstance(claimed, str) and len(claimed) == 64, 'invalid_proofs')
        require(claimed == hashlib.sha256(content).hexdigest(), 'original_content_mismatch')


def dispose_quarantine(db, request):
    actor, stream, loss_id, cutoff, proofs = fields(
        request, 'actor', 'stream', 'loss_id', 'cutoff', 'proofs')
    principal(actor, stream_row(db, stream)['incident_officer'])
    ident(loss_id)
    require(enabled(db, stream), 'preservation_not_enabled')
    choice(cutoff, AT_QUARANTINE, PAST_NEWLINE)
    loss = one(db, 'SELECT reason FROM losses WHERE stream=? AND loss_id=?', (stream, loss_id),
               'unknown_quarantine')
    require(loss['reason'] == 'line_limit', 'not_oversize_quarantine')
    tracked = one(db, 'SELECT * FROM oversize_quarantines WHERE stream=? AND loss_id=?',
                  (stream, loss_id), 'quarantine_not_tracked')
    existing = db.execute('SELECT outcome FROM dispositions WHERE stream=? AND loss_id=?',
                          (stream, loss_id)).fetchone()
    require(existing is None, 'quarantine_already_disposed',
            outcome=existing['outcome'] if existing else None)
    extents = quarantine_extent(db, stream, loss_id)
    if tracked['newline_ordinal'] is not None:
        require([tracked['newline_ordinal'], tracked['newline_end']] == [extents[-1][0], extents[-1][2]],
                'newline_boundary_mismatch')
    expected = [range_bytes(db, stream, ordinal, start, stop) for ordinal, start, stop in extents]
    check_proofs(db, stream, extents, expected, proofs)
    if cutoff == PAST_NEWLINE:
        require(tracked['newline_highwater'] is not None, 'newline_not_crossed')
        highwater = tracked['newline_highwater']
    else:
        highwater = tracked['notes_highwater']
    shortfall = []
    for ordinal, start, stop in extents:
        note = db.execute('SELECT durable_size FROM durable_notes WHERE stream=? AND ordinal=? AND seq<=? '
                          'ORDER BY seq DESC LIMIT 1', (stream, ordinal, highwater)).fetchone()
        durable = note['durable_size'] if note else 0
        if durable < stop:
            shortfall.append({'ordinal': ordinal, 'needed': stop, 'durable': durable})
    if shortfall:
        detail = {'cutoff': cutoff, 'shortfall': shortfall}
        db.execute('INSERT INTO dispositions VALUES (?, ?, ?, ?, ?)',
                   (stream, loss_id, cutoff, 'incomplete', encode(detail)))
        return result('quarantine_disposed', loss_id=loss_id, cutoff=cutoff, outcome='incomplete',
                      shortfall=shortfall)
    payload = b''.join(expected)
    content_digest = hashlib.sha256(payload).hexdigest()
    db.execute('INSERT INTO supplements VALUES (?, ?, ?, ?, ?)',
               (stream, loss_id, encode(extents), payload.hex(), content_digest))
    detail = {'cutoff': cutoff, 'digest': content_digest, 'spans': extents}
    db.execute('INSERT INTO dispositions VALUES (?, ?, ?, ?, ?)',
               (stream, loss_id, cutoff, 'preserved', encode(detail)))
    return result('quarantine_disposed', loss_id=loss_id, cutoff=cutoff, outcome='preserved',
                  digest=content_digest, bytes=len(payload), spans=extents)


def seal_provenance(db, stream, first, last):
    if not enabled(db, stream):
        return None
    pending = rows(db, 'SELECT * FROM oversize_quarantines WHERE stream=? AND next_line BETWEEN ? AND ? '
                   'ORDER BY next_line', (stream, first, last))
    provenance = []
    for quarantine in pending:
        loss_id = quarantine['loss_id']
        disposition = db.execute('SELECT * FROM dispositions WHERE stream=? AND loss_id=?',
                                 (stream, loss_id)).fetchone()
        require(disposition is not None, 'quarantine_undisposed', loss_id=loss_id)
        entry = {'loss_id': loss_id, 'cutoff': disposition['cutoff'], 'outcome': disposition['outcome']}
        if disposition['outcome'] == 'preserved':
            supplement = one(db, 'SELECT * FROM supplements WHERE stream=? AND loss_id=?',
                             (stream, loss_id), 'supplement_missing')
            entry['digest'] = supplement['content_digest']
            entry['spans'] = json.loads(supplement['spans'])
        else:
            entry['shortfall'] = json.loads(disposition['detail'])['shortfall']
        provenance.append(entry)
    return provenance


def read_marker(root, fingerprint):
    marker_path = Path(root) / (fingerprint + '.dur')
    if not marker_path.exists():
        return None
    try:
        marker = json.loads(marker_path.read_text(encoding='utf-8'))
        size = marker['durable_size']
    except (OSError, ValueError, KeyError, TypeError) as failure:
        raise Rejected('marker_unreadable', fingerprint=fingerprint) from failure
    require(isinstance(size, int) and size >= 0 and marker.get('fingerprint') == fingerprint,
            'marker_identity_mismatch', fingerprint=fingerprint)
    return size


def collect_notes(db, stream, root):
    state = stream_row(db, stream)
    require(enabled(db, stream), 'preservation_not_enabled')
    notes = []
    for segment in rows(db, 'SELECT * FROM segments WHERE stream=? ORDER BY ordinal', (stream,)):
        size = read_marker(root, segment['fingerprint'])
        if size is None:
            continue
        last = db.execute('SELECT durable_size FROM durable_notes WHERE stream=? AND ordinal=? '
                          'ORDER BY seq DESC LIMIT 1', (stream, segment['ordinal'])).fetchone()
        if last is None or size > last['durable_size']:
            notes.append({'actor': state['reader'], 'ordinal': segment['ordinal'],
                          'fingerprint': segment['fingerprint'], 'durable_size': size})
    return notes


def collect_proofs(db, stream, loss_id, root):
    require(enabled(db, stream), 'preservation_not_enabled')
    proofs = []
    for ordinal, start, stop in quarantine_extent(db, stream, loss_id):
        fingerprint = segment_row(db, stream, ordinal)['fingerprint']
        try:
            with open(Path(root) / fingerprint, 'rb') as handle:
                handle.seek(start)
                content = handle.read(stop - start)
        except OSError as failure:
            raise Rejected('original_unreadable', fingerprint=fingerprint) from failure
        require(len(content) == stop - start, 'original_short', fingerprint=fingerprint)
        proofs.append({'ordinal': ordinal, 'fingerprint': fingerprint, 'start': start, 'stop': stop,
                       'digest': hashlib.sha256(content).hexdigest()})
    return proofs


def evidence(db, stream):
    preservation = enabled(db, stream)
    require(preservation is not None, 'preservation_not_enabled')
    root = preservation['root']
    pending = {}
    for quarantine in rows(db, 'SELECT loss_id FROM oversize_quarantines WHERE stream=? AND loss_id NOT IN '
                           '(SELECT loss_id FROM dispositions WHERE stream=?) ORDER BY loss_id',
                           (stream, stream)):
        try:
            pending[quarantine['loss_id']] = {'proofs': collect_proofs(db, stream, quarantine['loss_id'], root)}
        except Rejected as failure:
            pending[quarantine['loss_id']] = {'error': failure.result['code']}
    return {'stream': stream, 'root': root, 'notes': collect_notes(db, stream, root), 'quarantines': pending}
