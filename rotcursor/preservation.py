"""Quarantine preservation: durable original recovery and provenance sealing.

Two material cutoff policies select what an incident officer may admit as the
original of a quarantined oversize record:

* ``quarantine-cutoff``: only bytes durable in the runtime segments at the
  moment the quarantine actually committed are within bounds.
* ``newline-cutoff``: the original may be preserved up to the first line feed
  the collector actually crossed while framing the record.

The collector ledger (SQLite) and the runtime segment files are separate
persistence boundaries.  Every fact about a runtime file is genuinely read at
the command boundary and carried into the journal, so replaying the journal
never has to touch the files the writer is still using.
"""
import json
import re

from .segments import stream_row
from .store import digest, encode
from .validation import Rejected, choice, fields, ident, integer, one, principal, require, result

QUARANTINE_CUTOFF = 'quarantine-cutoff'
NEWLINE_CUTOFF = 'newline-cutoff'
CUTOFFS = (QUARANTINE_CUTOFF, NEWLINE_CUTOFF)

STATE_OPEN = 'open'
STATE_PRESERVED = 'preserved'
STATE_EXCLUDED = 'excluded'

POINT_QUARANTINE = 'quarantine'
POINT_CROSSING = 'crossing'
POINT_PRESERVE = 'preserve'

EXCLUDED_NOT_DURABLE = 'not_durable_at_cutoff'
EXCLUDED_OVER_BOUNDARY = 'over_boundary'

HEX64 = re.compile(r'[0-9a-fA-F]{64}')


def policy_row(db, stream):
    return db.execute('SELECT * FROM preservation_policies WHERE stream=?', (stream,)).fetchone()


def case_row(db, stream, loss_id):
    return one(db, 'SELECT * FROM oversize_cases WHERE stream=? AND loss_id=?',
               (stream, loss_id), 'unknown_oversize_case')


def open_cases(db, stream):
    return db.execute('SELECT loss_id FROM oversize_cases WHERE stream=? AND state=?',
                      (stream, STATE_OPEN)).fetchall()


def enable_preservation(db, request):
    actor, stream, cutoff = fields(request, 'actor', 'stream', 'cutoff')
    state = stream_row(db, stream)
    principal(actor, state['route_owner'])
    choice(cutoff, *CUTOFFS)
    existing = policy_row(db, stream)
    if existing is not None:
        require(existing['cutoff'] == cutoff, 'preservation_policy_exists', cutoff=existing['cutoff'])
        return result('preservation_already_enabled', stream=stream, cutoff=cutoff)
    db.execute('INSERT INTO preservation_policies VALUES (?, ?)', (stream, cutoff))
    return result('preservation_enabled', stream=stream, cutoff=cutoff)


def journal_sequence(db):
    return db.execute('SELECT sequence FROM journal_head WHERE singleton=1').fetchone()['sequence']


def open_case(db, stream, loss_id, cursor, spans_json, pending_hex, runtime):
    """Record the preservation side of an oversize quarantine, inside its txn."""
    policy = policy_row(db, stream)
    if policy is None:
        return None
    snapshot = authenticate_snapshot(db, stream, runtime, POINT_QUARANTINE)
    seq = journal_sequence(db)
    db.execute('INSERT INTO oversize_cases VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
               (stream, loss_id, policy['cutoff'], seq, cursor.ordinal, cursor.offset, spans_json,
                pending_hex, STATE_OPEN, None, None))
    envelope = {'seq': snapshot['seq'], 'segments': snapshot['segments']}
    db.execute('INSERT INTO oversize_evidence VALUES (?, ?, ?, ?, ?, ?)',
               (stream, loss_id, POINT_QUARANTINE, seq, encode(envelope), seq))
    return policy['cutoff']


def fingerprints(db, stream):
    return {row['fingerprint']: row['ordinal'] for row in
            db.execute('SELECT ordinal, fingerprint FROM segments WHERE stream=?', (stream,))}


def authenticate_snapshot(db, stream, snapshot, point):
    """Validate a runtime durability snapshot's structure and segment paths."""
    require(isinstance(snapshot, dict), 'invalid_runtime_snapshot', point=point)
    require(set(snapshot) == {'seq', 'segments'}, 'invalid_runtime_snapshot', point=point)
    integer(snapshot['seq'], 1)
    recorded = snapshot['segments']
    require(isinstance(recorded, list) and recorded, 'invalid_runtime_snapshot', point=point)
    known = fingerprints(db, stream)
    normalized = []
    for item in recorded:
        require(isinstance(item, dict) and set(item) == {'fingerprint', 'path', 'size', 'digest'},
                'invalid_runtime_snapshot', point=point)
        fingerprint = ident(item['fingerprint'])
        require(isinstance(item['path'], str) and item['path'], 'invalid_runtime_snapshot', point=point)
        size = integer(item['size'], 0)
        require(isinstance(item['digest'], str) and HEX64.fullmatch(item['digest']),
                'invalid_runtime_snapshot', point=point)
        require(fingerprint in known, 'runtime_identity_unknown', fingerprint=fingerprint, point=point)
        normalized.append({'ordinal': known[fingerprint], 'fingerprint': fingerprint,
                           'path': item['path'], 'size': size, 'digest': item['digest'].lower()})
    normalized.sort(key=lambda item: item['ordinal'])
    return {'seq': snapshot['seq'], 'segments': normalized}


def evidence_at(db, stream, loss_id, point):
    row = db.execute('SELECT * FROM oversize_evidence WHERE stream=? AND loss_id=? AND point=?',
                     (stream, loss_id, point)).fetchone()
    return None if row is None else json.loads(row['segments'])


def merge_spans(spans):
    merged = []
    for ordinal, start, stop in spans:
        if merged and merged[-1][0] == ordinal and merged[-1][2] == start:
            merged[-1][2] = stop
        else:
            merged.append([ordinal, start, stop])
    return merged


def observed_spans(db, stream, ordinal, start, stop):
    rows = db.execute('SELECT start, stop FROM chunks WHERE stream=? AND ordinal=? AND start<? AND stop>? '
                      'ORDER BY start', (stream, ordinal, stop, start)).fetchall()
    covered = merge_spans([[ordinal, row['start'], row['stop']] for row in rows])
    require(covered and covered[0][1] <= start and covered[-1][2] >= stop,
            'original_not_observed', ordinal=ordinal, start=start, stop=stop)
    cursor = start
    for seg_ordinal, seg_start, seg_stop in covered:
        require(seg_ordinal == ordinal and seg_start <= cursor, 'original_not_observed',
                ordinal=ordinal, start=start, stop=stop)
        cursor = max(cursor, seg_stop)
    require(cursor >= stop, 'original_not_observed', ordinal=ordinal, start=start, stop=stop)
    return covered


def observed_bytes(db, stream, ordinal, start, stop):
    observed_spans(db, stream, ordinal, start, stop)
    chunks = db.execute('SELECT start, stop, bytes_hex FROM chunks WHERE stream=? AND ordinal=? '
                        'AND start<? AND stop>? ORDER BY start', (stream, ordinal, stop, start)).fetchall()
    data = bytearray()
    cursor = start
    for row in chunks:
        lo, hi = row['start'], row['stop']
        if hi <= cursor:
            continue
        require(lo <= cursor, 'original_not_observed', ordinal=ordinal, start=start, stop=stop)
        block = bytes.fromhex(row['bytes_hex'])
        data += block[max(0, cursor - lo):stop - lo]
        cursor = max(cursor, hi)
        if cursor >= stop:
            break
    require(cursor >= stop and len(data) == stop - start, 'original_not_observed',
            ordinal=ordinal, start=start, stop=stop)
    return bytes(data)


def continuation(db, stream, ordinal, offset):
    """Walk observed chunks from the quarantine cursor to the first observed LF.

    Returns the spans clipped to end just after that LF and its position.
    """
    head = db.execute('SELECT head, closed FROM streams WHERE stream=?', (stream,)).fetchone()
    current_ordinal, current_offset = ordinal, offset
    spans = []
    while True:
        segment = one(db, 'SELECT * FROM segments WHERE stream=? AND ordinal=?',
                      (stream, current_ordinal), 'unknown_segment')
        rows = db.execute('SELECT start, stop, bytes_hex FROM chunks WHERE stream=? AND ordinal=? '
                          'AND stop>? ORDER BY start', (stream, current_ordinal, current_offset)).fetchall()
        for row in rows:
            lo = max(row['start'], current_offset)
            block = bytes.fromhex(row['bytes_hex'])[lo - row['start']:row['stop'] - row['start']]
            found = block.find(b'\n')
            if found != -1:
                newline_offset = lo + found
                spans.append([current_ordinal, current_offset, newline_offset + 1])
                return merge_spans(spans), current_ordinal, newline_offset
            spans.append([current_ordinal, lo, row['stop']])
            current_offset = row['stop']
        if segment['final_size'] is None:
            require(current_ordinal >= head['head'], 'crossing_waits_for_extent')
            break
        if current_ordinal >= head['head']:
            break
        current_ordinal += 1
        current_offset = 0
    return merge_spans(spans), None, None


def record_spans(db, stream, case):
    """Full spans of the quarantined record, clipped at its first observed LF."""
    prefix = [list(span) for span in json.loads(case['spans'])]
    tail, newline_ordinal, newline_offset = continuation(db, stream, case['ordinal'], case['offset'])
    return merge_spans(prefix + tail), newline_ordinal, newline_offset


def snapshot_entry(snapshot, ordinal):
    return next((item for item in snapshot['segments'] if item['ordinal'] == ordinal), None)


def note_crossing(db, request):
    actor, stream, loss_id, runtime = fields(request, 'actor', 'stream', 'loss_id', 'runtime')
    principal(actor, stream_row(db, stream)['incident_officer'])
    ident(loss_id)
    case = case_row(db, stream, loss_id)
    require(case['state'] == STATE_OPEN, 'oversize_case_resolved', state=case['state'])
    require(case['cutoff'] == NEWLINE_CUTOFF, 'crossing_note_needs_newline_cutoff')
    existing = db.execute('SELECT 1 FROM oversize_evidence WHERE stream=? AND loss_id=? AND point=?',
                          (stream, loss_id, POINT_CROSSING)).fetchone()
    require(existing is None, 'crossing_already_noted')
    snapshot = authenticate_snapshot(db, stream, runtime, POINT_CROSSING)
    _, newline_ordinal, newline_offset = continuation(db, stream, case['ordinal'], case['offset'])
    require(newline_ordinal is not None, 'newline_not_crossed')
    entry = snapshot_entry(snapshot, newline_ordinal)
    require(entry is not None, 'runtime_evidence_missing', ordinal=newline_ordinal)
    durable = entry['size'] >= newline_offset + 1
    seq = journal_sequence(db)
    envelope = {'seq': snapshot['seq'], 'segments': snapshot['segments'],
                'newline': [newline_ordinal, newline_offset], 'durable': durable}
    db.execute('INSERT INTO oversize_evidence VALUES (?, ?, ?, ?, ?, ?)',
               (stream, loss_id, POINT_CROSSING, snapshot['seq'], encode(envelope), seq))
    return result('crossing_noted', loss_id=loss_id, ordinal=newline_ordinal, offset=newline_offset,
                  runtime_seq=snapshot['seq'], durable=durable)


def reads_payload(db, stream, reads):
    """Verify aligned range reads against the ledger and return their bytes."""
    require(isinstance(reads, list) and reads, 'invalid_range_reads')
    pieces = []
    for item in reads:
        require(isinstance(item, dict) and set(item) == {'ordinal', 'start', 'stop', 'data_hex'},
                'invalid_range_reads')
        ordinal = integer(item['ordinal'])
        start = integer(item['start'])
        stop = integer(item['stop'], start + 1)
        try:
            data = bytes.fromhex(item['data_hex'])
        except ValueError:
            raise Rejected('invalid_range_reads')
        require(len(data) == stop - start, 'invalid_range_reads')
        expected = observed_bytes(db, stream, ordinal, start, stop)
        require(data == expected, 'range_read_mismatch', ordinal=ordinal, start=start, stop=stop)
        pieces.append((ordinal, start, stop, data))
    return pieces


def exclude_case(db, case, reason, seq):
    db.execute('UPDATE oversize_cases SET state=?, reason=? WHERE stream=? AND loss_id=?',
               (STATE_EXCLUDED, reason, case['stream'], case['loss_id']))
    envelope = {'reason': reason, 'journal_seq': seq}
    db.execute('INSERT INTO oversize_evidence VALUES (?, ?, ?, ?, ?, ?)',
               (case['stream'], case['loss_id'], POINT_PRESERVE, seq, encode(envelope), seq))


def preserve_oversize(db, request):
    actor, stream, loss_id, runtime, reads = fields(
        request, 'actor', 'stream', 'loss_id', 'runtime', 'reads')
    principal(actor, stream_row(db, stream)['incident_officer'])
    ident(loss_id)
    case = case_row(db, stream, loss_id)
    require(case['state'] == STATE_OPEN, 'oversize_case_resolved', state=case['state'])
    snapshot = authenticate_snapshot(db, stream, runtime, POINT_PRESERVE)
    seq = journal_sequence(db)
    spans, newline_ordinal, newline_offset = record_spans(db, stream, case)
    require(newline_ordinal is not None, 'newline_not_observed')
    pieces = reads_payload(db, stream, reads)
    read_spans = merge_spans([[ordinal, start, stop] for ordinal, start, stop, _ in pieces])
    require(read_spans == spans, 'reads_must_match_original', spans=spans)
    payload = b''.join(data for _, _, _, data in pieces)
    require(len(payload) == sum(stop - start for _, start, stop in spans), 'reads_must_match_original')
    require(payload[-1:] == b'\n', 'original_must_end_in_newline')
    require(payload.find(b'\n') == len(payload) - 1, 'original_must_have_single_newline')

    if case['cutoff'] == QUARANTINE_CUTOFF:
        quarantine = evidence_at(db, stream, loss_id, POINT_QUARANTINE)
        require(quarantine is not None, 'quarantine_evidence_missing')
        for seg_ordinal, start, stop in spans:
            entry = snapshot_entry(quarantine, seg_ordinal)
            require(entry is not None, 'runtime_evidence_missing', ordinal=seg_ordinal)
            if entry['size'] < stop:
                exclude_case(db, case, EXCLUDED_NOT_DURABLE, seq)
                return result('original_excluded', loss_id=loss_id, reason=EXCLUDED_NOT_DURABLE,
                              ordinal=seg_ordinal, durable=entry['size'], required=stop)
    else:
        crossing = evidence_at(db, stream, loss_id, POINT_CROSSING)
        require(crossing is not None, 'crossing_evidence_missing')
        require(crossing.get('newline') == [newline_ordinal, newline_offset], 'crossing_boundary_changed')
        if not crossing.get('durable'):
            exclude_case(db, case, EXCLUDED_OVER_BOUNDARY, seq)
            return result('original_excluded', loss_id=loss_id, reason=EXCLUDED_OVER_BOUNDARY,
                          ordinal=newline_ordinal, required=newline_offset + 1)
        for seg_ordinal, start, stop in spans:
            entry = snapshot_entry(snapshot, seg_ordinal)
            require(entry is not None, 'runtime_evidence_missing', ordinal=seg_ordinal)
            require(entry['size'] >= stop, 'runtime_evidence_missing', ordinal=seg_ordinal, required=stop)

    checksum = digest([stream, loss_id, spans, payload.hex()])
    db.execute('INSERT INTO preservation_pieces VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
               (stream, loss_id, payload.hex(), encode(spans), len(payload), checksum,
                newline_ordinal, newline_offset, seq))
    db.execute('UPDATE oversize_cases SET state=? WHERE stream=? AND loss_id=?',
               (STATE_PRESERVED, stream, loss_id))
    db.execute('INSERT INTO oversize_evidence VALUES (?, ?, ?, ?, ?, ?)',
               (stream, loss_id, POINT_PRESERVE, snapshot['seq'], encode(
                   {'seq': snapshot['seq'], 'segments': snapshot['segments']}), seq))
    return result('original_preserved', loss_id=loss_id, byte_length=len(payload), digest=checksum,
                  newline_ordinal=newline_ordinal, newline_offset=newline_offset, spans=spans)


def seal_summary(db, stream, loss_ids):
    entries = []
    for loss_id in loss_ids:
        case = case_row(db, stream, loss_id)
        entry = {'loss_id': loss_id, 'state': case['state']}
        if case['state'] == STATE_PRESERVED:
            piece = one(db, 'SELECT * FROM preservation_pieces WHERE stream=? AND loss_id=?',
                        (stream, loss_id), 'preservation_piece_missing')
            entry['piece_digest'] = piece['piece_digest']
            entry['spans'] = json.loads(piece['spans'])
            entry['byte_length'] = piece['byte_length']
        else:
            entry['reason'] = case['reason']
        entries.append(entry)
    return entries


def bind_seal(db, stream, seal_id):
    cases = [row['loss_id'] for row in db.execute(
        'SELECT loss_id FROM oversize_cases WHERE stream=? ORDER BY quarantine_seq', (stream,))]
    if not cases:
        return []
    undisposed = [row['loss_id'] for row in open_cases(db, stream)]
    require(not undisposed, 'quarantine_undisposed', loss_ids=undisposed)
    summary = seal_summary(db, stream, cases)
    for entry in summary:
        db.execute('INSERT INTO seal_preservation VALUES (?, ?, ?, ?, ?, ?)',
                   (stream, seal_id, entry['loss_id'], entry['state'], entry.get('reason'),
                    entry.get('piece_digest')))
        db.execute('UPDATE oversize_cases SET seal=? WHERE stream=? AND loss_id=?',
                   (seal_id, stream, entry['loss_id']))
    return summary
