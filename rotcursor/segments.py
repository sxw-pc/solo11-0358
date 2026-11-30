"""Runtime segment identity, rotation boundaries, and immutable observed bytes."""
from .validation import fields, ident, integer, one, path, principal, require, result

MAX_CHUNK = 65536


def stream_row(db, stream):
    return one(db, 'SELECT * FROM streams WHERE stream = ?', (ident(stream),), 'unknown_stream')


def segment_row(db, stream, ordinal):
    return one(db, 'SELECT * FROM segments WHERE stream = ? AND ordinal = ?',
               (stream, ordinal), 'unknown_segment')


def register(db, request):
    optional = ('preserve',) if isinstance(request, dict) and 'preserve' in request else ()
    stream, fingerprint, writer, reader, archivist, dispatcher, incident, owner, risk, *extra = fields(
        request, 'stream', 'fingerprint', 'writer', 'reader', 'archivist', 'dispatcher', 'incident',
        'owner', 'risk', *optional)
    values = tuple(map(ident, (stream, writer, reader, archivist, dispatcher, incident, owner, risk)))
    require(len(set(values[1:])) == 7, 'roles_must_be_independent')
    require(db.execute('SELECT 1 FROM streams WHERE stream = ?', (stream,)).fetchone() is None,
            'stream_exists')
    db.execute('INSERT INTO streams (stream, writer, reader, archive_officer, dispatcher, incident_officer, '
               'route_owner, risk_officer) VALUES (?, ?, ?, ?, ?, ?, ?, ?)', values)
    db.execute('INSERT INTO segments VALUES (?, 0, ?, NULL)', (stream, ident(fingerprint)))
    db.execute('INSERT INTO cursors (stream) VALUES (?)', (stream,))
    if optional:
        db.execute('INSERT INTO preservation VALUES (?, ?)', (stream, path(extra[0])))
    return result('registered', stream=stream, ordinal=0, fingerprint=fingerprint)


def seal_segment(db, stream, ordinal, size):
    furthest = db.execute('SELECT COALESCE(MAX(stop), 0) FROM chunks WHERE stream = ? AND ordinal = ?',
                         (stream, ordinal)).fetchone()[0]
    require(size >= furthest, 'rotation_truncates_evidence', observed_end=furthest)
    db.execute('UPDATE segments SET final_size = ? WHERE stream = ? AND ordinal = ?',
               (size, stream, ordinal))


def boundary(db, request, terminal):
    keys = ('actor', 'stream', 'ordinal', 'fingerprint', 'size')
    if terminal:
        actor, stream, ordinal, fingerprint, size = fields(request, *keys)
    else:
        actor, stream, ordinal, fingerprint, size, successor = fields(request, *keys, 'successor')
        ident(successor)
    state = stream_row(db, stream)
    principal(actor, state['writer'])
    integer(ordinal, high=2**31 - 2)
    integer(size)
    require(not state['closed'] and state['head'] == ordinal, 'stale_rotation', head=state['head'])
    old = segment_row(db, stream, ordinal)
    require(old['fingerprint'] == fingerprint, 'rotation_identity_conflict')
    seal_segment(db, stream, ordinal, size)
    if terminal:
        db.execute('UPDATE streams SET closed = 1 WHERE stream = ?', (stream,))
        return result('closed', ordinal=ordinal, final_size=size)
    require(db.execute('SELECT 1 FROM segments WHERE stream = ? AND fingerprint = ?',
                       (stream, successor)).fetchone() is None, 'reused_fingerprint')
    db.execute('INSERT INTO segments VALUES (?, ?, ?, NULL)', (stream, ordinal + 1, successor))
    db.execute('UPDATE streams SET head = ? WHERE stream = ?', (ordinal + 1, stream))
    return result('rotated', retired=ordinal, final_size=size, successor=ordinal + 1)


def rotate(db, request):
    return boundary(db, request, terminal=False)


def close(db, request):
    return boundary(db, request, terminal=True)


def parse_bytes(value):
    require(isinstance(value, str) and 0 < len(value) <= MAX_CHUNK * 2, 'invalid_chunk_size')
    try:
        data = bytes.fromhex(value)
    except ValueError:
        require(False, 'invalid_chunk_hex')
    require(len(data) * 2 == len(value), 'invalid_chunk_hex')
    return data


def novel_intervals(existing, start, data):
    stop = start + len(data)
    unseen = start
    additions = []
    for old in existing:
        previous = bytes.fromhex(old['bytes_hex'])
        lo, hi = max(start, old['start']), min(stop, old['stop'])
        require(previous[lo - old['start']:hi - old['start']] == data[lo - start:hi - start],
                'conflicting_observation', start=lo, stop=hi)
        if unseen < lo:
            additions.append((unseen, lo, data[unseen - start:lo - start].hex()))
        unseen = max(unseen, hi)
    if unseen < stop:
        additions.append((unseen, stop, data[unseen - start:].hex()))
    return additions


def ingest(db, request):
    actor, stream, ordinal, fingerprint, start, value = fields(
        request, 'actor', 'stream', 'ordinal', 'fingerprint', 'start', 'data_hex')
    state = stream_row(db, stream)
    principal(actor, state['reader'])
    segment = segment_row(db, stream, integer(ordinal))
    require(fingerprint == segment['fingerprint'], 'observation_identity_conflict')
    integer(start)
    data = parse_bytes(value)
    stop = integer(start + len(data))
    require(segment['final_size'] is None or stop <= segment['final_size'], 'past_rotation_boundary')
    skipped = db.execute('SELECT 1 FROM losses WHERE stream=? AND ordinal=? AND start<? AND stop>?',
                         (stream, ordinal, stop, start)).fetchone()
    require(skipped is None, 'observation_crosses_final_loss')
    overlapping = db.execute('SELECT * FROM chunks WHERE stream=? AND ordinal=? AND start<? AND stop>? '
                             'ORDER BY start', (stream, ordinal, stop, start)).fetchall()
    additions = novel_intervals(overlapping, start, data)
    db.executemany('INSERT INTO chunks VALUES (?, ?, ?, ?, ?)',
                   [(stream, ordinal, lo, hi, hex_bytes) for lo, hi, hex_bytes in additions])
    return result('observed' if additions else 'duplicate', ordinal=ordinal, start=start, stop=stop,
                  added=sum(hi - lo for lo, hi, _ in additions))
