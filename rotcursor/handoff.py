"""Fenced shipment offers, explicit takeover and independent delivery receipts."""
from .archive import archive_position, manifest
from .routes import LIVE_IF_AUTHORIZED, current_route, route_revision
from .segments import stream_row
from .store import digest
from .validation import fields, ident, integer, one, principal, require, result

MAX_LEASE = 3600


def checkpoint(db, stream):
    current = db.execute('SELECT * FROM shipment_heads WHERE stream=?', (stream,)).fetchone()
    return current or {'through_line': 0, 'logical_tick': 0, 'open_batch': None}


def save_checkpoint(db, stream, through, tick, batch):
    db.execute('INSERT INTO shipment_heads VALUES (?, ?, ?, ?) ON CONFLICT(stream) DO UPDATE SET '
               'through_line=excluded.through_line, logical_tick=excluded.logical_tick, '
               'open_batch=excluded.open_batch', (stream, through, tick, batch))


def offer_basis(db, stream, route, through, now, lease):
    archived, _ = archive_position(db, stream)
    if through <= archived:
        return 'sealed', now + lease
    require(route['policy'] == LIVE_IF_AUTHORIZED, 'archive_pending', through=archived)
    permit = db.execute('SELECT * FROM live_permits WHERE stream=? AND revision=?',
                        (stream, route['revision'])).fetchone()
    require(permit is not None and permit['through_line'] >= through, 'live_scope_missing', through=through)
    require(now < permit['expires'], 'live_permit_expired', expires=permit['expires'])
    return 'live', min(now + lease, permit['expires'])


def offer(db, request):
    actor, stream, batch, revision, expected, through, now, lease = fields(
        request, 'actor', 'stream', 'batch', 'revision', 'expected_through', 'through', 'now', 'lease')
    principal(actor, stream_row(db, stream)['dispatcher'])
    ident(batch)
    mark = checkpoint(db, stream)
    require(integer(expected) == mark['through_line'], 'stale_shipment_head', through=mark['through_line'])
    integer(now, mark['logical_tick'])
    integer(lease, 1, MAX_LEASE)
    route = current_route(db, stream)
    require(route is not None and route['revision'] == integer(revision, 1), 'stale_route')
    require(mark['open_batch'] is None, 'handoff_already_open', batch=mark['open_batch'])
    require(db.execute('SELECT 1 FROM handoffs WHERE stream=? AND batch=?', (stream, batch)).fetchone()
            is None, 'batch_exists')
    first = expected + 1
    records = manifest(db, stream, first, through)
    basis, until = offer_basis(db, stream, route, through, now, lease)
    checksum = digest([stream, batch, revision, route['receiver'], records])
    db.execute('INSERT INTO handoffs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
               (stream, batch, revision, first, through, checksum, basis, route['receiver'], 1, until, 'open'))
    save_checkpoint(db, stream, expected, now, batch)
    return result('offered', batch=batch, basis=basis, first=first, through=through, digest=checksum,
                  receiver=route['receiver'], fence=1, lease_until=until)


def open_handoff(db, stream, batch, fence, mark):
    row = one(db, 'SELECT * FROM handoffs WHERE stream=? AND batch=?', (stream, ident(batch)), 'unknown_handoff')
    require(row['state'] == 'open' and mark['open_batch'] == batch, 'handoff_already_resolved')
    require(integer(fence, 1) == row['fence'], 'stale_fence', fence=row['fence'])
    return row


def takeover(db, request):
    actor, stream, batch, fence, now, lease = fields(request, 'actor', 'stream', 'batch', 'fence', 'now', 'lease')
    principal(actor, stream_row(db, stream)['dispatcher'])
    mark = checkpoint(db, stream)
    row = open_handoff(db, stream, batch, fence, mark)
    integer(now, mark['logical_tick'])
    integer(lease, 1, MAX_LEASE)
    require(now >= row['lease_until'], 'handoff_lease_active', lease_until=row['lease_until'])
    basis, until = offer_basis(db, stream, route_revision(db, stream, row['revision']), row['through_line'], now, lease)
    db.execute('UPDATE handoffs SET fence=?, lease_until=?, basis=? WHERE stream=? AND batch=?',
               (fence + 1, until, basis, stream, batch))
    save_checkpoint(db, stream, mark['through_line'], now, batch)
    return result('reoffered', batch=batch, digest=row['manifest_digest'], basis=basis, fence=fence + 1,
                  lease_until=until, receiver=row['receiver'])


def receipt_seal(stream, batch, receiver, through, checksum):
    """Seal a local receiver produces only after a genuinely completed save."""
    return digest(['receiver-receipt', stream, batch, receiver, through, checksum])


def acknowledge(db, request):
    required = {'actor', 'stream', 'batch', 'fence', 'now', 'digest'}
    require(isinstance(request, dict) and required <= set(request) <= required | {'delivery'},
            'invalid_fields', expected=tuple(sorted(required)))
    actor, stream, batch, fence, now, checksum = (
        request['actor'], request['stream'], request['batch'], request['fence'], request['now'], request['digest'])
    stream_row(db, stream)
    mark = checkpoint(db, stream)
    row = open_handoff(db, stream, batch, fence, mark)
    principal(actor, row['receiver'])
    integer(now, mark['logical_tick'])
    require(now < row['lease_until'], 'handoff_lease_expired', lease_until=row['lease_until'])
    require(checksum == row['manifest_digest'], 'receipt_digest_mismatch')
    if 'delivery' in request:
        evidence = request['delivery']
        require(isinstance(evidence, dict) and set(evidence) ==
                {'batch', 'receiver', 'through_line', 'digest', 'seal'},
                'invalid_delivery_evidence')
        require(evidence['batch'] == batch and evidence['receiver'] == actor
                and evidence['digest'] == checksum, 'delivery_evidence_mismatch')
        require(integer(evidence['through_line']) == row['through_line'], 'delivery_evidence_mismatch')
        require(isinstance(evidence['seal'], str) and evidence['seal'] ==
                receipt_seal(stream, batch, actor, row['through_line'], checksum),
                'delivery_evidence_mismatch')
        db.execute('INSERT INTO receiver_receipts VALUES (?, ?, ?, ?, ?, ?)',
                   (stream, batch, actor, row['through_line'], checksum, evidence['seal']))
    db.execute('INSERT INTO shipment_receipts VALUES (?, ?, ?, ?, ?, ?)', (stream, batch, fence, actor, checksum, now))
    db.execute("UPDATE handoffs SET state='delivered' WHERE stream=? AND batch=?", (stream, batch))
    save_checkpoint(db, stream, row['through_line'], now, None)
    return result('delivered', batch=batch, through=row['through_line'], digest=checksum, fence=fence)
