"""A receiver's read-only wire packet, checked against the recorded offer.

The ordinary packet carries the full hexadecimal record bodies.  When a
receiver already holds bytes from a packet it has genuinely signed for, it may
attach candidate ranges; :func:`range_packet` then emits only the body bytes
the receiver cannot source locally while keeping the same envelope, records,
line numbers, spans and manifest digest as the ordinary packet.
"""
import hashlib

from .archive import manifest
from .handoff import checkpoint, open_handoff
from .store import digest
from .validation import integer, principal, require, result


def byte_digest(data):
    """Plain sha256 over raw bytes, the same hash the receiver stores locally."""
    return hashlib.sha256(data).hexdigest()


def packet(db, stream, batch, fence, actor, now):
    mark = checkpoint(db, stream)
    row = open_handoff(db, stream, batch, fence, mark)
    principal(actor, row['receiver'])
    integer(now, mark['logical_tick'])
    require(now < row['lease_until'], 'handoff_lease_expired', lease_until=row['lease_until'])
    records = manifest(db, stream, row['start_line'], row['through_line'])
    calculated = digest([stream, batch, row['revision'], actor, records])
    require(calculated == row['manifest_digest'], 'handoff_manifest_inconsistent')
    return result('packet', stream=stream, batch=batch, fence=fence, digest=calculated,
                  revision=row['revision'], records=records)


def _delivered_through(db, stream, batch):
    row = db.execute('SELECT through_line FROM shipment_heads WHERE stream=?', (stream,)).fetchone()
    head = row['through_line'] if row else 0
    delivered = db.execute("SELECT 1 FROM handoffs WHERE stream=? AND batch=? AND state='delivered'",
                           (stream, batch)).fetchone()
    require(delivered is not None, 'unknown_source_batch', batch=batch, delivered_through=head)
    return head


def _payloads(records):
    return {row['number']: bytes.fromhex(row['payload_hex']) for row in records}


def range_plan(records, ranges, delivered_through):
    """Resolve receiver candidate ranges against the real record bodies.

    Each candidate names a target record offset span, the already delivered
    source batch and line, and the sha256 of both the source material and the
    expected target slice.  Nothing here searches for bytes: the receiver
    reports the placement, and the sender only verifies the claimed bytes
    against the stored payloads.
    """
    bodies = _payloads(records)
    plans = {}
    for entry in ranges:
        require(isinstance(entry, dict), 'invalid_range_entry')
        keys = ('line', 'start', 'stop', 'source_batch', 'source_line', 'source_start', 'sha256')
        require(set(entry) == set(keys), 'invalid_range_entry', expected=keys)
        line = integer(entry['line'])
        require(line in bodies, 'range_out_of_bounds', line=line)
        start, stop = integer(entry['start']), integer(entry['stop'], entry['start'] + 1)
        require(0 <= start < stop <= len(bodies[line]), 'range_out_of_bounds', line=line, length=len(bodies[line]))
        source_batch = entry['source_batch']
        source_line = integer(entry['source_line'])
        source_start = integer(entry['source_start'])
        require(isinstance(entry['sha256'], str), 'invalid_range_digest')
        claimed = entry['sha256'].lower()
        target_digest = byte_digest(bodies[line][start:stop])
        require(claimed == target_digest, 'range_digest_mismatch', line=line, start=start, stop=stop)
        require(source_line <= delivered_through, 'source_not_acknowledged', source_line=source_line)
        plans.setdefault(line, []).append({
            'start': start, 'stop': stop, 'source_batch': source_batch, 'source_line': source_line,
            'source_start': source_start, 'sha256': claimed})
    parts = {}
    for line, body in bodies.items():
        entries = sorted(plans.get(line, ()), key=lambda item: item['start'])
        line_parts = []
        cursor = 0
        for entry in entries:
            require(cursor <= entry['start'], 'range_overlap', line=line)
            if entry['start'] > cursor:
                line_parts.append({'kind': 'literal', 'start': cursor, 'stop': entry['start'],
                                   'hex': body[cursor:entry['start']].hex()})
            line_parts.append({'kind': 'reference', 'start': entry['start'], 'stop': entry['stop'],
                               'source_batch': entry['source_batch'], 'source_line': entry['source_line'],
                               'source_start': entry['source_start'], 'sha256': entry['sha256']})
            cursor = entry['stop']
        if cursor < len(body):
            line_parts.append({'kind': 'literal', 'start': cursor, 'stop': len(body),
                               'hex': body[cursor:].hex()})
        parts[line] = line_parts
    return parts


def range_packet(db, stream, batch, fence, actor, now, ranges):
    """Full packet envelope plus a reuse plan; ordinary fields stay identical."""
    ordinary = packet(db, stream, batch, fence, actor, now)
    if not ranges:
        return ordinary
    mark = checkpoint(db, stream)
    source_batches = {entry['source_batch'] for entry in ranges}
    delivered = max((_delivered_through(db, stream, name) for name in source_batches), default=mark['through_line'])
    parts = range_plan(ordinary['records'], ranges, delivered)
    return {'status': 'range_packet', 'stream': stream, 'batch': batch, 'fence': fence,
            'digest': ordinary['digest'], 'revision': ordinary['revision'],
            'records': [{'number': row['number'], 'spans': row['spans']} for row in ordinary['records']],
            'parts': parts}


def wire_message(range_result):
    """Split a packet into a small JSON header and the raw literal body.

    The header holds the envelope, spans, range table and literal placement;
    the blob concatenates the literal bodies in line/offset order so the
    transfer can be streamed instead of inflating hexadecimal payloads.  An
    ordinary (non-reuse) packet is handled by treating every whole record as a
    single literal, which keeps the two packet shapes wire-compatible.
    """
    header = {key: value for key, value in range_result.items() if key != 'parts'}
    body = bytearray()
    plan = {}
    if 'parts' in range_result:
        for line in sorted(range_result['parts']):
            line_plan = []
            for part in range_result['parts'][line]:
                item = {key: value for key, value in part.items() if key != 'hex'}
                if part['kind'] == 'literal':
                    blob = bytes.fromhex(part['hex'])
                    item['body_start'] = len(body)
                    item['body_stop'] = len(body) + len(blob)
                    body.extend(blob)
                line_plan.append(item)
            plan[str(line)] = line_plan
    else:
        for row in range_result['records']:
            blob = bytes.fromhex(row['payload_hex'])
            plan[str(row['number'])] = [{
                'kind': 'literal', 'start': 0, 'stop': len(blob),
                'body_start': len(body), 'body_stop': len(body) + len(blob)}]
            body.extend(blob)
        header['records'] = [{'number': row['number'], 'spans': row['spans']}
                             for row in range_result['records']]
    header['plan'] = plan
    return header, bytes(body)


def wire_size(range_result):
    header, body = wire_message(range_result)
    from .store import encode
    return len(encode(header).encode('ascii')) + len(body)
