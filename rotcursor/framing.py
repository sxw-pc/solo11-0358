"""Byte cursor, line provenance, and explicit loss recovery."""
from dataclasses import dataclass, field
import json

from . import preservation
from .segments import segment_row, stream_row
from .store import encode
from .validation import fields, ident, integer, one, principal, require, result

MAX_LINE = 262144
MAX_SCAN = 262144


@dataclass
class Cursor:
    ordinal: int
    offset: int
    next_line: int
    pending: bytes
    spans: list
    discard: bool
    finished: bool
    new_lines: list = field(default_factory=list)

    @classmethod
    def load(cls, db, stream):
        row = one(db, 'SELECT * FROM cursors WHERE stream = ?', (stream,), 'unknown_cursor')
        return cls(row['ordinal'], row['offset'], row['next_line'], bytes.fromhex(row['pending_hex']),
                   json.loads(row['spans']), bool(row['discard']), bool(row['finished']))

    def save(self, db, stream):
        db.execute('UPDATE cursors SET ordinal=?, offset=?, next_line=?, pending_hex=?, spans=?, '
                   'discard=?, finished=? WHERE stream=?',
                   (self.ordinal, self.offset, self.next_line, self.pending.hex(), encode(self.spans),
                    int(self.discard), int(self.finished), stream))
        db.executemany('INSERT INTO lines VALUES (?, ?, ?, ?)',
                       [(stream, *line) for line in self.new_lines])

    def append(self, data):
        stop = self.offset + len(data)
        if self.spans and self.spans[-1][:1] == [self.ordinal] and self.spans[-1][2] == self.offset:
            self.spans[-1][2] = stop
        else:
            self.spans.append([self.ordinal, self.offset, stop])
        self.offset = stop
        self.pending += data

    def consume(self, data):
        consumed = 0
        while consumed < len(data):
            newline = data.find(b'\n', consumed)
            stop = len(data) if newline == -1 else newline + 1
            part = data[consumed:stop]
            if self.discard:
                self.offset += len(part)
                self.discard = newline == -1
            else:
                if len(self.pending) + len(part) > MAX_LINE:
                    return consumed, 'line_limit'
                self.append(part)
                if newline != -1:
                    self.new_lines.append((self.next_line, self.pending.hex(), encode(self.spans)))
                    self.next_line += 1
                    self.pending, self.spans = b'', []
            consumed = stop
        return consumed, None


def current_chunk(db, stream, cursor):
    return db.execute('SELECT start, stop, bytes_hex FROM chunks WHERE stream=? AND ordinal=? '
                      'AND start<=? AND stop>? ORDER BY start DESC LIMIT 1',
                      (stream, cursor.ordinal, cursor.offset, cursor.offset)).fetchone()


def quarantine(db, stream, loss_id, cursor, stop, reason):
    db.execute('INSERT INTO losses VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
               (stream, loss_id, cursor.ordinal, cursor.offset, stop, reason,
                cursor.pending.hex(), encode(cursor.spans)))
    cursor.offset = stop
    cursor.pending, cursor.spans = b'', []
    cursor.discard = True


def end_status(db, stream, state, cursor, segment):
    if cursor.offset != segment['final_size']:
        return None
    if cursor.ordinal < state['head']:
        cursor.ordinal += 1
        cursor.offset = 0
        return 'advance'
    if state['closed']:
        if cursor.pending:
            quarantine(db, stream, f'@terminal:{cursor.ordinal}', cursor, cursor.offset, 'terminal_fragment')
        cursor.finished = True
        cursor.discard = False
        return 'finished'
    return None


def scan(db, request):
    actor, stream, expected_ordinal, expected_offset, budget = fields(
        request, 'actor', 'stream', 'ordinal', 'offset', 'budget')
    state = stream_row(db, stream)
    principal(actor, state['reader'])
    remaining = integer(budget, 1, MAX_SCAN)
    cursor = Cursor.load(db, stream)
    require((integer(expected_ordinal), integer(expected_offset)) == (cursor.ordinal, cursor.offset),
            'stale_cursor', ordinal=cursor.ordinal, offset=cursor.offset)
    status = 'finished' if cursor.finished else 'budget_exhausted'
    while not cursor.finished:
        segment = segment_row(db, stream, cursor.ordinal)
        reached = end_status(db, stream, state, cursor, segment)
        if reached == 'advance':
            continue
        if reached == 'finished':
            status = reached
            break
        if remaining == 0:
            break
        chunk = current_chunk(db, stream, cursor)
        if chunk is None:
            later = db.execute('SELECT 1 FROM chunks WHERE stream=? AND ordinal=? AND start>? LIMIT 1',
                               (stream, cursor.ordinal, cursor.offset)).fetchone()
            status = 'waiting_gap' if segment['final_size'] is not None or later else 'caught_up'
            break
        start = cursor.offset - chunk['start']
        count, obstruction = cursor.consume(bytes.fromhex(chunk['bytes_hex'])[start:start + remaining])
        remaining -= count
        if obstruction:
            status = obstruction
            break
    cursor.save(db, stream)
    return result(status, ordinal=cursor.ordinal, offset=cursor.offset, pending=len(cursor.pending),
                  discarding=cursor.discard, emitted=[line[0] for line in cursor.new_lines])


def mark_loss(db, request):
    actor, stream, loss_id, ordinal, start, stop, reason = fields(
        request, 'actor', 'stream', 'loss_id', 'ordinal', 'start', 'stop', 'reason')
    principal(actor, stream_row(db, stream)['incident_officer'])
    ident(loss_id)
    ident(reason)
    cursor = Cursor.load(db, stream)
    require(not cursor.finished and (integer(ordinal), integer(start)) == (cursor.ordinal, cursor.offset),
            'stale_loss_position')
    integer(stop, start + 1)
    segment = segment_row(db, stream, ordinal)
    require(segment['final_size'] is not None and stop <= segment['final_size'], 'loss_needs_closed_extent')
    require(db.execute('SELECT 1 FROM losses WHERE stream=? AND loss_id=?', (stream, loss_id)).fetchone()
            is None, 'loss_id_exists')
    overlap = db.execute('SELECT 1 FROM chunks WHERE stream=? AND ordinal=? AND start<? AND stop>?',
                         (stream, ordinal, stop, start)).fetchone()
    require(overlap is None, 'loss_overwrites_observed_bytes')
    quarantine(db, stream, loss_id, cursor, stop, reason)
    cursor.save(db, stream)
    return result('loss_recorded', ordinal=ordinal, start=start, stop=stop, discarding=True)


def drop_oversize(db, request):
    preserved = preservation.policy_row(db, request['stream']) is not None
    keys = ('actor', 'stream', 'loss_id', 'ordinal', 'offset') + (('runtime',) if preserved else ())
    values = fields(request, *keys)
    actor, stream, loss_id, ordinal, offset = values[:5]
    runtime = values[5] if preserved else None
    principal(actor, stream_row(db, stream)['incident_officer'])
    ident(loss_id)
    cursor = Cursor.load(db, stream)
    require((integer(ordinal), integer(offset)) == (cursor.ordinal, cursor.offset), 'stale_loss_position')
    item = current_chunk(db, stream, cursor)
    require(item is not None and not cursor.discard, 'no_oversize_evidence')
    data = bytes.fromhex(item['bytes_hex'])[offset - item['start']:]
    end = data.find(b'\n')
    count = len(data) if end == -1 else end + 1
    require(len(cursor.pending) + count > MAX_LINE, 'no_oversize_evidence')
    require(db.execute('SELECT 1 FROM losses WHERE stream=? AND loss_id=?', (stream, loss_id)).fetchone()
            is None, 'loss_id_exists')
    pending_hex, spans_json = cursor.pending.hex(), encode(cursor.spans)
    quarantine(db, stream, loss_id, cursor, offset, 'line_limit')
    cutoff = None
    if preserved:
        cutoff = preservation.open_case(db, stream, loss_id, cursor, spans_json, pending_hex,
                                        request['runtime'])
    cursor.save(db, stream)
    answer = result('oversize_quarantined', ordinal=ordinal, offset=offset)
    if cutoff is not None:
        answer['cutoff'] = cutoff
    return answer
