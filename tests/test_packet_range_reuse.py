"""End-to-end range-reuse drill for a single stream and a single receiver.

The drill is split across real operating-system processes: the parent process
owns the shipment database and the wire, while the receiver runs as a separate
``python -I`` process whose only durable state is one directory of payload
files.  Killing the receiver mid-migration and starting a new process proves
that resumes rely on actual persisted bytes rather than in-memory state.

Segment topology (the first line is *segmented* at offset 64000 while the
second line *rotates* at its own offset 64000, so the middle segment is shared
by both lines)::

    segment 0: line1[0:64000]
    segment 1: line1[64000:128001] + line2[0:64000]
    segment 2: line2[64000:128001]

The second record therefore carries the nonzero-start span
``[1,64001,128001]``; its canonical packet is the 256243-byte reference.
"""
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import os
import random
import subprocess
import sys
import unittest
import zlib

from rotcursor.audit import audit
from rotcursor.handoff import receipt_seal
from rotcursor.packet import packet, range_packet, wire_message, wire_size
from rotcursor.service import HANDLERS
from rotcursor.store import connect, initialize, submit
from rotcursor.validation import Rejected

STREAM = 'app'
RECEIVER = 'sink'
ROLE = dict(writer='writer', reader='reader', archivist='archivist', dispatcher='dispatch',
            incident='incident', owner='owner', risk='risk')
BATCH1, BATCH2, BATCH3 = 'reference-base', 'reference-next', 'reference-tail'
DRIVER = Path(__file__).with_name('receiver_driver.py')
MAX_TRANSFER = 33000
QUOTA = 149000
REFERENCE_CANONICAL = 256243


def build_bodies():
    rng = random.Random(481)
    first = rng.randbytes(128000).replace(b'\n', b'\x00')
    second = rng.randbytes(16000).replace(b'\n', b'\x00')
    third = rng.randbytes(16000).replace(b'\n', b'\x00')
    line1 = first + b'\n'
    line2 = second + first[16000:112000] + third + b'\n'
    tail = first[112000:] + b'\n'
    return line1, line2, tail


def observe_chunks(case, ordinal, body):
    fingerprint = f'f{ordinal}'
    for start in range(0, len(body), 64):
        answer = case.call('observe', actor=ROLE['reader'], ordinal=ordinal, fingerprint=fingerprint,
                           start=start, data_hex=body[start:start + 64].hex())
        assert answer['status'] in ('observed', 'duplicate'), answer


class Builder:
    def __init__(self, db):
        self.db = db
        initialize(db)
        # Continue numbering past any journaled requests so a second builder on
        # the same database never reuses a request id from the first builder.
        row = db.execute('SELECT COALESCE(MAX(sequence), 0) FROM command_journal').fetchone()
        self.sequence = row[0]

    def call(self, action, **data):
        self.sequence += 1
        stream = data.pop('stream', STREAM)
        return submit(self.db, HANDLERS, f'drill:{self.sequence}', action, {'stream': stream, **data})

    def scan_to_finish(self, ordinal, offset, expected):
        # Observations stay in <=64 byte chunks; the scan budget is separate,
        # so one budgeted scan frames every line without extra journal rows.
        scan = self.call('scan', actor=ROLE['reader'], ordinal=ordinal, offset=offset, budget=262144)
        assert scan['emitted'] == expected, scan
        assert scan['status'] in ('finished', 'caught_up'), scan
        return scan


def seed_two_lines(db):
    line1, line2, _ = build_bodies()
    case = Builder(db)
    case.call('register', fingerprint='f0', **ROLE)
    segments = [line1[:64000], line1[64000:] + line2[:64000], line2[64000:]]
    for ordinal, body in enumerate(segments):
        observe_chunks(case, ordinal, body)
        if ordinal < len(segments) - 1:
            case.call('rotate', actor=ROLE['writer'], ordinal=ordinal, fingerprint=f'f{ordinal}',
                      size=len(body), successor=f'f{ordinal + 1}')
    # stream stays open so a third record can be rotated in later
    case.scan_to_finish(0, 0, [1, 2])
    case.call('set-route', actor=ROLE['owner'], expected_revision=0, receiver=RECEIVER,
              policy='archive-first')
    case.call('seal', actor=ROLE['archivist'], seal='seal-2', expected_through=0, through=2)
    return line1, line2, segments


def canonical_bytes(p):
    return json.dumps(p, sort_keys=True, separators=(',', ':'), ensure_ascii=True,
                      allow_nan=False).encode('utf-8')


class ReceiverProcess:
    def __init__(self, root, state_dir, exchange):
        self.root = root
        self.state_dir = state_dir
        self.exchange = exchange

    def _spawn(self, command):
        env = dict(os.environ)
        env['ROTCURSOR_HOME'] = str(self.root)
        env['PYTHONPATH'] = str(self.root)
        return subprocess.run([sys.executable, '-I', str(DRIVER)],
                              input=json.dumps(command).encode('utf-8'),
                              capture_output=True, env=env, cwd=str(self.root))

    def run(self, command, expect_crash=False):
        proc = self._spawn(command)
        if expect_crash:
            assert proc.returncode == 7, proc.stderr
            return None
        assert proc.returncode == 0, proc.stderr
        answer = json.loads(proc.stdout)
        assert answer['ok'], answer
        return answer['result']

    def full(self, packet_result):
        return self.run({'action': 'full', 'state_dir': str(self.state_dir), 'stream': STREAM,
                         'receiver': RECEIVER, 'packet': packet_result})

    def candidates(self, targets, source_batch):
        return self.run({'action': 'candidates', 'state_dir': str(self.state_dir), 'stream': STREAM,
                         'targets': targets, 'source_batch': source_batch})

    def candidates_expect_failure(self, targets, source_batch):
        proc = self._spawn({'action': 'candidates', 'state_dir': str(self.state_dir), 'stream': STREAM,
                            'targets': targets, 'source_batch': source_batch})
        assert proc.returncode == 0, proc.stderr
        answer = json.loads(proc.stdout)
        assert not answer['ok'], answer
        return answer['code']

    def _range_command(self, packet_result, header, body, archive_lines, crash):
        header_path = self.exchange / 'header.json'
        body_path = self.exchange / 'body.bin'
        header_path.write_text(json.dumps(header, sort_keys=True, separators=(',', ':')), encoding='utf-8')
        body_path.write_bytes(body)
        return {'action': 'range', 'state_dir': str(self.state_dir), 'stream': STREAM,
                'receiver': RECEIVER, 'packet': packet_result,
                'header_path': str(header_path), 'body_path': str(body_path),
                'archive_lines': list(archive_lines), 'crash': crash}

    def range_receive(self, packet_result, header, body, archive_lines=(), crash=None):
        return self.run(self._range_command(packet_result, header, body, archive_lines, crash),
                        expect_crash=crash is not None)

    def range_receive_expect_failure(self, packet_result, header, body, archive_lines=()):
        proc = self._spawn(self._range_command(packet_result, header, body, archive_lines, None))
        assert proc.returncode == 0, proc.stderr
        answer = json.loads(proc.stdout)
        assert not answer['ok'], answer
        return answer['code']

    def read(self, line, start, stop):
        answer = self.run({'action': 'read', 'state_dir': str(self.state_dir), 'stream': STREAM,
                           'line': line, 'start': start, 'stop': stop})
        return bytes.fromhex(answer['data_hex'])

    def usage(self):
        return self.run({'action': 'usage', 'state_dir': str(self.state_dir), 'stream': STREAM})


class RangeReuseTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.db_path = self.work / 'rotation.sqlite'
        self.state_dir = self.work / 'receiver'
        self.exchange = self.work / 'wire'
        self.exchange.mkdir()
        self.root = Path(__file__).resolve().parents[1]
        with connect(self.db_path) as db:
            self.line1, self.line2, self.segments = seed_two_lines(db)
        self.proc = ReceiverProcess(self.root, self.state_dir, self.exchange)

    def _db(self, readonly=False):
        return connect(self.db_path, readonly=readonly)

    def _offer_packet(self, batch, expected, through, now, lease=5):
        with self._db() as db:
            offered = submit(db, HANDLERS, f'offer:{batch}', 'offer',
                             {'actor': ROLE['dispatcher'], 'stream': STREAM, 'batch': batch, 'revision': 1,
                              'expected_through': expected, 'through': through, 'now': now, 'lease': lease})
        self.assertEqual(offered['status'], 'offered', offered)
        with self._db(readonly=True) as db:
            return packet(db, STREAM, batch, offered['fence'], RECEIVER, now + 1)

    def _digest(self, batch):
        with self._db(readonly=True) as db:
            return db.execute('SELECT manifest_digest FROM handoffs WHERE stream=? AND batch=?',
                              (STREAM, batch)).fetchone()['manifest_digest']

    def _ack(self, batch, fence, now, delivery=None):
        request = {'actor': RECEIVER, 'stream': STREAM, 'batch': batch, 'fence': fence, 'now': now,
                   'digest': self._digest(batch)}
        if delivery is not None:
            request['delivery'] = delivery
        with self._db() as db:
            return submit(db, HANDLERS, f'ack:{batch}:{now}', 'ack', request)

    def test_canonical_baseline_reuse_and_crash_recovery(self):
        line1, line2, tail = build_bodies()

        # ---- batch 1: ordinary full packet, genuinely saved and signed
        p1 = self._offer_packet(BATCH1, 0, 1, 3)
        raw1 = canonical_bytes(p1)
        # First record always begins at segment offset 0, so its canonical
        # packet is the deterministic 256238-byte framing (256002 hex payload).
        self.assertEqual(len(raw1), 256238)
        self.assertEqual(len(p1['records'][0]['payload_hex']), 256002)
        saved = self.proc.full(p1)
        self.assertEqual((saved['batch'], saved['through_line']), (BATCH1, 1))
        self.assertEqual(self.proc.usage()['usage'], 128001)
        receipt1 = saved
        self.assertEqual(receipt1['seal'], receipt_seal(STREAM, BATCH1, RECEIVER, 1, p1['digest']))
        self.assertEqual(self._ack(BATCH1, 1, 4, receipt1)['status'], 'delivered')

        # ---- batch 2: full canonical packet carries the nonzero-start span
        p2_full = self._offer_packet(BATCH2, 1, 2, 5)
        raw2_full = canonical_bytes(p2_full)
        self.assertEqual(json.loads(p2_full['records'][0]['spans']),
                         [[1, 64001, 128001], [2, 0, 64001]])
        # The shared middle segment makes this real packet the 256243-byte
        # canonical reference cited in the drill.
        self.assertEqual(len(raw2_full), REFERENCE_CANONICAL)
        compressed = zlib.compress(raw2_full, level=-1, wbits=15)
        # The 146563 figure is pinned to zlib 1.3.1; locally compression must
        # still collapse the hex body dramatically.
        self.assertLess(len(compressed), len(raw2_full) * 0.6)

        # receiver reports one candidate range after reading the real file:
        # target line 2 [16000,112000) is sourced from held line 1 [16000,112000)
        candidates = self.proc.candidates([(2, 16000, 112000, 1, 16000)], BATCH1)
        with self._db(readonly=True) as db:
            p2 = range_packet(db, STREAM, BATCH2, 1, RECEIVER, 6, candidates)
        header, body = wire_message(p2)
        self.assertEqual(len(body), 32001)
        self.assertLessEqual(wire_size(p2), MAX_TRANSFER)
        # same envelope, line numbers, spans, digest as the ordinary packet
        self.assertEqual(p2['digest'], p2_full['digest'])
        self.assertEqual([row['number'] for row in p2['records']], [2])
        self.assertEqual(p2['records'][0]['spans'], p2_full['records'][0]['spans'])

        # crash after a migrated but still-referenced block, before the ack
        self.proc.range_receive(p2, header, body, archive_lines=(1,), crash='migrate')
        self.assertLessEqual(self.proc.usage()['usage'], QUOTA)
        # the standing archive read grant survives in persisted excerpts
        self.assertEqual(self.proc.read(1, 0, 4096), line1[:4096])

        # a brand-new process resumes from durable state and completes
        receipt2 = self.proc.range_receive(p2, header, body, archive_lines=(1,))
        self.assertEqual(receipt2['through_line'], 2)
        self.assertEqual(self.proc.read(2, 0, len(line2)), line2)
        self.assertEqual(self.proc.read(2, 16000, 112000), line1[16000:112000])
        state2 = self.proc.usage()
        self.assertLessEqual(state2['usage'], QUOTA)
        self.assertTrue(state2['retired']['1'])
        ack2 = self._ack(BATCH2, 1, 7, receipt2)
        self.assertEqual((ack2['status'], ack2['through']), ('delivered', 2))

        # an unfinished mapping never published a completion credential
        with self._db(readonly=True) as db:
            head = db.execute('SELECT through_line FROM shipment_heads WHERE stream=?',
                              (STREAM,)).fetchone()['through_line']
        self.assertEqual(head, 2)

        # ---- line 3 is published and sealed only after packet 2 is signed
        with self._db() as db:
            case = Builder(db)
            last = len(self.segments) - 1  # segment 2 is the open head
            case.call('rotate', actor=ROLE['writer'], ordinal=last, fingerprint=f'f{last}',
                      size=len(self.segments[last]), successor='f3')
            observe_chunks(case, 3, tail)
            case.call('close', actor=ROLE['writer'], ordinal=3, fingerprint='f3', size=len(tail))
            scan3 = case.call('scan', actor=ROLE['reader'], ordinal=last,
                              offset=len(self.segments[last]), budget=262144)
            self.assertEqual(scan3['status'], 'finished')
            self.assertEqual(scan3['emitted'], [3])
            case.call('seal', actor=ROLE['archivist'], seal='seal-3', expected_through=2, through=3)
        p3_full = self._offer_packet(BATCH3, 2, 3, 8)

        # transfer contract: the old entity retired and only promised excerpts
        # survive, so the receiver cannot source line 3 from the old tail
        code = self.proc.candidates_expect_failure([(3, 0, 16001, 1, 112000)], BATCH1)
        self.assertEqual(code, 'receiver_range_not_retained')
        # a forged/stale candidate that ignores the missing bytes is rejected
        # by the sender when its digest is checked against the real target
        forged = [{'line': 3, 'start': 0, 'stop': 16001, 'source_batch': BATCH1,
                   'source_line': 1, 'source_start': 112000, 'sha256': '00' * 32}]
        with self._db(readonly=True) as db, self.assertRaises(Rejected) as guard:
            range_packet(db, STREAM, BATCH3, 1, RECEIVER, 9, forged)
        self.assertEqual(guard.exception.result['code'], 'range_digest_mismatch')
        # a zero-new-bytes receive cannot complete; the real watermark stays 2
        with self._db(readonly=True) as db:
            all_literal = range_packet(db, STREAM, BATCH3, 1, RECEIVER, 9, [])
        header3, body3 = wire_message(all_literal)
        self.assertEqual(len(body3), 16001)
        code = self.proc.range_receive_expect_failure(p3_full, header3, b'')
        self.assertEqual(code, 'receiver_body_out_of_bounds')
        self.assertEqual(self.proc.usage()['watermark'], 2)
        # committed excerpts remain readable in a fresh process after failure
        self.assertEqual(self.proc.read(1, 0, 4096), line1[:4096])
        self.assertEqual(self.proc.read(2, 16000, 112000), line1[16000:112000])

        # reoffer the same offer with the real 16001 bytes and sign to line 3
        receipt3 = self.proc.range_receive(p3_full, header3, body3)
        self.assertEqual(self.proc.read(3, 0, 16001), tail)
        self.assertEqual(receipt3['through_line'], 3)
        self.assertLessEqual(self.proc.usage()['usage'], QUOTA)
        self.assertEqual(self._ack(BATCH3, 1, 10, receipt3)['through'], 3)

        # ---- audit, then byte-for-byte and digest comparisons
        with self._db(readonly=True) as db:
            self.assertTrue(audit(db, HANDLERS)['verified'])
            # Resolved handoffs can no longer be re-opened, so compare the
            # persisted canonical records and the pinned manifest digests.
            stored1 = [dict(row) for row in db.execute(
                'SELECT number, payload_hex, spans FROM lines WHERE stream=? AND number=1 ORDER BY number',
                (STREAM,))]
            stored3 = db.execute('SELECT manifest_digest FROM handoffs WHERE batch=?',
                                 (BATCH3,)).fetchone()['manifest_digest']
        self.assertEqual(canonical_bytes({'records': stored1}),
                         canonical_bytes({'records': p1['records']}))
        self.assertEqual(stored1, p1['records'])
        self.assertEqual(stored3, p3_full['digest'])
        self.assertEqual(self.proc.read(1, 0, 4096), line1[:4096])
        self.assertEqual(self.proc.read(2, 0, len(line2)), line2)
        self.assertEqual(self.proc.read(3, 0, len(tail)), tail)

    def test_plain_packet_and_ack_remain_compatible_without_reuse(self):
        # ordinary packet shape and both ack styles, on a fast in-memory store
        from tests.support import Scenario
        with connect(':memory:') as db:
            case = Scenario(db)
            case.prepare_lines()
            case.route()
            case.seal(2)
            offered = case.offer(through=2)
            plain = packet(db, STREAM, offered['batch'], offered['fence'], RECEIVER, 4)
            self.assertEqual(set(plain),
                             {'status', 'stream', 'batch', 'fence', 'digest', 'revision', 'records'})
            self.assertNotIn('parts', plain)
            # an empty-range request returns the identical ordinary packet
            same = range_packet(db, STREAM, offered['batch'], offered['fence'], RECEIVER, 4, [])
            self.assertEqual(same, plain)
            # ordinary ack without any delivery evidence still works unchanged
            answer = case.receipt(offered, now=4)
            self.assertEqual(answer['status'], 'delivered')
            self.assertEqual(db.execute('SELECT COUNT(*) FROM receiver_receipts').fetchone()[0], 0)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM shipment_receipts').fetchone()[0], 1)

    def test_ack_requires_a_genuine_receiver_seal_when_evidence_is_sent(self):
        from tests.support import Scenario
        with connect(':memory:') as db:
            case = Scenario(db)
            case.prepare_lines()
            case.route()
            case.seal(1)
            offered = case.offer(through=1)
            good = {'batch': offered['batch'], 'receiver': RECEIVER, 'through_line': 1,
                    'digest': offered['digest'],
                    'seal': receipt_seal(STREAM, offered['batch'], RECEIVER, 1, offered['digest'])}
            forged = case.call('ack', actor=RECEIVER, batch=offered['batch'], fence=offered['fence'],
                               now=4, digest=offered['digest'],
                               delivery=dict(good, seal='00' * 32))
            self.assertEqual(forged['code'], 'delivery_evidence_mismatch')
            # no receipt row exists before a genuinely completed delivery
            self.assertEqual(db.execute('SELECT COUNT(*) FROM receiver_receipts').fetchone()[0], 0)
            accepted = case.call('ack', actor=RECEIVER, batch=offered['batch'], fence=offered['fence'],
                                 now=4, digest=offered['digest'], delivery=good)
            self.assertEqual(accepted['status'], 'delivered')
            self.assertEqual(db.execute('SELECT through_line FROM shipment_heads').fetchone()[0], 1)
            row = db.execute('SELECT seal FROM receiver_receipts').fetchone()
            self.assertEqual(row['seal'], good['seal'])


if __name__ == '__main__':
    unittest.main()
