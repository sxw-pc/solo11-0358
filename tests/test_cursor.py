"""Rotation and byte framing invariants at command boundaries."""
import itertools
import json
import random
import unittest

from rotcursor.framing import MAX_LINE
from rotcursor.segments import MAX_CHUNK
from rotcursor.store import connect
from tests.support import InMemory, Scenario


class CursorTests(InMemory, unittest.TestCase):
    def test_partial_duplicate_and_conflict_are_atomic(self):
        c = self.case
        c.register()
        c.observe(0, 2, b'cd')
        self.assertEqual(c.observe(0, 0, b'abcdxy')['added'], 4)
        self.assertEqual(c.observe(0, 1, b'bcdx')['status'], 'duplicate')
        self.assertEqual(c.observe(0, 3, b'dxwq')['code'], 'conflicting_observation')
        self.assertEqual(c.scalar('SELECT MAX(stop) FROM chunks'), 6)
        c.observe(0, 6, b'\n')
        c.scan(0, 0)
        self.assertEqual(c.lines(), [(1, b'abcdxy\n')])

    def test_rotation_cas_boundary_and_identity_reuse(self):
        c = self.case
        c.register()
        c.observe(0, 0, b'foo')
        self.assertEqual(c.rotate(0, 2)['code'], 'rotation_truncates_evidence')
        self.assertEqual(c.rotate(0, 3, successor='f0')['code'], 'reused_fingerprint')
        self.assertIsNone(c.scalar('SELECT final_size FROM segments'))
        self.assertEqual(c.rotate(0, 3, fingerprint='another')['code'], 'rotation_identity_conflict')
        self.assertEqual(c.rotate(0, 3)['status'], 'rotated')
        self.assertEqual(c.rotate(0, 3)['code'], 'stale_rotation')
        self.assertEqual(c.observe(0, 3, b'x')['code'], 'past_rotation_boundary')
        self.assertEqual(c.observe(1, 0, b'x', fingerprint='f0')['code'], 'observation_identity_conflict')

    def test_cursor_budget_empty_rotations_and_terminal_quarantine(self):
        c = self.case
        c.register()
        c.rotate(0, 0)
        c.rotate(1, 0)
        c.observe(2, 0, b'A\nleft')
        c.call('close', actor='writer', ordinal=2, fingerprint='f2', size=6)
        start = c.scan(0, 0, 1)
        self.assertEqual((start['ordinal'], start['offset'], start['pending']), (2, 1, 1))
        self.assertEqual(c.scan(0, 0)['code'], 'stale_cursor')
        self.assertEqual(c.scan(2, 1)['status'], 'finished')
        self.assertEqual(c.lines(), [(1, b'A\n')])
        self.assertEqual(c.scalar('SELECT pending_hex FROM losses'), b'left'.hex())
        self.assertEqual(c.scan(2, 6)['emitted'], [])

    def test_loss_requires_exact_missing_final_span(self):
        c = self.case
        c.register()
        c.observe(0, 2, b'end\n')
        fields = dict(actor='incident', loss_id='l', ordinal=0, start=0, stop=2, reason='disk-loss')
        self.assertEqual(c.call('mark-loss', **fields)['code'], 'loss_needs_closed_extent')
        c.rotate(0, 6)
        self.assertEqual(c.call('mark-loss', **(fields | {'stop': 3}))['code'], 'loss_overwrites_observed_bytes')
        self.assertEqual(c.call('mark-loss', **fields)['status'], 'loss_recorded')
        self.assertEqual(c.call('mark-loss', **fields)['code'], 'stale_loss_position')
        c.scan(0, 2)
        self.assertEqual(c.lines(), [])

    def test_oversize_needs_evidence_and_preserves_following_line(self):
        c = self.case
        c.register()
        drop = dict(actor='incident', loss_id='too-long', ordinal=0, offset=MAX_LINE)
        for offset in range(0, MAX_LINE, MAX_CHUNK):
            c.observe(0, offset, b'q' * MAX_CHUNK)
        self.assertEqual(c.scan(0, 0, MAX_LINE)['pending'], MAX_LINE)
        self.assertEqual(c.call('drop-oversize', **drop)['code'], 'no_oversize_evidence')
        c.observe(0, MAX_LINE, b'Z\nvalid\n')
        self.assertEqual(c.scan(0, MAX_LINE)['status'], 'line_limit')
        self.assertEqual(c.call('drop-oversize', **drop)['status'], 'oversize_quarantined')
        self.assertEqual(c.scan(0, MAX_LINE)['emitted'], [1])
        self.assertEqual(c.lines(), [(1, b'valid\n')])

    def test_every_arrival_order_reconstructs_same_bytes_and_spans(self):
        chunks = [(0, 0, b'a'), (0, 1, b'\nb'), (1, 0, b'c\n'), (2, 0, b'd\n')]
        for ordering in itertools.permutations(chunks):
            with self.subTest(order=ordering), connect(':memory:') as db:
                c = Scenario(db)
                c.register()
                c.rotate(0, 3)
                c.rotate(1, 2)
                point = (0, 0)
                for ordinal, offset, data in ordering:
                    c.observe(ordinal, offset, data)
                    scan = c.scan(*point)
                    point = (scan['ordinal'], scan['offset'])
                self.assertEqual(c.lines(), [(1, b'a\n'), (2, b'bc\n'), (3, b'd\n')])
                spans = json.loads(c.scalar('SELECT spans FROM lines WHERE number=2'))
                self.assertEqual(spans, [[0, 2, 3], [1, 0, 2]])

    def test_deterministic_fragmentation_matches_byte_reference(self):
        rng = random.Random(19)
        for trial in range(15):
            records = [bytes(rng.choice(b'xyz\xff\x00\r') for _ in range(rng.randrange(0, 16))) + b'\n'
                       for _ in range(12)]
            whole = b''.join(records)
            cuts = sorted(rng.sample(range(1, len(whole)), 4))
            intervals = zip([0, *cuts], [*cuts, len(whole)])
            with self.subTest(trial=trial), connect(':memory:') as db:
                c = Scenario(db)
                c.register()
                for ordinal, (lo, hi) in enumerate(intervals):
                    record = whole[lo:hi]
                    if ordinal < 4:
                        c.rotate(ordinal, len(record))
                    for offset in range(0, len(record), 3):
                        c.observe(ordinal, offset, record[offset:offset + 3])
                point = (0, 0)
                while True:
                    scan = c.scan(*point, budget=7)
                    point = scan['ordinal'], scan['offset']
                    if scan['status'] == 'caught_up':
                        break
                self.assertEqual(c.lines(), list(enumerate(records, 1)))
                data_by_segment = [whole[lo:hi] for lo, hi in zip([0, *cuts], [*cuts, len(whole)])]
                for row in db.execute('SELECT * FROM lines'):
                    reconstructed = b''.join(data_by_segment[segment][start:stop]
                                             for segment, start, stop in json.loads(row['spans']))
                    self.assertEqual(reconstructed.hex(), row['payload_hex'])
