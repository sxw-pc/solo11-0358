"""Original input, original output and business projection corruption probes."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from rotcursor.audit import audit
from rotcursor.demo import demo
from rotcursor.service import HANDLERS
from rotcursor.store import connect, initialize, snapshot, submit


class AuditTests(unittest.TestCase):
    def test_snapshot_and_empty_replay_are_read_only(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / 'demo.sqlite'
            with connect(path) as db:
                initialize(db)
                original_outputs = demo(db)
                before = snapshot(db)
                self.assertEqual(demo(db), original_outputs)
            persisted = path.read_bytes()
            with connect(path, readonly=True) as db:
                report = audit(db, HANDLERS)
                self.assertEqual(snapshot(db), before)
                self.assertTrue(report['verified'])
                self.assertEqual(report['commands'], len(original_outputs))
                self.assertTrue({'streams', 'archive_seals', 'handoffs'} <= set(report['compared_business_tables']))
            self.assertEqual(path.read_bytes(), persisted)

    def test_replay_detects_each_independent_mutation(self):
        probes = {
            'cursor': ('DELETE FROM chunks', 'projection'),
            'audit archive': ('DELETE FROM archive_heads', 'projection'),
            'handoff': ('DELETE FROM shipment_receipts', 'projection'),
            'original input': ('DELETE FROM command_journal WHERE sequence=1', 'sequence_gap'),
            'last command': ('DELETE FROM command_journal WHERE sequence=(SELECT MAX(sequence) FROM command_journal)',
                             'projection'),
            'original output': ('''UPDATE command_journal SET outcome='{"status":"forged"}' WHERE sequence=1''',
                                'original_outcome'),
        }
        for name, (sql, expected) in probes.items():
            with self.subTest(probe=name), connect(':memory:') as db:
                initialize(db)
                demo(db)
                db.execute(sql)
                report = audit(db, HANDLERS)
                self.assertFalse(report['verified'])
                self.assertIn(expected, [difference['kind'] for difference in report['differences']])

    def test_request_identity_freezes_even_a_failed_business_decision(self):
        with connect(':memory:') as db:
            initialize(db)
            payload = {'stream': 'api', 'actor': 'send', 'batch': 'later', 'revision': 1,
                       'expected_through': 0, 'through': 1, 'now': 0, 'lease': 1}
            early = submit(db, HANDLERS, 'repeat', 'offer', payload)
            self.assertEqual(early['code'], 'unknown_stream')
            demo(db)
            self.assertEqual(submit(db, HANDLERS, 'repeat', 'offer', payload), early)
            self.assertEqual(submit(db, HANDLERS, 'repeat', 'offer', payload | {'now': 1})['code'],
                             'request_id_conflict')
            self.assertTrue(audit(db, HANDLERS)['verified'])
