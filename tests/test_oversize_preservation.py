"""Repeatable acceptance for oversize quarantine preservation across two local processes.

A runtime writer subprocess persists original segment files and fsync markers under a
real directory; the collector ledger lives in a separate SQLite file. The two sides only
meet through real files, so each test proves which facts were recoverable at each cutoff.
"""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import types
import unittest

from rotcursor.__main__ import main as cli_main
from rotcursor.audit import audit
from rotcursor.preserve import AT_QUARANTINE, PAST_NEWLINE, collect_notes, collect_proofs
from rotcursor.service import HANDLERS
from rotcursor.store import connect, initialize, submit
from rotcursor.validation import Rejected

WRITER = Path(__file__).with_name('runtime_writer.py')

ROLES = dict(writer='writer', reader='reader', archivist='archivist', dispatcher='dispatch',
             incident='incident', owner='owner', risk='risk')
Q = b'q' * 131072
R = b'r' * 131072
TAIL = b'end\nvalid\n'
ORIGINAL = Q + R + b'Zend\n'
EXTENTS = [[0, 5, 131077], [1, 0, 131077]]
DIGEST = hashlib.sha256(ORIGINAL).hexdigest()
SHORTFALL = [{'ordinal': 1, 'needed': 131077, 'durable': 131073}]

EXPECTED_OUTCOME = {
    ('before-quarantine', AT_QUARANTINE): 'preserved',
    ('before-quarantine', PAST_NEWLINE): 'preserved',
    ('crash', AT_QUARANTINE): 'preserved',
    ('crash', PAST_NEWLINE): 'preserved',
    ('after-quarantine', AT_QUARANTINE): 'incomplete',
    ('after-quarantine', PAST_NEWLINE): 'preserved',
    ('after-scan', AT_QUARANTINE): 'incomplete',
    ('after-scan', PAST_NEWLINE): 'incomplete',
}

NORMAL_ACTIONS = ('observe', 'rotate', 'scan', 'drop-oversize', 'seal', 'set-route', 'offer', 'ack')


def wait_for(predicate, timeout=30):
    deadline = time.monotonic() + timeout
    while True:
        if predicate():
            return
        if time.monotonic() > deadline:
            raise TimeoutError('runtime process did not reach the expected persistence boundary')
        time.sleep(0.02)


def replace_file(path, data):
    path.write_bytes(data)
    with open(path, 'rb') as handle:
        os.fsync(handle.fileno())


class Runtime:
    """The runtime writer as a second local process over real files."""

    def __init__(self, root):
        self.root = Path(root)
        self.proc = None

    def start(self, plan):
        plan_path = self.root / 'plan.json'
        plan_path.write_text(json.dumps(plan), encoding='utf-8')
        self.proc = subprocess.Popen([sys.executable, '-I', str(WRITER), str(self.root), str(plan_path)])

    def wait_file(self, name):
        wait_for(lambda: (self.root / name).exists())
        return self.root / name

    def reply(self, name):
        return self.wait_file(f'reply.{name}')

    def accept(self, name):
        return self.wait_file(f'accept.{name}')

    def gate(self, name):
        (self.root / f'gate.{name}').touch()

    def join(self):
        return self.proc.wait(timeout=30)


def runtime_plan(timing):
    plan = [
        {'op': 'write', 'name': 'f0', 'offset': 0, 'hex': b'boot\n'.hex()},
        {'op': 'sync', 'name': 'f0'},
        {'op': 'reply', 'name': 'boot'},
        {'op': 'fill', 'name': 'f0', 'offset': 5, 'byte': 'q', 'count': 131072},
        {'op': 'sync', 'name': 'f0'},
        {'op': 'reply', 'name': 'q'},
        {'op': 'fill', 'name': 'f1', 'offset': 0, 'byte': 'r', 'count': 131072},
        {'op': 'write', 'name': 'f1', 'offset': 131072, 'hex': b'Z'.hex()},
        {'op': 'sync', 'name': 'f1'},
        {'op': 'reply', 'name': 'rz'},
        {'op': 'write', 'name': 'f1', 'offset': 131073, 'hex': TAIL.hex()},
    ]
    if timing in ('before-quarantine', 'crash'):
        plan += [{'op': 'sync', 'name': 'f1'}, {'op': 'accept', 'name': 'tail'},
                 {'op': 'gate', 'name': 'quarantined'}]
        plan += [{'op': 'exit'}] if timing == 'crash' else [{'op': 'reply', 'name': 'tail'}]
    elif timing == 'after-quarantine':
        plan += [{'op': 'accept', 'name': 'tail'}, {'op': 'gate', 'name': 'quarantined'},
                 {'op': 'sync', 'name': 'f1'}, {'op': 'reply', 'name': 'tail'}]
    elif timing == 'after-scan':
        plan += [{'op': 'accept', 'name': 'tail'}, {'op': 'gate', 'name': 'quarantined'},
                 {'op': 'gate', 'name': 'scanned'}, {'op': 'sync', 'name': 'f1'},
                 {'op': 'reply', 'name': 'tail'}]
    else:
        raise ValueError(timing)
    return plan


class Driver:
    def __init__(self, db, stream='app'):
        self.db = db
        self.stream = stream
        self.sequence = 0
        initialize(db)

    def cmd(self, action, **data):
        self.sequence += 1
        request_id = f'j:{self.sequence}'
        request = {'stream': self.stream, **data}
        return request_id, request, submit(self.db, HANDLERS, request_id, action, request)

    def again(self, request_id, action, request):
        return submit(self.db, HANDLERS, request_id, action, request)

    def notes(self, root):
        for note in collect_notes(self.db, self.stream, str(root)):
            self.cmd('note-durable', **note)

    def row(self, sql, args=()):
        return self.db.execute(sql, args).fetchone()


def normal_journal(db_path):
    """Ordinary command records; the seal digest is excluded because provenance differs."""
    with connect(db_path, readonly=True) as db:
        rows = db.execute('SELECT action, request, outcome FROM command_journal ORDER BY sequence').fetchall()
    normal = []
    for row in rows:
        if row['action'] not in NORMAL_ACTIONS:
            continue
        outcome = json.loads(row['outcome'])
        if row['action'] == 'seal':
            outcome = {key: outcome[key] for key in ('status', 'through') if key in outcome}
        normal.append((row['action'], json.loads(row['request']), outcome))
    return normal


class PreservationTests(unittest.TestCase):
    def journey(self, timing, cutoff, hook=None):
        """Drives the two-process choreography and returns the captured facts."""
        tmp = self.enterContext(TemporaryDirectory())
        root = Path(tmp) / 'runtime'
        root.mkdir()
        db_path = Path(tmp) / 'collector.sqlite'
        runtime = Runtime(root)
        runtime.start(runtime_plan(timing))
        j = types.SimpleNamespace(timing=timing, cutoff=cutoff, root=root, db_path=db_path,
                                  runtime=runtime)
        with connect(db_path) as db:
            d = Driver(db)
            j.driver = d
            d.cmd('register', fingerprint='f0', preserve=str(root), **ROLES)
            runtime.reply('boot')
            d.cmd('observe', actor='reader', ordinal=0, fingerprint='f0', start=0,
                  data_hex=b'boot\n'.hex())
            self.assertEqual(d.cmd('scan', actor='reader', ordinal=0, offset=0, budget=300)[2]['emitted'], [1])
            d.cmd('seal', actor='archivist', seal='seal1', expected_through=0, through=1)
            d.cmd('set-route', actor='owner', expected_revision=0, receiver='sink', policy='archive-first')
            _, _, offer1 = d.cmd('offer', actor='dispatch', batch='batch1', revision=1,
                                 expected_through=0, through=1, now=1, lease=50)
            _, _, j.ack1 = d.cmd('ack', actor='sink', batch='batch1', fence=1, now=2,
                                 digest=offer1['digest'])
            self.assertEqual(j.ack1['status'], 'delivered')
            runtime.reply('q')
            d.cmd('observe', actor='reader', ordinal=0, fingerprint='f0', start=5,
                  data_hex=Q[:65536].hex())
            d.cmd('observe', actor='reader', ordinal=0, fingerprint='f0', start=65541,
                  data_hex=Q[65536:].hex())
            d.cmd('rotate', actor='writer', ordinal=0, fingerprint='f0', size=131077, successor='f1')
            runtime.reply('rz')
            d.cmd('observe', actor='reader', ordinal=1, fingerprint='f1', start=0,
                  data_hex=R[:65536].hex())
            d.cmd('observe', actor='reader', ordinal=1, fingerprint='f1', start=65536,
                  data_hex=R[65536:].hex())
            d.cmd('observe', actor='reader', ordinal=1, fingerprint='f1', start=131072,
                  data_hex=b'Z'.hex())
            scan = d.cmd('scan', actor='reader', ordinal=0, offset=5, budget=262144)[2]
            self.assertEqual((scan['ordinal'], scan['offset'], scan['pending']), (1, 131072, 262144))
            runtime.accept('tail')
            d.notes(root)
            _, _, drop = d.cmd('drop-oversize', actor='incident', loss_id='oversize-1',
                               ordinal=1, offset=131072)
            self.assertEqual(drop['status'], 'oversize_quarantined')
            runtime.gate('quarantined')
            if timing == 'after-scan':
                # The collector receives the buffered tail and frames line 2 before any fsync.
                tail = (root / 'f1').read_bytes()[131073:131083]
                self.assertEqual(tail, TAIL)
                d.cmd('observe', actor='reader', ordinal=1, fingerprint='f1', start=131073,
                      data_hex=tail.hex())
                self.assertEqual(d.cmd('scan', actor='reader', ordinal=1, offset=131072,
                                       budget=300)[2]['emitted'], [2])
                runtime.gate('scanned')
                runtime.reply('tail')
                d.notes(root)
            else:
                if timing == 'crash':
                    # No reply ever arrives; the fsync marker is the recoverable fact.
                    wait_for(lambda: json.loads((root / 'f1.dur').read_text())['durable_size'] == 131083)
                else:
                    runtime.reply('tail')
                d.notes(root)
                tail = (root / 'f1').read_bytes()[131073:131083]
                self.assertEqual(tail, TAIL)
                d.cmd('observe', actor='reader', ordinal=1, fingerprint='f1', start=131073,
                      data_hex=tail.hex())
                self.assertEqual(d.cmd('scan', actor='reader', ordinal=1, offset=131072,
                                       budget=300)[2]['emitted'], [2])
            self.assertEqual(runtime.join(), 0)
            # Line 2 cannot be sealed or signed for before the quarantine disposition.
            _, _, refused = d.cmd('seal', actor='archivist', seal='seal2', expected_through=1, through=2)
            self.assertEqual(refused['code'], 'quarantine_undisposed')
            _, _, held = d.cmd('offer', actor='dispatch', batch='batch2', revision=1,
                               expected_through=1, through=2, now=3, lease=50)
            self.assertEqual(held['code'], 'archive_pending')
        # Reopen the collector ledger and the runtime segments, then query and dispose.
        with connect(db_path) as db:
            d.db = db
            j.quarantine = dict(d.row('SELECT * FROM oversize_quarantines WHERE loss_id=?',
                                      ('oversize-1',)))
            self.assertEqual((j.quarantine['newline_ordinal'], j.quarantine['newline_end']),
                             (1, 131077))
            j.evidence = self.cli_evidence(db_path)
            if hook is not None:
                hook(j)
            j.proofs = collect_proofs(db, 'app', 'oversize-1', str(root))
            j.dispose_id, j.dispose_request, j.disposition = d.cmd(
                'dispose-quarantine', actor='incident', loss_id='oversize-1', cutoff=cutoff,
                proofs=j.proofs)
            j.outcome = j.disposition['outcome']
            self.assertEqual(j.outcome, EXPECTED_OUTCOME[(timing, cutoff)])
            j.supplement = d.row('SELECT * FROM supplements WHERE loss_id=?', ('oversize-1',))
            if j.outcome == 'preserved':
                self.assertIsNotNone(j.supplement)
                self.assertEqual(bytes.fromhex(j.supplement['payload_hex']), ORIGINAL)
                self.assertEqual(len(j.supplement['payload_hex']) // 2, 262149)
                self.assertEqual(json.loads(j.supplement['spans']), EXTENTS)
                self.assertEqual(j.supplement['content_digest'], DIGEST)
            else:
                self.assertIsNone(j.supplement)
                self.assertEqual(j.disposition['shortfall'], SHORTFALL)
            _, _, j.seal2 = d.cmd('seal', actor='archivist', seal='seal2', expected_through=1, through=2)
            self.assertEqual(j.seal2['status'], 'sealed')
            j.seal1_digest = d.row("SELECT seal_digest FROM archive_seals WHERE seal='seal1'")[0]
            self.assertEqual(d.row("SELECT prior_digest FROM archive_seals WHERE seal='seal2'")[0],
                             j.seal1_digest)
            j.manifest = json.loads(d.row("SELECT manifest FROM archive_seals WHERE seal='seal2'")[0])
            entry = j.manifest['dispositions'][0]
            self.assertEqual((entry['loss_id'], entry['cutoff'], entry['outcome']),
                             ('oversize-1', cutoff, j.outcome))
            if j.outcome == 'preserved':
                self.assertEqual((entry['digest'], entry['spans']), (DIGEST, EXTENTS))
            else:
                self.assertEqual(entry['shortfall'], SHORTFALL)
            j.offer2_id, j.offer2_request, j.offer2 = d.cmd(
                'offer', actor='dispatch', batch='batch2', revision=1, expected_through=1, through=2,
                now=4, lease=50)
            self.assertEqual(j.offer2['status'], 'offered')
            j.ack2_id, j.ack2_request, j.ack2 = d.cmd(
                'ack', actor='sink', batch='batch2', fence=1, now=5, digest=j.offer2['digest'])
            self.assertEqual(j.ack2['status'], 'delivered')
            j.lines = [(row['number'], bytes.fromhex(row['payload_hex']))
                       for row in db.execute('SELECT * FROM lines ORDER BY number')]
            self.assertEqual(j.lines, [(1, b'boot\n'), (2, b'valid\n')])
            # Re-sent disposition and shipment operations return the original outcomes.
            self.assertEqual(d.again(j.dispose_id, 'dispose-quarantine', j.dispose_request),
                             j.disposition)
            _, _, duplicate = d.cmd('dispose-quarantine', actor='incident', loss_id='oversize-1',
                                    cutoff=cutoff, proofs=j.proofs)
            self.assertEqual(duplicate['code'], 'quarantine_already_disposed')
            self.assertEqual(duplicate['outcome'], j.outcome)
            self.assertEqual(d.again(j.offer2_id, 'offer', j.offer2_request), j.offer2)
            self.assertEqual(d.again(j.ack2_id, 'ack', j.ack2_request), j.ack2)
            self.assertEqual(d.row('SELECT COUNT(*) FROM supplements')[0],
                             1 if j.outcome == 'preserved' else 0)
            self.assertEqual([(row['number'],) for row in db.execute('SELECT * FROM lines')],
                             [(1,), (2,)])
            self.assertTrue(audit(db, HANDLERS)['verified'])
        j.normal = normal_journal(db_path)
        return j

    def cli_evidence(self, db_path):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(cli_main(['--db', str(db_path), 'evidence', 'app']), 0)
        return json.loads(output.getvalue())

    def test_past_newline_cutoff_preserves_complete_original(self):
        j = self.journey('after-quarantine', PAST_NEWLINE)
        self.assertEqual(j.outcome, 'preserved')
        self.assertEqual(j.proofs, [
            {'ordinal': 0, 'fingerprint': 'f0', 'start': 5, 'stop': 131077,
             'digest': hashlib.sha256(Q).hexdigest()},
            {'ordinal': 1, 'fingerprint': 'f1', 'start': 0, 'stop': 131077,
             'digest': hashlib.sha256(R + b'Zend\n').hexdigest()}])
        self.assertEqual(j.evidence['quarantines']['oversize-1']['proofs'], j.proofs)
        self.assertEqual(j.evidence['notes'], [])

    def test_at_quarantine_cutoff_records_grounded_incomplete(self):
        j = self.journey('after-quarantine', AT_QUARANTINE)
        self.assertEqual(j.outcome, 'incomplete')
        self.assertEqual(j.disposition['shortfall'], SHORTFALL)
        self.assertEqual(j.quarantine['notes_highwater'], 2)
        self.assertEqual(j.quarantine['newline_highwater'], 3)

    def test_fsync_ordering_pair_decided_by_persistence_boundary(self):
        for cutoff in (AT_QUARANTINE, PAST_NEWLINE):
            with self.subTest(cutoff=cutoff):
                early = self.journey('before-quarantine', cutoff)
                late = self.journey('after-quarantine', cutoff)
                # Identical runtime segments, ordinary command records, and seal candidates.
                for name in ('f0', 'f1', 'f0.dur', 'f1.dur'):
                    self.assertEqual((early.root / name).read_bytes(),
                                     (late.root / name).read_bytes())
                self.assertEqual(early.normal, late.normal)
                self.assertEqual(early.lines, late.lines)
                if cutoff == AT_QUARANTINE:
                    self.assertEqual((early.outcome, late.outcome), ('preserved', 'incomplete'))
                else:
                    self.assertEqual((early.outcome, late.outcome), ('preserved', 'preserved'))
                    self.assertEqual(early.seal2['digest'], late.seal2['digest'])
                # Both sides queried and disposed the same quarantine id after reopening.
                self.assertEqual(early.quarantine['loss_id'], late.quarantine['loss_id'])
                self.assertEqual(early.quarantine['newline_ordinal'], 1)

    def test_writer_crash_before_reply_closes_on_recoverable_facts(self):
        j = self.journey('crash', AT_QUARANTINE)
        self.assertEqual(j.outcome, 'preserved')
        self.assertFalse((j.root / 'reply.tail').exists())
        self.assertEqual(json.loads((j.root / 'f1.dur').read_text())['durable_size'], 131083)

    def test_late_fsync_is_beyond_both_cutoffs(self):
        reference = self.journey('after-quarantine', AT_QUARANTINE)
        for cutoff in (AT_QUARANTINE, PAST_NEWLINE):
            with self.subTest(cutoff=cutoff):
                j = self.journey('after-scan', cutoff)
                self.assertEqual(j.outcome, 'incomplete')
                # Same tail content and same ordinary command records as the pair runs.
                self.assertEqual(j.normal, reference.normal)
                # The ledger did receive the tail bytes; that alone proves nothing durable.
                with connect(j.db_path, readonly=True) as db:
                    tail_hex = db.execute(
                        'SELECT bytes_hex FROM chunks WHERE stream=? AND ordinal=1 AND start=131073',
                        ('app',)).fetchone()[0]
                self.assertEqual(bytes.fromhex(tail_hex), TAIL)
                self.assertIsNone(j.supplement)

    def test_same_path_different_segment_cannot_be_supplemented(self):
        def swap(j):
            original = (j.root / 'f1').read_bytes()
            # Same path, a different segment of the same length.
            replace_file(j.root / 'f1', b's' * 131083)
            impostor = collect_proofs(j.driver.db, 'app', 'oversize-1', str(j.root))
            _, _, refused = j.driver.cmd('dispose-quarantine', actor='incident',
                                         loss_id='oversize-1', cutoff=j.cutoff, proofs=impostor)
            self.assertEqual(refused['code'], 'original_content_mismatch')
            # Same path holding only the next line.
            replace_file(j.root / 'f1', b'valid\n')
            with self.assertRaises(Rejected) as failure:
                collect_proofs(j.driver.db, 'app', 'oversize-1', str(j.root))
            self.assertEqual(failure.exception.result['code'], 'original_short')
            # Hand-built proofs that name the wrong identity, range, or segment set.
            base = [{'ordinal': 0, 'fingerprint': 'f0', 'start': 5, 'stop': 131077,
                     'digest': hashlib.sha256(Q).hexdigest()},
                    {'ordinal': 1, 'fingerprint': 'f1', 'start': 0, 'stop': 131077,
                     'digest': hashlib.sha256(R + b'Zend\n').hexdigest()}]
            for mutated, code in (
                    (base[:1], 'original_proof_incomplete'),
                    ([base[0] | {'fingerprint': 'f9'}, base[1]], 'original_identity_mismatch'),
                    ([base[0] | {'start': 6}, base[1]], 'original_range_mismatch'),
                    ([base[0], base[1] | {'digest': '0' * 64}], 'original_content_mismatch')):
                _, _, refused = j.driver.cmd('dispose-quarantine', actor='incident',
                                             loss_id='oversize-1', cutoff=j.cutoff, proofs=mutated)
                self.assertEqual(refused['code'], code)
            _, _, still = j.driver.cmd('seal', actor='archivist', seal='seal2',
                                       expected_through=1, through=2)
            self.assertEqual(still['code'], 'quarantine_undisposed')
            # Recover the original segment; only then may a real disposition release it.
            replace_file(j.root / 'f1', original)

        j = self.journey('after-quarantine', PAST_NEWLINE, hook=swap)
        self.assertEqual(j.outcome, 'preserved')

    def test_unreadable_original_is_never_concluded_incomplete(self):
        def obscure(j):
            original = (j.root / 'f1').read_bytes()
            marker = (j.root / 'f1.dur').read_bytes()
            os.remove(j.root / 'f1')
            os.mkdir(j.root / 'f1')
            with self.assertRaises(Rejected) as failure:
                collect_proofs(j.driver.db, 'app', 'oversize-1', str(j.root))
            self.assertEqual(failure.exception.result['code'], 'original_unreadable')
            (j.root / 'f1.dur').write_bytes(b'{corrupt')
            with self.assertRaises(Rejected) as failure:
                collect_notes(j.driver.db, 'app', str(j.root))
            self.assertEqual(failure.exception.result['code'], 'marker_unreadable')
            self.assertIsNone(j.driver.row('SELECT * FROM dispositions WHERE loss_id=?',
                                           ('oversize-1',)))
            _, _, still = j.driver.cmd('seal', actor='archivist', seal='seal2',
                                       expected_through=1, through=2)
            self.assertEqual(still['code'], 'quarantine_undisposed')
            os.rmdir(j.root / 'f1')
            replace_file(j.root / 'f1', original)
            replace_file(j.root / 'f1.dur', marker)

        j = self.journey('after-quarantine', AT_QUARANTINE, hook=obscure)
        self.assertEqual(j.outcome, 'incomplete')
        self.assertEqual(j.disposition['shortfall'], SHORTFALL)

    def test_disabled_stream_keeps_current_processing(self):
        with connect(':memory:') as db:
            d = Driver(db)
            d.cmd('register', fingerprint='f0', **ROLES)
            d.cmd('observe', actor='reader', ordinal=0, fingerprint='f0', start=0,
                  data_hex=b'boot\n'.hex())
            self.assertEqual(d.cmd('scan', actor='reader', ordinal=0, offset=0,
                                   budget=300)[2]['emitted'], [1])
            _, _, seal1 = d.cmd('seal', actor='archivist', seal='seal1', expected_through=0,
                                through=1)
            self.assertEqual(seal1['status'], 'sealed')
            d.cmd('observe', actor='reader', ordinal=0, fingerprint='f0', start=5,
                  data_hex=Q[:65536].hex())
            d.cmd('observe', actor='reader', ordinal=0, fingerprint='f0', start=65541,
                  data_hex=Q[65536:].hex())
            d.cmd('rotate', actor='writer', ordinal=0, fingerprint='f0', size=131077,
                  successor='f1')
            d.cmd('observe', actor='reader', ordinal=1, fingerprint='f1', start=0,
                  data_hex=R[:65536].hex())
            d.cmd('observe', actor='reader', ordinal=1, fingerprint='f1', start=65536,
                  data_hex=R[65536:].hex())
            d.cmd('observe', actor='reader', ordinal=1, fingerprint='f1', start=131072,
                  data_hex=b'Z'.hex())
            scan = d.cmd('scan', actor='reader', ordinal=0, offset=5, budget=262144)[2]
            self.assertEqual((scan['ordinal'], scan['offset']), (1, 131072))
            _, _, note = d.cmd('note-durable', actor='reader', ordinal=1, fingerprint='f1',
                               durable_size=131073)
            self.assertEqual(note['code'], 'preservation_not_enabled')
            _, _, drop = d.cmd('drop-oversize', actor='incident', loss_id='oversize-1',
                               ordinal=1, offset=131072)
            self.assertEqual(drop['status'], 'oversize_quarantined')
            d.cmd('observe', actor='reader', ordinal=1, fingerprint='f1', start=131073,
                  data_hex=TAIL.hex())
            self.assertEqual(d.cmd('scan', actor='reader', ordinal=1, offset=131072,
                                   budget=300)[2]['emitted'], [2])
            _, _, sealed = d.cmd('seal', actor='archivist', seal='seal2', expected_through=1,
                                 through=2)
            self.assertEqual(sealed['status'], 'sealed')
            _, _, disposed = d.cmd('dispose-quarantine', actor='incident', loss_id='oversize-1',
                                   cutoff=AT_QUARANTINE, proofs=[])
            self.assertEqual(disposed['code'], 'preservation_not_enabled')
            self.assertIsNone(d.row('SELECT * FROM oversize_quarantines'))
            self.assertTrue(audit(db, HANDLERS)['verified'])


if __name__ == '__main__':
    unittest.main()
