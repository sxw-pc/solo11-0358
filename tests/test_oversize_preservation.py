"""Repeatable acceptance for quarantined oversized-record preservation.

Two local processes and real files stand in for the runtime writer and the
node collector:

* ``tests.runtime_worker`` owns the segment files, performs real
  ``write``/``fsync`` calls and records a durability marker per fsync.
* The collector is driven through the production CLI (``python -m rotcursor``),
  so every ledger mutation goes through the serialized command journal.

Durability ordering is decided only from the fsync marker files (a real local
persistence boundary), never from request acceptance, reply arrival, or the
order in which observations ran.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

from rotcursor.audit import audit
from rotcursor.service import HANDLERS
from rotcursor.store import connect

WORKER = str(Path(__file__).with_name('runtime_worker.py'))
Q = 131072
R = 131072
SEG0 = 'f0'
SEG1 = 'f1'
PATH0 = 'segments/seg0.log'
PATH1 = 'segments/seg1.log'
LOSS = 'too-long'
HEAD = b'r' * R + b'Z'
TAIL = b'end\nvalid\n'
FULL_TAIL = HEAD + TAIL
ORIGINAL = b'q' * Q + b'r' * R + b'Zend\n'
BOOT = b'boot\n'
ROTATE_AT = 131077
MAX_LINE_PENDING = 262144


class Runtime:
    """The runtime writer process and its on-disk durability evidence."""

    def __init__(self, root):
        self.root = Path(root)
        (self.root / 'segments').mkdir(parents=True, exist_ok=True)
        self.sync = self.root / 'sync.jsonl'
        self.paths = {SEG0: PATH0, SEG1: PATH1}
        self.marker_seq = 0

    def file_path(self, fingerprint):
        return self.root / self.paths[fingerprint]

    def _spawn(self, payload):
        request = self.root / f'request-{os.getpid()}-{time.monotonic_ns()}.json'
        request.write_text(json.dumps(payload), encoding='utf-8')
        process = subprocess.Popen([sys.executable, '-I', WORKER, str(request)])
        return process

    def run(self, ops, hold=False):
        process = self._spawn({'root': str(self.root), 'hold': hold,
                               'segments': [{'fingerprint': f, 'path': p} for f, p in self.paths.items()],
                               'ops': ops})
        return process

    def reap(self):
        (self.root / 'go').write_text('go', encoding='utf-8')
        process = self._spawn({'root': str(self.root), 'mode': 'reap', 'segments': []})
        process.wait(timeout=10)
        return json.loads((self.root / 'reply.json').read_text(encoding='utf-8'))

    def wait_marker(self, seq, timeout=10):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.sync.exists() and self._markers() and self._markers()[-1]['seq'] >= seq:
                return
            time.sleep(0.01)
        raise AssertionError(f'fsync marker {seq} never became durable')

    def _markers(self):
        if not self.sync.exists():
            return []
        return [json.loads(line) for line in self.sync.read_text(encoding='utf-8').splitlines() if line]

    def snapshot(self):
        markers = self._markers()
        latest = {}
        for marker in markers:
            latest[marker['fingerprint']] = marker
        segments = []
        for fingerprint, path in self.paths.items():
            marker = latest.get(fingerprint)
            if marker is None:
                segments.append({'fingerprint': fingerprint, 'path': path, 'size': 0,
                                 'digest': hashlib.sha256(b'').hexdigest()})
            else:
                segments.append({'fingerprint': fingerprint, 'path': path,
                                 'size': marker['size'], 'digest': marker['digest']})
        return {'seq': markers[-1]['seq'] if markers else 0, 'segments': segments}

    def marker_seq_at(self, seq):
        marker = next(item for item in self._markers() if item['seq'] == seq)
        return {'seq': seq,
                'segments': [{'fingerprint': marker['fingerprint'], 'path': marker['path'],
                              'size': marker['size'], 'digest': marker['digest']}]}

    def read(self, fingerprint, start, stop):
        data = self.file_path(fingerprint).read_bytes()
        return data[start:stop]

    def digest_of(self, fingerprint):
        return hashlib.sha256(self.file_path(fingerprint).read_bytes()).hexdigest()


class Collector:
    """The collector process, driven entirely through the production CLI."""

    def __init__(self, root, dbname='rotation.sqlite'):
        self.db = str(Path(root) / dbname)
        self.counter = 0

    def command(self, action, payload, expect_reject=False):
        self.counter += 1
        request_file = Path(self.db).parent / f'req-{self.counter}.json'
        request_file.write_text(json.dumps(payload), encoding='utf-8')
        completed = subprocess.run(
            [sys.executable, '-m', 'rotcursor', '--db', self.db, 'command',
             f'req:{self.counter}', action, '--file', str(request_file)],
            cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, check=False)
        answer = json.loads(completed.stdout)
        if expect_reject:
            assert answer['status'] == 'rejected', (action, answer)
        else:
            assert answer['status'] != 'rejected', (action, answer)
        return answer

    def init(self):
        completed = subprocess.run([sys.executable, '-m', 'rotcursor', '--db', self.db, 'init'],
                                   cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True,
                                   check=False)
        assert completed.returncode == 0, completed.stderr

    def register(self):
        return self.command('register', dict(stream='app', fingerprint=SEG0, writer='writer', reader='reader',
                                             archivist='archivist', dispatcher='dispatch', incident='incident',
                                             owner='owner', risk='risk'))

    def enable(self, cutoff):
        return self.command('enable-preservation',
                            dict(actor='owner', stream='app', cutoff=cutoff))

    def observe_file(self, runtime, ordinal, start, stop):
        data = runtime.read(SEG1 if ordinal else SEG0, start, stop)
        return self.command('observe', dict(actor='reader', stream='app', ordinal=ordinal,
                                            fingerprint=SEG1 if ordinal else SEG0, start=start,
                                            data_hex=data.hex()))

    def observe_hex(self, ordinal, start, data):
        return self.command('observe', dict(actor='reader', stream='app', ordinal=ordinal,
                                            fingerprint=SEG1 if ordinal else SEG0, start=start,
                                            data_hex=data.hex()))

    def rotate(self, size):
        return self.command('rotate', dict(actor='writer', stream='app', ordinal=0, fingerprint=SEG0,
                                           size=size, successor=SEG1))

    def scan(self, ordinal, offset, budget=262144):
        return self.command('scan', dict(actor='reader', stream='app', ordinal=ordinal, offset=offset,
                                         budget=budget))

    def drop(self, runtime):
        return self.command('drop-oversize',
                            dict(actor='incident', stream='app', loss_id=LOSS, ordinal=1, offset=R,
                                 runtime=runtime.snapshot()))

    def note_crossing(self, runtime):
        return self.command('note-crossing',
                            dict(actor='incident', stream='app', loss_id=LOSS,
                                 runtime=runtime.snapshot()))

    def reads(self, runtime):
        seg0 = runtime.read(SEG0, 5, ROTATE_AT)
        seg1 = runtime.read(SEG1, 0, R + 5)
        return [
            dict(ordinal=0, start=5, stop=ROTATE_AT, data_hex=seg0.hex()),
            dict(ordinal=1, start=0, stop=R + 5, data_hex=seg1.hex()),
        ]

    def preserve(self, runtime):
        return self.command('preserve-oversize',
                            dict(actor='incident', stream='app', loss_id=LOSS,
                                 runtime=runtime.snapshot(), reads=self.reads(runtime)))

    def seal_line2(self):
        return self.command('seal', dict(actor='archivist', stream='app', seal='seal2',
                                         expected_through=1, through=2), expect_reject=False)

    def seal_line2_expect_reject(self):
        return self.command('seal', dict(actor='archivist', stream='app', seal='seal2',
                                         expected_through=1, through=2), expect_reject=True)

    def route_and_ack_line1(self):
        self.command('set-route', dict(actor='owner', stream='app', expected_revision=0,
                                       receiver='sink', policy='archive-first'))
        offer = self.command('offer', dict(actor='dispatch', stream='app', batch='batch1', revision=1,
                                           expected_through=0, through=1, now=3, lease=20))
        return self.command('ack', dict(actor='sink', stream='app', batch='batch1', fence=1, now=4,
                                        digest=offer['digest']))

    def route_and_ack_line2(self):
        self.command('set-route', dict(actor='owner', stream='app', expected_revision=1,
                                       receiver='sink', policy='archive-first'))
        offer = self.command('offer', dict(actor='dispatch', stream='app', batch='batch2', revision=2,
                                           expected_through=1, through=2, now=5, lease=20))
        return self.command('ack', dict(actor='sink', stream='app', batch='batch2', fence=1, now=6,
                                        digest=offer['digest']))


def observe_segment0(collector, runtime):
    chunks = [(start, min(start + 65536, Q)) for start in range(0, Q, 65536)]
    chunks.append((Q, ROTATE_AT))
    for start, stop in chunks:
        collector.observe_file(runtime, 0, start, stop)


def append_q_segment(collector, runtime):
    """Durably write the q block, rotate, observe it and advance the cursor.

    The cursor leaves the retired segment but must not consume any byte of the
    new segment: the original scan is required to stop at new-segment offset
    131072 with the full q+r prefix pending.
    """
    worker = runtime.run([{'op': 'append', 'fingerprint': SEG0, 'data_hex': (b'q' * Q).hex()},
                          {'op': 'fsync', 'fingerprint': SEG0, 'seq': 2}])
    worker.wait(timeout=10)
    runtime.wait_marker(2)
    collector.rotate(ROTATE_AT)
    observe_segment0(collector, runtime)
    # From (0, 5) consume exactly the q bytes to the retired segment's end.
    parked = collector.scan(0, 5, budget=Q)
    assert (parked['ordinal'], parked['offset'], parked['pending']) == (1, 0, Q), parked
    return parked


def observe_r_block(collector, runtime):
    for start in range(0, R, 65536):
        collector.observe_file(runtime, 1, start, min(start + 65536, R))


def observe_head(collector, runtime):
    collector.observe_file(runtime, 1, R, R + 1)


def observe_tail(collector, runtime):
    collector.observe_file(runtime, 1, R + 1, R + 1 + len(TAIL))


def boot_and_ack(collector, runtime, cutoff=None):
    """Real commands: receiver signs for ordinary line 1 (boot)."""
    collector.register()
    if cutoff is not None:
        collector.enable(cutoff)
    worker = runtime.run([{'op': 'append', 'fingerprint': SEG0, 'data_hex': BOOT.hex()},
                          {'op': 'fsync', 'fingerprint': SEG0, 'seq': 1}])
    worker.wait(timeout=10)
    runtime.wait_marker(1)
    collector.observe_file(runtime, 0, 0, 5)
    scan = collector.scan(0, 0)
    assert scan['emitted'] == [1]
    collector.command('seal', dict(actor='archivist', stream='app', seal='seal1',
                                   expected_through=0, through=1))
    ack = collector.route_and_ack_line1()
    assert ack['status'] == 'delivered'


def stage_head(collector, runtime, buffered=False):
    """Write and observe r*131072 plus the single Z overflow evidence.

    The head always occupies segment offsets 0..131072.  When ``buffered`` the
    bytes are handed to the collector while the segment file stays unfsync'd.
    """
    if buffered:
        # The collector receives the head bytes straight from the runtime
        # buffer before any fsync; the segment file is created but stays empty.
        runtime.file_path(SEG1).write_bytes(b'')
        for start in range(0, R, 65536):
            collector.observe_hex(1, start, b'r' * min(65536, R - start))
        collector.observe_hex(1, R, b'Z')
        # The file on disk lags the collector ledger and is never fsync'd here.
        runtime.file_path(SEG1).write_bytes(b'r' * R + b'Z')
        return
    worker = runtime.run([{'op': 'append', 'fingerprint': SEG1, 'data_hex': HEAD.hex()},
                          {'op': 'fsync', 'fingerprint': SEG1, 'seq': 3}])
    worker.wait(timeout=10)
    runtime.wait_marker(3)
    observe_r_block(collector, runtime)
    observe_head(collector, runtime)


def scan_to_limit(collector):
    """Fill the line limit through the r block, then prove overflow with Z."""
    filled = collector.scan(1, 0, budget=R)
    assert (filled['ordinal'], filled['offset'], filled['pending'], filled['status']) == (
        1, R, MAX_LINE_PENDING, 'budget_exhausted'), filled
    # The observed Z proves overflow; the cursor stays at new-segment 131072.
    limit = collector.scan(1, R, budget=1)
    assert limit['status'] == 'line_limit', limit
    assert (limit['ordinal'], limit['offset'], limit['pending']) == (1, R, MAX_LINE_PENDING), limit
    return limit


def build_quarantine(collector, runtime, timing):
    """Stage the oversized record and the actual drop-oversize disposition.

    ``timing`` orders only the runtime fsync of the tail write
    (``end\\nvalid\\n``) relative to the quarantine commit.  The head (r block
    plus Z) is always durable and observed first; the tail is appended after Z.
    """
    append_q_segment(collector, runtime)
    stage_head(collector, runtime, buffered=(timing == 'buffered'))

    held = None
    if timing == 'pre':
        # The tail write is really durable before the quarantine, but its
        # receipt is held until afterwards.
        held = runtime.run([{'op': 'append', 'fingerprint': SEG1, 'data_hex': TAIL.hex()},
                            {'op': 'fsync', 'fingerprint': SEG1, 'seq': 4}], hold=True)
        runtime.wait_marker(4)
    elif timing == 'post':
        # The write request is accepted and buffered; the real fsync and the
        # receipt both arrive only after the quarantine commits.
        held = runtime.run([{'op': 'append', 'fingerprint': SEG1, 'data_hex': TAIL.hex()}], hold=True)
    elif timing != 'buffered':
        raise AssertionError(timing)

    limit = scan_to_limit(collector)

    # The quarantine commits while the post/buffered tail is not durable.
    drop = collector.drop(runtime)
    assert drop['status'] == 'oversize_quarantined', drop

    if timing == 'post':
        # A fresh runtime process performs the real fsync after the quarantine;
        # the original writer never has to answer again.
        worker = runtime.run([{'op': 'fsync', 'fingerprint': SEG1, 'seq': 4}])
        worker.wait(timeout=10)
        runtime.wait_marker(4)

    if held is not None:
        held.wait(timeout=10)
        runtime.reap()
    return drop


def frame_valid(collector, runtime, timing):
    if timing == 'buffered':
        # The runtime hands the buffered tail bytes to the collector; framing
        # genuinely crosses the first newline before the segment file fsyncs.
        collector.observe_hex(1, R + 1, TAIL)
        scan = collector.scan(1, R)
        assert scan['emitted'] == [2], scan
        # Only now does the runtime append and fsync the tail to its own file.
        with open(runtime.file_path(SEG1), 'ab') as handle:
            handle.write(TAIL)
            handle.flush()
            os.fsync(handle.fileno())
        worker = runtime.run([{'op': 'fsync', 'fingerprint': SEG1, 'seq': 4}])
        worker.wait(timeout=10)
        runtime.wait_marker(4)
        return scan
    observe_tail(collector, runtime)
    scan = collector.scan(1, R)
    assert scan['emitted'] == [2], scan
    return scan


class PreservationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.runtime = Runtime(self.root / 'runtime')
        self.collector = Collector(self.root)
        self.collector.init()

    def tearDown(self):
        self.temp.cleanup()

    def audit_verified(self):
        with connect(self.collector.db, readonly=True) as db:
            report = audit(db, HANDLERS)
        self.assertTrue(report['verified'], report)
        return report

    def assert_original_piece(self, answer):
        self.assertEqual(answer['status'], 'original_preserved')
        self.assertEqual(answer['byte_length'], len(ORIGINAL))
        self.assertEqual((answer['newline_ordinal'], answer['newline_offset']), (1, R + 4))
        with connect(self.collector.db, readonly=True) as db:
            row = db.execute('SELECT * FROM preservation_pieces WHERE stream=? AND loss_id=?',
                             ('app', LOSS)).fetchone()
            self.assertIsNotNone(row)
            payload = bytes.fromhex(row['payload_hex'])
            self.assertEqual(payload, ORIGINAL)
            self.assertEqual(row['byte_length'], 262149)
            self.assertEqual(json.loads(row['spans']),
                             [[0, 5, ROTATE_AT], [1, 0, R + 5]])
            self.assertEqual(row['piece_digest'],
                             hashlib.sha256(json.dumps(
                                 ['app', LOSS, [[0, 5, ROTATE_AT], [1, 0, R + 5]], ORIGINAL.hex()],
                                 sort_keys=True, separators=(',', ':')).encode()).hexdigest())
            segment0 = db.execute('SELECT fingerprint FROM segments WHERE stream=? AND ordinal=0',
                                  ('app',)).fetchone()['fingerprint']
            segment1 = db.execute('SELECT fingerprint FROM segments WHERE stream=? AND ordinal=1',
                                  ('app',)).fetchone()['fingerprint']
            self.assertEqual((segment0, segment1), (SEG0, SEG1))
        self.assertEqual(runtime_digest(self.runtime, SEG0, 5, ROTATE_AT),
                         hashlib.sha256(b'q' * Q).hexdigest())

    def test_quarantine_cutoff_admits_only_bytes_durable_at_commit(self):
        collector, runtime = self.collector, self.runtime
        boot_and_ack(collector, runtime, 'quarantine-cutoff')

        # Run A: tail fsync landed before the quarantine.
        build_quarantine(collector, runtime, 'pre')
        blocked = collector.seal_line2_expect_reject()
        self.assertEqual(blocked['code'], 'quarantine_undisposed')
        frame_valid(collector, runtime, 'pre')
        preserved = collector.preserve(runtime)
        self.assert_original_piece(preserved)
        seal = collector.seal_line2()
        self.assertEqual(seal['record_count'], 1)
        ack = collector.route_and_ack_line2()
        self.assertEqual(ack['status'], 'delivered')
        self.assert_ordinary_lines()
        report = self.audit_verified()
        self.assertIn('preservation_pieces', report['compared_business_tables'])

    def test_quarantine_cutoff_records_evidence_backed_incompletion(self):
        collector, runtime = self.collector, self.runtime
        boot_and_ack(collector, runtime, 'quarantine-cutoff')

        # Run B: head (r+Z = 131073 bytes) is durable at the quarantine, but the
        # tail that completes the original through its newline is not yet fsync'd.
        build_quarantine(collector, runtime, 'post')
        frame_valid(collector, runtime, 'post')
        excluded = collector.preserve(runtime)
        self.assertEqual(excluded['status'], 'original_excluded')
        self.assertEqual(excluded['reason'], 'not_durable_at_cutoff')
        self.assertEqual((excluded['ordinal'], excluded['durable'], excluded['required']),
                         (1, R + 1, R + 5))
        with connect(self.collector.db, readonly=True) as db:
            self.assertIsNone(db.execute(
                'SELECT 1 FROM preservation_pieces WHERE stream=? AND loss_id=?', ('app', LOSS)).fetchone())
            case = db.execute('SELECT * FROM oversize_cases WHERE stream=? AND loss_id=?',
                              ('app', LOSS)).fetchone()
            self.assertEqual(case['state'], 'excluded')
        seal = collector.seal_line2()
        with connect(self.collector.db, readonly=True) as db:
            bound = db.execute('SELECT * FROM seal_preservation WHERE stream=? AND seal=?',
                               ('app', 'seal2')).fetchone()
            self.assertEqual(bound['outcome'], 'excluded')
            self.assertEqual(bound['reason'], 'not_durable_at_cutoff')
        collector.route_and_ack_line2()
        self.assert_ordinary_lines()
        self.audit_verified()

    def test_newline_cutoff_preserves_actual_original_on_both_orderings(self):
        for timing in ('pre', 'post'):
            with self.subTest(timing=timing):
                root = Path(tempfile.mkdtemp())
                try:
                    runtime = Runtime(root / 'runtime')
                    collector = Collector(root)
                    collector.init()
                    boot_and_ack(collector, runtime, 'newline-cutoff')
                    build_quarantine(collector, runtime, timing)
                    frame_valid(collector, runtime, timing)
                    crossing = collector.note_crossing(runtime)
                    self.assertTrue(crossing['durable'])
                    self.assertEqual((crossing['ordinal'], crossing['offset']), (1, R + 4))
                    preserved = collector.preserve(runtime)
                    self.assert_original_piece(preserved)
                    collector.seal_line2()
                    collector.route_and_ack_line2()
                    with connect(collector.db, readonly=True) as db:
                        lines = [(row['number'], bytes.fromhex(row['payload_hex']))
                                 for row in db.execute('SELECT * FROM lines ORDER BY number')]
                    self.assertEqual(lines, [(1, BOOT), (2, b'valid\n')])
                    with connect(collector.db, readonly=True) as db:
                        self.assertTrue(audit(db, HANDLERS)['verified'])
                finally:
                    shutil.rmtree(root)

    def test_buffered_bytes_are_over_boundary_under_either_cutoff(self):
        for cutoff in ('quarantine-cutoff', 'newline-cutoff'):
            with self.subTest(cutoff=cutoff):
                root = Path(tempfile.mkdtemp())
                try:
                    runtime = Runtime(root / 'runtime')
                    collector = Collector(root)
                    collector.init()
                    boot_and_ack(collector, runtime, cutoff)
                    build_quarantine(collector, runtime, 'buffered')
                    frame = frame_valid(collector, runtime, 'buffered')
                    self.assertEqual(frame['emitted'], [2])
                    if cutoff == 'newline-cutoff':
                        crossing = collector.note_crossing(runtime)
                        self.assertFalse(crossing['durable'])
                        # Even once the runtime finishes fsync, the recorded
                        # boundary fact still proves the original was over-bound.
                        runtime.wait_marker(4)
                        answer = collector.preserve(runtime)
                        self.assertEqual(answer['status'], 'original_excluded')
                        self.assertEqual(answer['reason'], 'over_boundary')
                    else:
                        answer = collector.preserve(runtime)
                        self.assertEqual(answer['status'], 'original_excluded')
                        self.assertEqual(answer['reason'], 'not_durable_at_cutoff')
                    with connect(collector.db, readonly=True) as db:
                        self.assertIsNone(db.execute(
                            'SELECT 1 FROM preservation_pieces WHERE stream=? AND loss_id=?',
                            ('app', LOSS)).fetchone())
                    collector.seal_line2()
                    with connect(collector.db, readonly=True) as db:
                        self.assertTrue(audit(db, HANDLERS)['verified'])
                finally:
                    shutil.rmtree(root)

    def test_disposition_and_shipment_are_idempotent_after_acknowledgment(self):
        collector, runtime = self.collector, self.runtime
        boot_and_ack(collector, runtime, 'newline-cutoff')
        build_quarantine(collector, runtime, 'pre')
        frame_valid(collector, runtime, 'pre')
        collector.note_crossing(runtime)
        collector.preserve(runtime)
        collector.seal_line2()
        collector.route_and_ack_line2()

        again_drop = collector.command('drop-oversize',
                                       dict(actor='incident', stream='app', loss_id=LOSS, ordinal=1,
                                            offset=R, runtime=runtime.snapshot()), expect_reject=True)
        self.assertEqual(again_drop['code'], 'stale_loss_position')
        again_preserve = collector.command('preserve-oversize',
                                           dict(actor='incident', stream='app', loss_id=LOSS,
                                                runtime=runtime.snapshot(), reads=collector.reads(runtime)),
                                           expect_reject=True)
        self.assertEqual(again_preserve['code'], 'oversize_case_resolved')
        # Replaying the exact shipment operation after the receipt cannot create
        # a second handoff or a second ordinary line.
        duplicate_offer = collector.command('offer',
                                            dict(actor='dispatch', stream='app', batch='batch2', revision=2,
                                                 expected_through=1, through=2, now=5, lease=20),
                                            expect_reject=True)
        self.assertEqual(duplicate_offer['code'], 'stale_shipment_head')
        with connect(self.collector.db, readonly=True) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM preservation_pieces').fetchone()[0], 1)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM lines').fetchone()[0], 2)
            receipts = [row['batch'] for row in db.execute('SELECT batch FROM shipment_receipts')]
        self.assertEqual(sorted(receipts), ['batch1', 'batch2'])
        self.audit_verified()

    def test_same_path_different_segment_is_refused_until_original_returns(self):
        collector, runtime = self.collector, self.runtime
        boot_and_ack(collector, runtime, 'quarantine-cutoff')
        build_quarantine(collector, runtime, 'post')
        frame_valid(collector, runtime, 'post')

        # Swap a different segment in behind the same path.  The runtime now
        # presents an identity the quarantine ledger has never registered.
        original = runtime.file_path(SEG1).read_bytes()
        decoy = runtime.root / 'segments' / 'decoy.log'
        decoy.write_bytes(b'x' * len(original))
        swapped = runtime.snapshot()
        entry = next(item for item in swapped['segments'] if item['fingerprint'] == SEG1)
        entry['fingerprint'] = 'f9'
        entry['path'] = 'segments/decoy.log'
        entry['digest'] = hashlib.sha256(decoy.read_bytes()).hexdigest()
        entry['size'] = len(original)
        wrong = collector.command('preserve-oversize',
                                  dict(actor='incident', stream='app', loss_id=LOSS,
                                       runtime=swapped, reads=collector.reads(runtime)),
                                  expect_reject=True)
        self.assertEqual(wrong['code'], 'runtime_identity_unknown')
        blocked = collector.seal_line2_expect_reject()
        self.assertEqual(blocked['code'], 'quarantine_undisposed')

        # A data-level swap behind the registered identity is refused as well.
        swapped_paths = dict(runtime.paths)
        swapped_paths[SEG1] = 'segments/decoy.log'
        runtime.paths = swapped_paths
        mismatch = collector.command('preserve-oversize',
                                     dict(actor='incident', stream='app', loss_id=LOSS,
                                          runtime=runtime.snapshot(),
                                          reads=collector.reads(runtime)), expect_reject=True)
        self.assertEqual(mismatch['code'], 'range_read_mismatch')

        # Recover the original segment and complete one real disposition.
        runtime.paths = {SEG0: PATH0, SEG1: PATH1}
        self.assertEqual(runtime.file_path(SEG1).read_bytes(), original)
        answer = collector.preserve(runtime)
        self.assert_original_piece(answer)
        collector.seal_line2()
        self.audit_verified()

    def test_next_line_only_or_wrong_ranges_cannot_form_the_original(self):
        collector, runtime = self.collector, self.runtime
        boot_and_ack(collector, runtime, 'quarantine-cutoff')
        build_quarantine(collector, runtime, 'pre')
        frame_valid(collector, runtime, 'pre')

        only_valid = [dict(ordinal=1, start=R + 5, stop=R + 11,
                           data_hex=runtime.read(SEG1, R + 5, R + 11).hex())]
        answer = collector.command('preserve-oversize',
                                   dict(actor='incident', stream='app', loss_id=LOSS,
                                        runtime=runtime.snapshot(), reads=only_valid), expect_reject=True)
        self.assertEqual(answer['code'], 'reads_must_match_original')

        wrong_segment = [dict(ordinal=1, start=0, stop=R + 5,
                              data_hex=runtime.read(SEG1, 0, R + 5).hex()),
                         dict(ordinal=0, start=5, stop=ROTATE_AT,
                              data_hex=(b'z' * Q).hex())]
        answer = collector.command('preserve-oversize',
                                   dict(actor='incident', stream='app', loss_id=LOSS,
                                        runtime=runtime.snapshot(), reads=wrong_segment), expect_reject=True)
        self.assertEqual(answer['code'], 'range_read_mismatch')
        self.audit_verified()

    def test_unknown_runtime_state_is_never_treated_as_incomplete(self):
        collector, runtime = self.collector, self.runtime
        boot_and_ack(collector, runtime, 'quarantine-cutoff')
        append_q_segment(collector, runtime)
        worker = runtime.run([{'op': 'append', 'fingerprint': SEG1, 'data_hex': (b'r' * R + b'Z').hex()},
                              {'op': 'fsync', 'fingerprint': SEG1, 'seq': 3}])
        worker.wait(timeout=10)
        observe_r_block(collector, runtime)
        collector.observe_hex(1, R, b'Z')
        limit = scan_to_limit(collector)
        self.assertEqual(limit['status'], 'line_limit')

        # An unreadable marker state cannot substitute for a proven conclusion.
        snapshot = runtime.snapshot()
        snapshot['segments'][1]['fingerprint'] = 'f9'
        answer = collector.command('drop-oversize',
                                   dict(actor='incident', stream='app', loss_id=LOSS, ordinal=1,
                                        offset=R, runtime=snapshot), expect_reject=True)
        self.assertEqual(answer['code'], 'runtime_identity_unknown')
        with connect(self.collector.db, readonly=True) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM oversize_cases').fetchone()[0], 0)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM losses').fetchone()[0], 0)
        self.audit_verified()

    def test_unpreserved_stream_keeps_legacy_behavior(self):
        collector, runtime = self.collector, self.runtime
        boot_and_ack(collector, runtime)
        append_q_segment(collector, runtime)
        worker = runtime.run([{'op': 'append', 'fingerprint': SEG1, 'data_hex': FULL_TAIL.hex()},
                              {'op': 'fsync', 'fingerprint': SEG1, 'seq': 3}])
        worker.wait(timeout=10)
        observe_r_block(collector, runtime)
        collector.observe_hex(1, R, b'Z')
        limit = scan_to_limit(collector)
        self.assertEqual(limit['status'], 'line_limit')
        drop = collector.command('drop-oversize',
                                 dict(actor='incident', stream='app', loss_id=LOSS, ordinal=1, offset=R))
        self.assertEqual(drop['status'], 'oversize_quarantined')
        self.assertNotIn('cutoff', drop)
        frame_valid(collector, runtime, 'post')
        seal = collector.seal_line2()
        self.assertEqual(seal['status'], 'sealed')
        with connect(self.collector.db, readonly=True) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM oversize_cases').fetchone()[0], 0)
        self.audit_verified()

    def test_reopen_disposes_same_quarantine_from_fresh_processes(self):
        collector, runtime = self.collector, self.runtime
        boot_and_ack(collector, runtime, 'quarantine-cutoff')
        build_quarantine(collector, runtime, 'post')
        frame_valid(collector, runtime, 'post')

        # Reopen both the ledger and the runtime evidence with new connections.
        with connect(self.collector.db) as db:
            case = db.execute('SELECT * FROM oversize_cases WHERE stream=? AND loss_id=?',
                              ('app', LOSS)).fetchone()
            self.assertEqual(case['state'], 'open')
            evidence = json.loads(db.execute(
                'SELECT segments FROM oversize_evidence WHERE stream=? AND loss_id=? AND point=?',
                ('app', LOSS, 'quarantine')).fetchone()['segments'])
        durable_sizes = {item['fingerprint']: item['size'] for item in evidence['segments']}
        self.assertEqual(durable_sizes[SEG1], R + 1)

        fresh_collector = Collector(self.root, dbname='rotation.sqlite')
        fresh_collector.counter = collector.counter
        answer = fresh_collector.preserve(runtime)
        self.assertEqual(answer['reason'], 'not_durable_at_cutoff')
        fresh_collector.seal_line2()
        self.audit_verified()

    def assert_ordinary_lines(self):
        with connect(self.collector.db, readonly=True) as db:
            lines = [(row['number'], bytes.fromhex(row['payload_hex']))
                     for row in db.execute('SELECT * FROM lines ORDER BY number')]
        self.assertEqual(lines, [(1, BOOT), (2, b'valid\n')])


def runtime_digest(runtime, fingerprint, start, stop):
    return hashlib.sha256(runtime.read(fingerprint, start, stop)).hexdigest()


if __name__ == '__main__':
    unittest.main()
