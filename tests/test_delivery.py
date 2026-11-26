"""Archive and shipment decisions remain independently exercisable."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from rotcursor.packet import packet
from rotcursor.validation import Rejected
from rotcursor.service import HANDLERS
from rotcursor.store import connect, submit
from tests.support import InMemory, Scenario


class DeliveryTests(InMemory, unittest.TestCase):
    def test_archive_chain_append_rejects_stale_boundary_and_missing_line(self):
        c = self.case
        c.prepare_lines()
        self.assertEqual(c.seal(1, actor='dispatch')['code'], 'unauthorized')
        first = c.seal(1)
        self.assertEqual(c.seal(2)['code'], 'stale_archive_head')
        self.assertEqual(c.seal(3, expected_through=1)['code'], 'unframed_prefix')
        last = c.seal(2, expected_through=1)
        self.assertEqual(last['record_count'], 1)
        self.assertEqual(c.scalar("SELECT prior_digest FROM archive_seals WHERE seal='seal2'"), first['digest'])
        self.assertEqual(c.scalar('SELECT COUNT(*) FROM shipment_receipts'), 0)

    def test_permit_is_bounded_by_revision_expiry_and_through(self):
        c = self.case
        c.prepare_lines()
        c.route('live-if-authorized')
        self.assertEqual(c.offer()['code'], 'live_scope_missing')
        c.permit(through=1)
        self.assertEqual(c.offer(through=2)['code'], 'live_scope_missing')
        self.assertEqual(c.offer(now=8)['code'], 'live_permit_expired')
        c.route('live-if-authorized', expected_revision=1)
        self.assertEqual(c.permit()['code'], 'stale_route')
        self.assertEqual(c.offer(revision=2)['code'], 'live_scope_missing')
        self.assertEqual(c.permit(revision=2)['status'], 'live_authorized')
        self.assertEqual(c.offer(revision=2)['status'], 'offered')

    def test_expired_live_handoff_can_reoffer_only_after_archive_catches_up(self):
        c = self.case
        c.prepare_lines()
        c.route('live-if-authorized')
        c.permit()
        first = c.offer()
        take = dict(actor='dispatch', batch='batch', fence=1, now=8, lease=5)
        self.assertEqual(c.receipt(first, now=8)['code'], 'handoff_lease_expired')
        self.assertEqual(c.call('takeover', **take)['code'], 'live_permit_expired')
        self.assertEqual(c.scalar('SELECT fence FROM handoffs'), 1)
        c.seal(1)
        next_offer = c.call('takeover', **take)
        self.assertEqual((next_offer['basis'], next_offer['digest']), ('sealed', first['digest']))
        self.assertEqual(c.receipt(next_offer, now=9)['status'], 'delivered')

    def test_independent_writers_race_for_one_open_handoff(self):
        with TemporaryDirectory() as directory:
            filename = Path(directory) / 'race.sqlite'
            with connect(filename) as db:
                c = Scenario(db)
                c.prepare_lines()
                c.seal(1)
                c.route()

            def offer(batch):
                command = dict(actor='dispatch', stream='app', batch=batch, revision=1,
                               expected_through=0, through=1, now=2, lease=5)
                with connect(filename) as db:
                    return submit(db, HANDLERS, batch, 'offer', command)

            with ThreadPoolExecutor(max_workers=2) as workers:
                actual = list(workers.map(offer, ('east', 'west')))
            self.assertEqual(sorted(answer['status'] for answer in actual), ['offered', 'rejected'])
            loser = next(answer for answer in actual if answer['status'] == 'rejected')
            self.assertEqual(loser['code'], 'handoff_already_open')
            with connect(filename, readonly=True) as db:
                self.assertEqual(db.execute('SELECT COUNT(*) FROM handoffs').fetchone()[0], 1)

    def test_receiver_packet_preserves_bytes_and_revalidates_manifest(self):
        c = self.case
        c.prepare_lines()
        c.route()
        c.seal(2)
        offer = c.offer(through=2)
        answer = packet(self.db, 'app', 'batch', 1, 'sink', 3)
        self.assertEqual(answer['digest'], offer['digest'])
        self.assertEqual([bytes.fromhex(row['payload_hex']) for row in answer['records']],
                         [b'alpha\n', b'beta\n'])
        with self.assertRaisesRegex(Rejected, 'unauthorized'):
            packet(self.db, 'app', 'batch', 1, 'dispatch', 3)
        with self.assertRaisesRegex(Rejected, 'handoff_lease_expired'):
            packet(self.db, 'app', 'batch', 1, 'sink', 8)
        self.db.execute("UPDATE lines SET payload_hex='00' WHERE number=2")
        with self.assertRaisesRegex(Rejected, 'handoff_manifest_inconsistent'):
            packet(self.db, 'app', 'batch', 1, 'sink', 3)
