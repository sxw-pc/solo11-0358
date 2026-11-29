"""Risk revocation of a live permit halts, then archive-sealed resume completes a delivery."""
import unittest

from rotcursor.audit import audit
from rotcursor.packet import packet
from rotcursor.service import HANDLERS
from rotcursor.validation import Rejected
from tests.support import InMemory


def prepare_three(case):
    case.register()
    case.observe(0, 0, b'alpha\nbeta\ngamma\n')
    case.scan(0, 0)


class RevocationTests(InMemory, unittest.TestCase):
    def stage_signed_first_line(self):
        c = self.case
        prepare_three(c)
        c.route('live-if-authorized')
        c.permit(through=3, expires=40)
        first = c.offer(batch='first', through=1, now=10, lease=20)
        self.assertEqual(first['basis'], 'live')
        self.assertEqual(c.receipt(first, now=11)['through'], 1)
        return first

    def test_revoke_holds_live_batch_until_archive_sealed_resume(self):
        c = self.case
        first = self.stage_signed_first_line()
        second = c.offer(batch='second', expected_through=1, through=3, now=12, lease=20)
        self.assertEqual((second['basis'], second['lease_until'], second['fence']), ('live', 32, 1))
        wire = packet(self.db, 'app', 'second', 1, 'sink', 12)
        self.assertEqual(([row['number'] for row in wire['records']], wire['digest']), ([2, 3], second['digest']))
        c.route('archive-first', expected_revision=1, receiver='replacement')

        owner = c.call('revoke-live', actor='owner', revision=1)
        self.assertEqual(owner['code'], 'unauthorized')
        self.assertEqual(packet(self.db, 'app', 'second', 1, 'sink', 12)['digest'], second['digest'])
        revoked = c.call('revoke-live', actor='risk', revision=1)
        self.assertEqual((revoked['status'], revoked['through']), ('live_revoked', 3))

        with self.assertRaisesRegex(Rejected, 'live_permit_revoked'):
            packet(self.db, 'app', 'second', 1, 'sink', 13)
        self.assertEqual(c.receipt(second, now=13)['code'], 'live_permit_revoked')
        self.assertEqual(c.scalar("SELECT manifest_digest FROM shipment_receipts WHERE batch='first'"),
                         first['digest'])
        self.assertEqual(c.scalar('SELECT through_line FROM shipment_heads'), 1)

        c.seal(2)
        resume = dict(actor='dispatch', batch='second', fence=1, now=13, lease=20)
        self.assertEqual(c.call('takeover', **resume)['code'], 'live_permit_revoked')
        self.assertEqual(c.scalar('SELECT through_line FROM shipment_heads'), 1)

        c.seal(3, expected_through=2)
        with self.assertRaisesRegex(Rejected, 'live_permit_revoked'):
            packet(self.db, 'app', 'second', 1, 'sink', 14)
        self.assertEqual(c.receipt(second, now=14)['code'], 'live_permit_revoked')

        resumed = c.call('takeover', **(resume | {'now': 15}))
        self.assertEqual((resumed['status'], resumed['basis'], resumed['fence']), ('reoffered', 'sealed', 2))
        self.assertEqual((resumed['digest'], resumed['receiver'], resumed['lease_until']),
                         (second['digest'], 'sink', 35))
        with self.assertRaisesRegex(Rejected, 'stale_fence'):
            packet(self.db, 'app', 'second', 1, 'sink', 15)
        self.assertEqual(c.receipt(second, now=15)['code'], 'stale_fence')

        wire = packet(self.db, 'app', 'second', 2, 'sink', 15)
        self.assertEqual(([row['number'] for row in wire['records']], wire['digest']), ([2, 3], second['digest']))
        delivered = c.receipt(resumed, now=16)
        self.assertEqual((delivered['status'], delivered['through']), ('delivered', 3))
        self.assertEqual(c.receipt(second, now=16)['code'], 'handoff_already_resolved')

        self.assertEqual(c.scalar('SELECT through_line FROM shipment_heads'), 3)
        self.assertEqual(c.scalar('SELECT open_batch FROM shipment_heads'), None)
        self.assertEqual(c.scalar('SELECT COUNT(*) FROM shipment_receipts'), 2)
        receipt = self.db.execute("SELECT * FROM shipment_receipts WHERE batch='second'").fetchone()
        self.assertEqual((receipt['receiver'], receipt['manifest_digest'], receipt['fence']),
                         ('sink', second['digest'], 2))
        self.assertEqual(c.scalar("SELECT tick FROM shipment_receipts WHERE batch='first'"), 11)
        self.assertTrue(audit(self.db, HANDLERS)['verified'])

    def test_revoked_permit_blocks_new_live_offer_without_open_batch(self):
        c = self.case
        self.stage_signed_first_line()
        self.assertEqual(c.call('revoke-live', actor='risk', revision=1)['status'], 'live_revoked')
        blocked = c.offer(batch='second', expected_through=1, through=3, now=12, lease=20)
        self.assertEqual(blocked['code'], 'live_permit_revoked')
        self.assertEqual(c.scalar('SELECT open_batch FROM shipment_heads'), None)
        self.assertEqual(c.scalar("SELECT COUNT(*) FROM handoffs WHERE batch='second'"), 0)
        self.assertEqual(c.scalar('SELECT through_line FROM shipment_heads'), 1)
        self.assertTrue(audit(self.db, HANDLERS)['verified'])

    def test_revoke_requires_an_existing_active_permit(self):
        c = self.case
        prepare_three(c)
        c.route('live-if-authorized')
        self.assertEqual(c.call('revoke-live', actor='risk', revision=1)['code'], 'no_live_permit')
        c.permit(through=3, expires=40)
        self.assertEqual(c.call('revoke-live', actor='risk', revision=2)['code'], 'no_live_permit')
        self.assertEqual(c.call('revoke-live', actor='risk', revision=1)['status'], 'live_revoked')
        self.assertEqual(c.call('revoke-live', actor='risk', revision=1)['code'], 'permit_already_revoked')
        self.assertTrue(audit(self.db, HANDLERS)['verified'])
