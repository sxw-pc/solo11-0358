"""Externally visible decisions driven by multiple business modules."""
import json
import unittest

from tests.support import InMemory, Scenario
from rotcursor.store import connect


class VerticalTests(InMemory, unittest.TestCase):
    def test_late_retired_bytes_join_once_and_release(self):
        c = self.case
        c.register()
        c.observe(0, 0, b'caf\xc3')
        c.rotate(0, 5)
        c.observe(1, 0, b'!\r\n')
        c.route()
        wait = c.scan(0, 0)
        self.assertEqual((wait['status'], wait['offset'], wait['pending']), ('waiting_gap', 4, 4))
        self.assertEqual(c.seal(1)['code'], 'unframed_prefix')
        self.assertEqual(c.offer()['code'], 'unframed_prefix')
        c.observe(0, 4, b'\xa9')
        self.assertEqual(c.scan(0, 4)['emitted'], [1])
        self.assertEqual(c.lines(), [(1, 'café!\r\n'.encode())])
        self.assertEqual(json.loads(c.scalar('SELECT spans FROM lines')), [[0, 0, 5], [1, 0, 3]])
        self.assertEqual(c.offer()['code'], 'archive_pending')
        c.seal(1)
        offer = c.offer()
        self.assertEqual(c.receipt(offer)['through'], 1)
        self.assertEqual(c.scalar('SELECT COUNT(*) FROM shipment_receipts'), 1)
        self.assertEqual(c.scalar('SELECT COUNT(*) FROM archive_seals'), 1)

    def test_waived_gap_discards_suffix_before_archive_and_offer(self):
        c = self.case
        c.register()
        c.observe(0, 0, b'partial')
        c.rotate(0, 12)
        c.observe(1, 0, b'suffix\ncomplete\n')
        self.assertEqual(c.scan(0, 0)['status'], 'waiting_gap')
        waive = dict(loss_id='lost', ordinal=0, start=7, stop=12, reason='retirement')
        self.assertEqual(c.call('mark-loss', actor='reader', **waive)['code'], 'unauthorized')
        self.assertEqual(c.call('mark-loss', actor='incident', **waive)['status'], 'loss_recorded')
        self.assertEqual(c.observe(0, 7, b'12345')['code'], 'observation_crosses_final_loss')
        self.assertEqual(c.scan(0, 12)['emitted'], [1])
        self.assertEqual(c.lines(), [(1, b'complete\n')])
        c.seal(1)
        records = json.loads(c.scalar('SELECT manifest FROM archive_seals'))
        self.assertEqual(bytes.fromhex(records[0]['payload_hex']), b'complete\n')
        self.assertEqual(bytes.fromhex(c.scalar('SELECT pending_hex FROM losses')), b'partial')
        c.route()
        self.assertEqual(c.receipt(c.offer())['status'], 'delivered')

    def test_takeover_keeps_manifest_and_rejects_old_receiver_fence(self):
        c = self.case
        c.prepare_lines()
        c.seal(2)
        c.route()
        first = c.offer()
        c.route(expected_revision=1, receiver='replacement')
        self.assertEqual(c.offer(batch='second', revision=2)['code'], 'handoff_already_open')
        takeover = dict(actor='dispatch', batch='batch', fence=1, now=8, lease=4)
        self.assertEqual(c.call('takeover', **(takeover | {'now': 7}))['code'], 'handoff_lease_active')
        second = c.call('takeover', **takeover)
        self.assertEqual((second['digest'], second['receiver'], second['fence']), (first['digest'], 'sink', 2))
        self.assertEqual(c.receipt(first, now=9)['code'], 'stale_fence')
        self.assertEqual(c.receipt(second, actor='replacement', now=9)['code'], 'unauthorized')
        self.assertEqual(c.receipt(second, digest='other', now=9)['code'], 'receipt_digest_mismatch')
        self.assertEqual(c.receipt(second, now=9)['status'], 'delivered')
        after = c.offer(batch='second', revision=2, expected_through=1, through=2, now=9)
        self.assertEqual((after['receiver'], after['first']), ('replacement', 2))

    def test_same_packet_has_held_or_live_handoff_by_authorized_contract(self):
        packet = dict(actor='dispatch', batch='shipment', revision=1, expected_through=0,
                      through=2, now=6, lease=10)
        variants = {}
        inputs = {}
        for policy in ('archive-first', 'live-if-authorized'):
            with connect(':memory:') as db:
                c = Scenario(db)
                c.prepare_lines()
                c.route(policy)
                inputs[policy] = c.lines(), c.scalar('SELECT COUNT(*) FROM archive_seals')
                self.assertEqual(c.permit(actor='owner')['code'], 'unauthorized')
                permitted = c.permit()
                variants[policy] = c.offer(**packet)
                if policy == 'archive-first':
                    self.assertEqual(permitted['code'], 'route_forbids_live')
                    self.assertEqual(c.scalar('SELECT COUNT(*) FROM handoffs'), 0)
                    c.seal(2)
                    self.assertEqual(c.offer(**packet)['basis'], 'sealed')
                else:
                    self.assertEqual(permitted['status'], 'live_authorized')
                    self.assertEqual(c.receipt(variants[policy], now=7)['status'], 'delivered')
                    self.assertEqual(c.scalar('SELECT COUNT(*) FROM archive_seals'), 0)
                    self.assertEqual(c.seal(2)['status'], 'sealed')
        self.assertEqual(inputs['archive-first'], inputs['live-if-authorized'])
        self.assertEqual(variants['archive-first']['code'], 'archive_pending')
        self.assertEqual((variants['live-if-authorized']['basis'], variants['live-if-authorized']['lease_until']),
                         ('live', 8))
