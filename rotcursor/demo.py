"""A late retired segment, an archive delay and a shipment takeover."""
from .service import HANDLERS
from .store import submit


def demo(db):
    output = {}

    def step(label, action, **fields):
        answer = submit(db, HANDLERS, 'demo:' + label, action, {'stream': 'api', **fields})
        output[label] = answer
        return answer

    step('register', 'register', fingerprint='inode:18', writer='runtime', reader='collector',
         archivist='archive', dispatcher='send', incident='recovery', owner='ops', risk='risk')
    step('head', 'observe', actor='collector', ordinal=0, fingerprint='inode:18', start=0,
         data_hex=b'boot\na'.hex())
    step('rotate', 'rotate', actor='runtime', ordinal=0, fingerprint='inode:18', size=8, successor='inode:22')
    step('new', 'observe', actor='collector', ordinal=1, fingerprint='inode:22', start=0,
         data_hex=b's\nnext\n'.hex())
    step('wait_retired', 'scan', actor='collector', ordinal=0, offset=0, budget=100)
    step('late_retired', 'observe', actor='collector', ordinal=0, fingerprint='inode:18', start=6,
         data_hex=b'pi'.hex())
    step('frame', 'scan', actor='collector', ordinal=0, offset=6, budget=100)
    step('route', 'set-route', actor='ops', expected_revision=0, receiver='sink', policy='archive-first')
    step('archive_pending', 'offer', actor='send', batch='handoff-1', revision=1, expected_through=0,
         through=3, now=10, lease=5)
    step('seal', 'seal', actor='archive', seal='seal-1', expected_through=0, through=3)
    original = step('offer', 'offer', actor='send', batch='handoff-1', revision=1, expected_through=0,
                    through=3, now=10, lease=5)
    step('expired_receipt', 'ack', actor='sink', batch='handoff-1', fence=1, now=15,
         digest=original['digest'])
    step('takeover', 'takeover', actor='send', batch='handoff-1', fence=1, now=15, lease=5)
    step('fenced_receiver', 'ack', actor='sink', batch='handoff-1', fence=1, now=16,
         digest=original['digest'])
    step('delivery', 'ack', actor='sink', batch='handoff-1', fence=2, now=16, digest=original['digest'])
    return output
