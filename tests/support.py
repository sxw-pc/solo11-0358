"""Small builders for real command sequences."""
from rotcursor.service import HANDLERS
from rotcursor.store import connect, initialize, submit


class Scenario:
    def __init__(self, db):
        self.db = db
        initialize(db)
        self.sequence = 0

    def call(self, action, **data):
        self.sequence += 1
        stream = data.pop('stream', 'app')
        return submit(self.db, HANDLERS, f'test:{self.sequence}', action, {'stream': stream, **data})

    def register(self, **changes):
        data = dict(fingerprint='f0', writer='writer', reader='reader', archivist='archivist',
                    dispatcher='dispatch', incident='incident', owner='owner', risk='risk')
        return self.call('register', **(data | changes))

    def observe(self, ordinal, start, content, **changes):
        data = dict(actor='reader', ordinal=ordinal, fingerprint=f'f{ordinal}', start=start,
                    data_hex=content.hex())
        return self.call('observe', **(data | changes))

    def rotate(self, ordinal, size, **changes):
        data = dict(actor='writer', ordinal=ordinal, fingerprint=f'f{ordinal}', size=size,
                    successor=f'f{ordinal + 1}')
        return self.call('rotate', **(data | changes))

    def scan(self, ordinal, offset, budget=300, **changes):
        return self.call('scan', **(dict(actor='reader', ordinal=ordinal, offset=offset, budget=budget) | changes))

    def seal(self, through, **changes):
        data = dict(actor='archivist', seal=f'seal{through}', expected_through=0, through=through)
        return self.call('seal', **(data | changes))

    def route(self, policy='archive-first', **changes):
        data = dict(actor='owner', expected_revision=0, receiver='sink', policy=policy)
        return self.call('set-route', **(data | changes))

    def permit(self, **changes):
        data = dict(actor='risk', revision=1, through=2, expires=8, incident='ticket')
        return self.call('authorize-live', **(data | changes))

    def offer(self, **changes):
        data = dict(actor='dispatch', batch='batch', revision=1, expected_through=0, through=1, now=3, lease=5)
        return self.call('offer', **(data | changes))

    def receipt(self, offer, **changes):
        data = dict(actor=offer['receiver'], batch=offer['batch'], fence=offer['fence'], now=4, digest=offer['digest'])
        return self.call('ack', **(data | changes))

    def prepare_lines(self):
        self.register()
        self.observe(0, 0, b'alpha\nbeta\n')
        self.scan(0, 0)

    def lines(self):
        return [(row['number'], bytes.fromhex(row['payload_hex'])) for row in self.db.execute(
            'SELECT * FROM lines ORDER BY number')]

    def scalar(self, query):
        return self.db.execute(query).fetchone()[0]


class InMemory:
    def setUp(self):
        self.db = self.enterContext(connect(':memory:'))
        self.case = Scenario(self.db)
