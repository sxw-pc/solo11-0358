"""Revisioned receiver routes and bounded authorization for unsealed delivery."""
from .segments import stream_row
from .validation import choice, fields, ident, integer, one, principal, require, result

ARCHIVE_FIRST = 'archive-first'
LIVE_IF_AUTHORIZED = 'live-if-authorized'


def current_route(db, stream):
    return db.execute('SELECT * FROM routes WHERE stream=? ORDER BY revision DESC LIMIT 1', (stream,)).fetchone()


def route_revision(db, stream, revision):
    return one(db, 'SELECT * FROM routes WHERE stream=? AND revision=?', (stream, revision), 'no_route')


def set_route(db, request):
    actor, stream, expected, receiver, policy = fields(request, 'actor', 'stream', 'expected_revision',
                                                       'receiver', 'policy')
    state = stream_row(db, stream)
    principal(actor, state['route_owner'])
    ident(receiver)
    require(receiver not in [state[name] for name in ('writer', 'reader', 'archive_officer', 'dispatcher',
                                                      'incident_officer', 'route_owner', 'risk_officer')],
            'receiver_must_be_independent')
    choice(policy, ARCHIVE_FIRST, LIVE_IF_AUTHORIZED)
    previous = current_route(db, stream)
    revision = previous['revision'] if previous else 0
    require(integer(expected) == revision, 'stale_route', revision=revision)
    db.execute('INSERT INTO routes VALUES (?, ?, ?, ?)', (stream, revision + 1, receiver, policy))
    return result('route_set', revision=revision + 1, receiver=receiver, policy=policy)


def authorize_live(db, request):
    actor, stream, revision, through, expires, incident = fields(
        request, 'actor', 'stream', 'revision', 'through', 'expires', 'incident')
    principal(actor, stream_row(db, stream)['risk_officer'])
    route = current_route(db, stream)
    require(route is not None and route['revision'] == integer(revision, 1), 'stale_route')
    require(route['policy'] == LIVE_IF_AUTHORIZED, 'route_forbids_live')
    existing = db.execute('SELECT 1 FROM live_permits WHERE stream=? AND revision=?',
                          (stream, revision)).fetchone()
    require(existing is None, 'permit_already_exists')
    tick = db.execute('SELECT logical_tick FROM shipment_heads WHERE stream=?', (stream,)).fetchone()
    require(integer(expires, 1) > (tick[0] if tick else 0), 'already_expired')
    db.execute('INSERT INTO live_permits VALUES (?, ?, ?, ?, ?)',
               (stream, revision, integer(through, 1), expires, ident(incident)))
    return result('live_authorized', revision=revision, through=through, expires=expires)

