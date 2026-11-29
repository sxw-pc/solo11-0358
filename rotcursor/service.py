"""Business command registry shared by the CLI and audit replay."""
from . import archive, framing, handoff, routes, segments

HANDLERS = {
    'register': segments.register,
    'rotate': segments.rotate,
    'close': segments.close,
    'observe': segments.ingest,
    'scan': framing.scan,
    'mark-loss': framing.mark_loss,
    'drop-oversize': framing.drop_oversize,
    'seal': archive.seal,
    'set-route': routes.set_route,
    'authorize-live': routes.authorize_live,
    'revoke-live': routes.revoke_live,
    'offer': handoff.offer,
    'takeover': handoff.takeover,
    'ack': handoff.acknowledge,
}
