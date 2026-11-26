"""A receiver's read-only wire packet, checked against the recorded offer."""
from .archive import manifest
from .handoff import checkpoint, open_handoff
from .store import digest
from .validation import integer, principal, require, result


def packet(db, stream, batch, fence, actor, now):
    mark = checkpoint(db, stream)
    row = open_handoff(db, stream, batch, fence, mark)
    principal(actor, row['receiver'])
    integer(now, mark['logical_tick'])
    require(now < row['lease_until'], 'handoff_lease_expired', lease_until=row['lease_until'])
    records = manifest(db, stream, row['start_line'], row['through_line'])
    calculated = digest([stream, batch, row['revision'], actor, records])
    require(calculated == row['manifest_digest'], 'handoff_manifest_inconsistent')
    return result('packet', stream=stream, batch=batch, fence=fence, digest=calculated,
                  revision=row['revision'], records=records)
