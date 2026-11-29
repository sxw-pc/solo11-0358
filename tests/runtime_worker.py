"""Runtime writer process used by the oversize preservation acceptance tests.

The process owns the real segment files.  Each ``fsync`` appends a durability
marker (path, size, whole-file digest, marker sequence) to ``sync.jsonl`` and
calls ``os.fsync`` on both the data file and the marker file, so the marker is
a genuine persistence boundary the collector can read from another process.

When ``hold`` is set the process performs every write and fsync and then exits
without writing ``reply.json``: the bytes are durable while the receipt is
undelivered.  A later ``reap`` request on a fresh process waits for the go
signal and writes the reply, modelling recovery without asking the original
writer to answer again.
"""
import hashlib
import json
import os
import sys
import time


def fsync_marker(root, sync_path, seq, fingerprint, path):
    full = os.path.join(root, path)
    with open(full, 'rb') as handle:
        data = handle.read()
        os.fsync(handle.fileno())
    marker = {'seq': seq, 'fingerprint': fingerprint, 'path': path, 'size': len(data),
              'digest': hashlib.sha256(data).hexdigest()}
    with open(sync_path, 'a', encoding='utf-8') as handle:
        handle.write(json.dumps(marker, sort_keys=True) + '\n')
        handle.flush()
        os.fsync(handle.fileno())
    return marker


def main():
    request_path = sys.argv[1]
    with open(request_path, encoding='utf-8') as handle:
        request = json.load(handle)
    root = request['root']
    sync_path = os.path.join(root, 'sync.jsonl')
    if request.get('mode') == 'reap':
        go = os.path.join(root, 'go')
        while not os.path.exists(go):
            time.sleep(0.01)
        with open(os.path.join(root, 'reply.json'), 'w', encoding='utf-8') as handle:
            json.dump({'status': 'recovered'}, handle)
            handle.flush()
            os.fsync(handle.fileno())
        return
    segments = {item['fingerprint']: item for item in request['segments']}
    for operation in request['ops']:
        kind = operation['op']
        if kind == 'append':
            segment = segments[operation['fingerprint']]
            path = os.path.join(root, segment['path'])
            with open(path, 'ab') as handle:
                handle.write(bytes.fromhex(operation['data_hex']))
                handle.flush()
                os.fsync(handle.fileno())
        elif kind == 'fsync':
            segment = segments[operation['fingerprint']]
            fsync_marker(root, sync_path, operation['seq'], operation['fingerprint'], segment['path'])
        else:
            raise SystemExit(f'unknown op {kind}')
    if request.get('hold'):
        os._exit(0)
    with open(os.path.join(root, 'reply.json'), 'w', encoding='utf-8') as handle:
        json.dump({'status': 'finished'}, handle)
        handle.flush()
        os.fsync(handle.fileno())


if __name__ == '__main__':
    main()
