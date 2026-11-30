"""Runtime segment writer process: real file operations behind local persistence boundaries.

Driven by a JSON plan of steps. Writes go to real segment files named by segment
fingerprint; `sync` fsyncs the segment and atomically replaces its durable marker
(`<fingerprint>.dur`) before fsyncing the directory. `accept` and `reply` deliver the
runtime's messages as fsynced marker files; `gate` blocks the process until the collector
creates the named gate file; `exit` terminates the process without delivering any reply.
Only the marker files are recoverable facts about what was durable when.
"""
import json
import os
from pathlib import Path
import sys
import time


def fsync_dir(path):
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def write_segment(root, name, offset, data):
    path = Path(root) / name
    if not path.exists():
        path.touch()
    with open(path, 'r+b') as handle:
        handle.seek(offset)
        handle.write(data)
        handle.flush()


def sync_segment(root, name):
    path = Path(root) / name
    with open(path, 'rb') as handle:
        os.fsync(handle.fileno())
    marker = {'fingerprint': name, 'durable_size': path.stat().st_size}
    temporary = Path(root) / (name + '.tmp')
    temporary.write_text(json.dumps(marker), encoding='utf-8')
    with open(temporary, 'rb') as handle:
        os.fsync(handle.fileno())
    os.replace(temporary, Path(root) / (name + '.dur'))
    fsync_dir(root)


def deliver(root, kind, name):
    (Path(root) / f'{kind}.{name}').touch()
    fsync_dir(root)


def main():
    root, plan_path = sys.argv[1], Path(sys.argv[2])
    for step in json.loads(plan_path.read_text(encoding='utf-8')):
        op = step['op']
        if op == 'fill':
            write_segment(root, step['name'], step['offset'], step['byte'].encode() * step['count'])
        elif op == 'write':
            write_segment(root, step['name'], step['offset'], bytes.fromhex(step['hex']))
        elif op == 'sync':
            sync_segment(root, step['name'])
        elif op in ('accept', 'reply'):
            deliver(root, op, step['name'])
        elif op == 'gate':
            gate = Path(root) / f"gate.{step['name']}"
            while not gate.exists():
                time.sleep(0.02)
        elif op == 'exit':
            os._exit(0)
    return 0


if __name__ == '__main__':
    sys.exit(main())
