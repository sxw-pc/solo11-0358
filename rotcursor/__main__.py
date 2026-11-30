"""Read-only inspection, command submission, and an offline scenario."""
import argparse
import json
from pathlib import Path
import sqlite3
import sys

from .audit import audit
from .demo import demo
from .packet import packet
from .preserve import evidence
from .service import HANDLERS
from .store import connect, initialize, snapshot, submit
from .validation import Rejected


def parser():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--db', required=True, help='isolated SQLite file')
    actions = cli.add_subparsers(dest='operation', required=True)
    actions.add_parser('init')
    actions.add_parser('demo')
    actions.add_parser('audit')
    inspect = actions.add_parser('snapshot')
    inspect.add_argument('--table')
    read = actions.add_parser('packet')
    read.add_argument('stream')
    read.add_argument('batch')
    read.add_argument('fence', type=int)
    read.add_argument('actor')
    read.add_argument('now', type=int)
    proofs = actions.add_parser('evidence')
    proofs.add_argument('stream')
    command = actions.add_parser('command')
    command.add_argument('request_id')
    command.add_argument('action', choices=sorted(HANDLERS))
    source = command.add_mutually_exclusive_group(required=True)
    source.add_argument('--json')
    source.add_argument('--file', type=Path)
    return cli


def run(args):
    if args.operation in ('audit', 'snapshot', 'packet', 'evidence'):
        with connect(args.db, readonly=True) as db:
            if args.operation == 'audit':
                outcome = audit(db, HANDLERS)
                return outcome, 0 if outcome['verified'] else 1
            if args.operation == 'packet':
                return packet(db, args.stream, args.batch, args.fence, args.actor, args.now), 0
            if args.operation == 'evidence':
                return evidence(db, args.stream), 0
            return snapshot(db, args.table), 0
    with connect(args.db) as db:
        initialize(db)
        if args.operation == 'init':
            return {'status': 'initialized'}, 0
        if args.operation == 'demo':
            return demo(db), 0
        text = args.json if args.json is not None else args.file.read_text(encoding='utf-8-sig')
        outcome = submit(db, HANDLERS, args.request_id, args.action, json.loads(text))
        return outcome, 2 if outcome['status'] == 'rejected' else 0


def main(argv=None):
    try:
        payload, code = run(parser().parse_args(argv))
    except Rejected as failure:
        payload, code = failure.result, 2
    except (OSError, ValueError, sqlite3.Error) as failure:
        payload, code = {'status': 'error', 'detail': str(failure)}, 2
    print(json.dumps(payload, ensure_ascii=True, sort_keys=True, indent=2))
    return code


if __name__ == '__main__':
    sys.exit(main())

