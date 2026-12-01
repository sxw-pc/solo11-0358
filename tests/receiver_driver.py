"""Subprocess entry point for the range-reuse receiver scenario.

Runs under ``python -I`` so the receiver only touches its own state
directory.  Commands are JSON objects on stdin; results are JSON objects on
stdout.  A ``crash`` selector makes the receiver call ``os._exit`` at one
named durable step, simulating the process dying mid-receive.
"""
import json
import os
import sys
import traceback

sys.path.insert(0, os.environ['ROTCURSOR_HOME'])

from rotcursor.receiver import LocalReceiver  # noqa: E402
from rotcursor.validation import Rejected  # noqa: E402


def main():
    command = json.loads(sys.stdin.buffer.read().decode('utf-8'))
    state_dir = command['state_dir']
    receiver = LocalReceiver(state_dir, stream=command['stream'],
                             crash_event=command.get('crash'), exiter=os._exit)
    action = command['action']
    if action == 'full':
        result = receiver.accept_full_packet(command['packet'], command['receiver'])
    elif action == 'candidates':
        result = receiver.candidates_for([tuple(item) for item in command['targets']],
                                         command['source_batch'])
    elif action == 'range':
        header = json.loads(_read(command['header_path']))
        body = _read_bytes(command['body_path'])
        result = receiver.accept_range_packet(command['packet'], header, body, command['receiver'],
                                              archive_lines=command.get('archive_lines', ()))
    elif action == 'read':
        result = {'data_hex': receiver.read_line_range(command['line'], command['start'],
                                                       command['stop']).hex()}
    elif action == 'usage':
        result = {'usage': receiver.payload_usage(), 'quota': receiver.quota,
                  'watermark': receiver.watermark(),
                  'retired': {line: entry.get('retired', False)
                              for line, entry in receiver.state['lines'].items()}}
    else:
        raise Rejected('unknown_driver_action', action=action)
    sys.stdout.write(json.dumps({'ok': True, 'result': result}, sort_keys=True))


def _read(path):
    with open(path, 'r', encoding='utf-8') as handle:
        return handle.read()


def _read_bytes(path):
    with open(path, 'rb') as handle:
        return handle.read()


if __name__ == '__main__':
    try:
        main()
    except Rejected as failure:
        sys.stdout.write(json.dumps({'ok': False, 'code': failure.result['code'],
                                     'detail': failure.result}, sort_keys=True))
    except BaseException:  # surface real bugs as driver failures
        sys.stdout.write(json.dumps({'ok': False, 'code': 'driver_crash',
                                     'detail': traceback.format_exc()}, sort_keys=True))
