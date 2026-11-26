"""Replay original commands on an empty database and verify outputs and state."""
import json
import sqlite3

from .store import connect, encode, initialize, projection, submit, table_names
from .validation import Rejected


def audit(original, handlers):
    differences = []
    commands = 0
    business_tables = []
    try:
        with connect(':memory:') as rebuilt:
            initialize(rebuilt)
            for row in original.execute('SELECT * FROM command_journal ORDER BY sequence'):
                commands += 1
                if row['sequence'] != commands:
                    differences.append({'kind': 'sequence_gap', 'sequence': row['sequence'],
                                        'expected': commands})
                replayed = submit(rebuilt, handlers, row['request_id'], row['action'], json.loads(row['request']))
                if encode(replayed) != row['outcome']:
                    differences.append({'kind': 'original_outcome', 'request_id': row['request_id'],
                                        'recomputed': replayed})
            names = set(table_names(rebuilt))
            source_names = set(table_names(original))
            if names != source_names:
                differences.append({'kind': 'schema', 'missing': sorted(names - source_names),
                                    'unexpected': sorted(source_names - names)})
            for name in sorted(names & source_names):
                if name not in ('command_journal', 'journal_head'):
                    business_tables.append(name)
                expected = projection(rebuilt, name)
                actual = projection(original, name)
                if actual != expected:
                    differences.append({'kind': 'projection', 'table': name,
                                        'stored_rows': len(actual), 'rebuilt_rows': len(expected)})
    except (sqlite3.Error, ValueError, Rejected, TypeError, IndexError) as failure:
        differences.append({'kind': 'invalid_evidence', 'detail': str(failure)})
    return {'verified': not differences, 'commands': commands, 'compared_business_tables': business_tables,
            'differences': differences}
