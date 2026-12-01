"""Local packet receiver that reuses bytes it has genuinely signed for.

The receiver materializes delivered record bodies as content-addressed blob
files under one state directory and keeps every durable decision in a small
JSON journal written atomically.  A range transfer references only bytes the
receiver can verify from its own files; nothing trusts a sender claim or the
source database.

When a held original must make room for new bytes, the receiver performs a
crash-safe handoff (the "transfer" contract).  Retained bytes are appended to a
scratch file in checksummed blocks; after each block is verified in scratch,
the matching prefix is removed from the original entity.  At every durable
step the original plus scratch therefore hold at most the original size plus
one block, so a full original and a full replacement never coexist and the
payload quota is never breached.  Only bytes promised to an excerpt or to the
standing archive read grant reach scratch; unread tail bytes are discarded
rather than pre-staged.  After retirement the old entity never serves a future
packet again.  A fresh process resumes purely from the persisted journal and
files, and an unfinished mapping can never yield a completion receipt.
"""
from pathlib import Path
import json
import os

from .handoff import receipt_seal
from .packet import byte_digest
from .store import digest
from .validation import Rejected, integer, require

BLOCK = 8192
QUOTA = 149000
ARCHIVE_GRANT = 4096
STATE_NAME = 'journal.json'


def _sha256(data):
    return byte_digest(data)


def _fsync_directory(path):
    handle = os.open(path, os.O_RDONLY)
    try:
        os.fsync(handle)
    except OSError:
        pass
    finally:
        os.close(handle)


def _intervals(span, bounds):
    """Merge (start, stop) intervals clipped to a body of `span` bytes."""
    merged = []
    for start, stop in sorted(bounds):
        start, stop = max(0, start), min(span, stop)
        if start >= stop:
            continue
        if not merged or start > merged[-1][1]:
            merged.append([start, stop])
        else:
            merged[-1][1] = max(merged[-1][1], stop)
    return merged


class LocalReceiver:
    def __init__(self, directory, stream, quota=QUOTA, crash_event=None, exiter=os._exit):
        self.root = Path(directory)
        self.root.mkdir(parents=True, exist_ok=True)
        self.blobs = self.root / 'blobs'
        self.jobs = self.root / 'jobs'
        self.blobs.mkdir(exist_ok=True)
        self.jobs.mkdir(exist_ok=True)
        self.stream = stream
        self.quota = quota
        self.crash_event = crash_event
        self._exiter = exiter
        self.state_path = self.root / STATE_NAME
        self.state = self._load_state()

    # ------------------------------------------------------------- persistence
    def _load_state(self):
        if self.state_path.exists():
            state = json.loads(self.state_path.read_text(encoding='utf-8'))
            require(state.get('stream') == self.stream, 'receiver_stream_mismatch')
            return state
        return {'version': 1, 'stream': self.stream, 'lines': {}, 'blobs': {}, 'deliveries': []}

    def save_state(self):
        tmp = self.state_path.with_name(STATE_NAME + '.tmp')
        tmp.write_text(json.dumps(self.state, sort_keys=True, separators=(',', ':')), encoding='utf-8')
        os.replace(tmp, self.state_path)
        _fsync_directory(self.root)

    def _crash(self, event):
        if self.crash_event == event:
            self._exiter(7)

    def payload_usage(self):
        """Bytes used by retained payload blobs plus compaction scratch.

        Assembly staging is excluded: it only ever holds bytes that were just
        removed from a consumed literal blob (or bytes read without copying
        from a retained excerpt), so it introduces no net retained payload.
        Compaction scratch is counted because it coexists with the shrinking
        original during a handoff.
        """
        total = 0
        for path in self.blobs.rglob('*'):
            if path.is_file():
                total += path.stat().st_size
        for path in self.jobs.rglob('compact-*.bin'):
            if path.is_file():
                total += path.stat().st_size
        return total

    def enforce_quota(self):
        used = self.payload_usage()
        if used > self.quota:
            raise Rejected('receiver_quota_exceeded', used=used, limit=self.quota)
        return used

    # ------------------------------------------------------------------- blobs
    def blob_path(self, name):
        return self.blobs / (name + '.bin')

    def write_blob(self, name, data):
        path = self.blob_path(name)
        if path.exists():
            if _sha256(path.read_bytes()) != name:
                raise Rejected('receiver_blob_corrupt', blob=name)
            return
        self.enforce_quota()
        tmp = path.with_name(path.name + '.part')
        with open(tmp, 'wb') as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        _fsync_directory(self.blobs)
        if _sha256(data) != name:
            raise Rejected('receiver_blob_naming')
        self.state['blobs'][name] = len(data)
        self.enforce_quota()

    def read_blob(self, name, start, stop):
        path = self.blob_path(name)
        if not path.exists():
            raise Rejected('receiver_missing_blob', blob=name)
        with open(path, 'rb') as handle:
            handle.seek(start)
            data = handle.read(stop - start)
        if len(data) != stop - start:
            raise Rejected('receiver_range_short', blob=name, start=start, stop=stop)
        return data

    # ------------------------------------------------------------- line reads
    def _line_entry(self, line):
        entry = self.state['lines'].get(str(line))
        require(entry is not None, 'receiver_line_unavailable', line=line)
        return entry

    def read_line_range(self, line, start, stop):
        """Read held bytes across retired, migrating and intact entities."""
        entry = self._line_entry(line)
        require(0 <= start < stop <= entry['initial_length'],
                'receiver_range_out_of_bounds', line=line)
        if entry.get('virtual'):
            return self._read_virtual(entry['segments'], start, stop)
        if entry.get('retired'):
            return self._read_retired(entry, start, stop, line)
        if entry.get('migrating'):
            return self._read_migrating(entry, start, stop, line)
        data = self.read_blob(entry['blob'], entry['offset'] + start, entry['offset'] + stop)
        if start == 0 and stop == entry['initial_length']:
            require(_sha256(data) == entry['sha256'], 'receiver_blob_corrupt', line=line)
        return data

    def _read_virtual(self, segments, start, stop):
        """Reconstruct a virtual record range from literal and reference parts."""
        pieces = bytearray()
        cursor = start
        for seg in segments:
            if seg['stop'] <= cursor:
                continue
            seg_start = max(cursor, seg['start'])
            if seg_start >= seg['stop']:
                continue
            local = seg_start - seg['start']
            length = min(stop, seg['stop']) - seg_start
            if seg['kind'] == 'literal':
                data = self.read_blob(seg['blob'], local, local + length)
            else:
                data = self.read_blob(seg['blob'], seg['compact_offset'] + local,
                                      seg['compact_offset'] + local + length)
            pieces.extend(data)
            cursor = seg_start + length
            if cursor == stop:
                break
        require(cursor == stop and len(pieces) == stop - start,
                'receiver_incomplete_mapping', start=start, stop=stop)
        return bytes(pieces)

    def _read_retired(self, entry, start, stop, line):
        excerpt = next((item for item in entry['excerpts']
                        if item['start'] <= start and stop <= item['stop']), None)
        require(excerpt is not None, 'receiver_range_not_retained', line=line, start=start, stop=stop)
        local = start - excerpt['start']
        base = excerpt.get('compact_offset', 0)
        data = self.read_blob(excerpt['name'], base + local, base + local + (stop - start))
        if local == 0 and stop - start == excerpt['stop'] - excerpt['start']:
            require(_sha256(data) == excerpt['sha256'], 'receiver_blob_corrupt', line=line)
        return data

    def _read_migrating(self, entry, start, stop, line):
        """Route a read between packed scratch blocks and the shrunken suffix."""
        job = self._load_job(entry['job_batch'])
        blocks = [item for item in job['migration']['blocks']
                  if item['source_line'] == entry['line_number']]
        scratch = self._scratch_path(entry['line_number'])
        cut = job['migration']['cuts'].get(str(entry['line_number']), 0)
        pieces = bytearray()
        cursor = start
        for block in sorted(blocks, key=lambda item: item['source_start']):
            b_start, b_stop = block['source_start'], block['source_start'] + block['length']
            if b_stop <= cursor:
                continue
            if cursor < b_start:
                # Gap or an already-cut region: resolve via the suffix below.
                gap_stop = min(stop, b_start)
                pieces.extend(self._suffix_read(entry, cut, cursor, gap_stop))
                cursor = gap_stop
                if cursor == stop:
                    break
            if cursor < b_stop:
                take = min(stop, b_stop) - cursor
                with open(scratch, 'rb') as handle:
                    handle.seek(block['dest_start'] + (cursor - b_start))
                    pieces.extend(handle.read(take))
                cursor += take
            if cursor == stop:
                break
        if cursor < stop:
            pieces.extend(self._suffix_read(entry, cut, cursor, stop))
        data = bytes(pieces)
        require(len(data) == stop - start, 'receiver_range_short', line=line)
        return data

    def _suffix_read(self, entry, cut, start, stop):
        """Read a range that lives in the surviving entity suffix."""
        require(start >= cut, 'receiver_range_not_retained', start=start, cut=cut)
        return self.read_blob(entry['blob'], start - cut, stop - cut)

    # -------------------------------------------------------- canonical packet
    def accept_full_packet(self, packet_result, receiver):
        """Genuinely save every body, recheck the manifest, then issue a seal."""
        require(packet_result['stream'] == self.stream, 'receiver_stream_mismatch')
        rebuilt = []
        for row in packet_result['records']:
            body = bytes.fromhex(row['payload_hex'])
            name = _sha256(body)
            self.write_blob(name, body)
            self.state['lines'][str(row['number'])] = {
                'blob': name, 'offset': 0, 'length': len(body), 'initial_length': len(body),
                'sha256': name, 'cut': 0}
            rebuilt.append({'number': row['number'], 'payload_hex': row['payload_hex'], 'spans': row['spans']})
        calculated = digest([self.stream, packet_result['batch'], packet_result['revision'], receiver, rebuilt])
        require(calculated == packet_result['digest'], 'receiver_manifest_mismatch')
        through = max(row['number'] for row in packet_result['records'])
        receipt = {'batch': packet_result['batch'], 'receiver': receiver, 'through_line': through,
                   'digest': packet_result['digest'],
                   'seal': receipt_seal(self.stream, packet_result['batch'], receiver, through,
                                        packet_result['digest'])}
        if receipt not in self.state['deliveries']:
            self.state['deliveries'].append(receipt)
        self.save_state()
        return receipt

    # ------------------------------------------------------------- candidates
    def candidates_for(self, targets, source_batch):
        """Build candidates only after reading and hashing the actual files.

        Each target tuple is ``(target_line, target_start, target_stop,
        source_line, source_start)``: the receiver reads *held* source bytes
        from its own files, hashes them, and offers them for a target offset.
        No arbitrary byte searching happens anywhere.
        """
        report = []
        for target_line, target_start, target_stop, source_line, source_start in targets:
            length = target_stop - target_start
            data = self.read_line_range(source_line, source_start, source_start + length)
            report.append({'line': integer(target_line), 'start': integer(target_start),
                           'stop': integer(target_stop), 'source_batch': source_batch,
                           'source_line': integer(source_line), 'source_start': integer(source_start),
                           'sha256': _sha256(data)})
        return report

    # ------------------------------------------------------------ range jobs
    def _job_path(self, batch):
        return self.jobs / (batch + '.json')

    def _load_job(self, batch):
        path = self._job_path(batch)
        return json.loads(path.read_text(encoding='utf-8')) if path.exists() else None

    def _save_job(self, job):
        path = self._job_path(job['batch'])
        tmp = path.with_name(path.name + '.tmp')
        tmp.write_text(json.dumps(job, sort_keys=True, separators=(',', ':')), encoding='utf-8')
        os.replace(tmp, path)
        _fsync_directory(self.jobs)

    def accept_range_packet(self, packet_result, header, body, receiver, archive_lines=()):
        require(packet_result['stream'] == self.stream, 'receiver_stream_mismatch')
        require(packet_result['digest'] == header['digest'] and packet_result['batch'] == header['batch'],
                'receiver_envelope_mismatch')
        batch = packet_result['batch']
        job = self._load_job(batch)
        if job is not None and job.get('completed'):
            return job['receipt']
        if job is None:
            job = self._open_job(packet_result, header, body, receiver, archive_lines)
        self._run_migration(job)
        self._ingest_literals(job, body)
        return self._assemble(job, packet_result, receiver)

    def _open_job(self, packet_result, header, body, receiver, archive_lines):
        batch = packet_result['batch']
        targets = {int(line): plan for line, plan in header['plan'].items()}
        require(set(targets) == {row['number'] for row in packet_result['records']},
                'receiver_plan_mismatch')
        references = [part for plan in targets.values() for part in plan if part['kind'] == 'reference']
        literals = [part for plan in targets.values() for part in plan if part['kind'] == 'literal']
        require(not references or self.state['deliveries'], 'receiver_without_source')
        source_lines = sorted({part['source_line'] for part in references})
        for line in source_lines:
            held = self.state['lines'].get(str(line))
            require(held is not None and not held.get('retired'), 'receiver_source_retired', line=line)
        for part in references:
            held = self.read_line_range(part['source_line'], part['source_start'],
                                        part['source_start'] + part['stop'] - part['start'])
            require(_sha256(held) == part['sha256'], 'receiver_reference_mismatch',
                    line=part['source_line'])
        for part in literals:
            require(0 <= part['body_start'] < part['body_stop'] <= len(body),
                    'receiver_body_out_of_bounds')
        job = {'batch': batch, 'receiver': receiver, 'digest': packet_result['digest'],
               'targets': {str(line): plan for line, plan in targets.items()},
               'source_lines': source_lines, 'archive_lines': list(archive_lines),
               'migration': {'excerpts': {}, 'blocks': [], 'cuts': {}, 'retired': [], 'finished': False},
               'literals': [], 'completed': False, 'receipt': None}
        self._save_job(job)
        return job

    # --------------------------------------------------------------- handoff
    def _promised_intervals(self, job, source_line, length):
        refs = [part for plan in job['targets'].values() for part in plan
                if part['kind'] == 'reference' and part['source_line'] == source_line]
        bounds = [(part['source_start'], part['source_start'] + part['stop'] - part['start'])
                  for part in refs]
        if source_line in job['archive_lines']:
            bounds.append((0, min(ARCHIVE_GRANT, length)))
        return _intervals(length, bounds)

    def _scratch_path(self, source_line):
        return self.jobs / ('compact-%s.bin' % source_line)

    def _run_migration(self, job):
        migration = job['migration']
        if migration['finished']:
            return
        for source_line in job['source_lines']:
            if source_line in migration['retired']:
                continue
            key = str(source_line)
            entry = self.state['lines'][key]
            wanted = self._promised_intervals(job, source_line, entry['initial_length'])
            excerpts = migration['excerpts'].setdefault(key, [])
            if not entry.get('migrating'):
                entry['migrating'] = True
                entry['job_batch'] = job['batch']
                entry['line_number'] = source_line
                self.save_state()
            self._pack_and_shrink(job, source_line, entry, wanted, excerpts)
            self._retire_entity(job, source_line, entry, excerpts)
        migration['finished'] = True
        self._save_job(job)

    def _pack_and_shrink(self, job, source_line, entry, wanted, excerpts):
        """Stream retained blocks to scratch, deleting the original per block.

        ``wanted`` is the sorted, disjoint set of retained source intervals.
        Scratch receives their bytes in source order.  After each block is
        verified in scratch, every original byte at or below the block's end is
        deleted (including intervening gaps), so the original plus scratch never
        exceed the original size: ``(original - cut) + packed <= original``.
        The journaled ``cut`` maps surviving logical offsets to the physical
        suffix, letting a fresh process resume without any in-memory state.
        """
        migration = job['migration']
        blocks = migration['blocks']
        cuts = migration.setdefault('cuts', {})
        scratch = self._scratch_path(source_line)
        own = [item for item in blocks if item['source_line'] == source_line]
        cut = cuts.get(str(source_line), 0)
        # Record excerpt descriptors up front; intervals already below the cut
        # are read from the packed scratch rather than the shrunken entity.
        for start, stop in wanted:
            if any(item['start'] == start and item['stop'] == stop for item in excerpts):
                continue
            if stop <= cut:
                checksum = _sha256(self._packed_slice(own, scratch, start, stop))
            else:
                checksum = _sha256(self._source_read(entry, start, stop))
            excerpts.append({'start': start, 'stop': stop, 'sha256': checksum})
            excerpts.sort(key=lambda item: item['start'])
            self._save_job(job)
        dest_cursor = sum(item['length'] for item in own)
        for start, stop in wanted:
            if stop <= cut:
                continue
            cursor = max(start, cut)
            done = [item for item in own if start <= item['source_start'] < stop]
            if done:
                cursor = max(cursor, max(item['source_start'] + item['length'] for item in done))
            while cursor < stop:
                block_stop = min(cursor + BLOCK, stop)
                data = self._source_read(entry, cursor, block_stop)
                checksum = _sha256(data)
                mode = 'r+b' if scratch.exists() else 'wb'
                with open(scratch, mode) as handle:
                    handle.seek(dest_cursor)
                    handle.write(data)
                    handle.flush()
                    os.fsync(handle.fileno())
                with open(scratch, 'rb') as handle:
                    handle.seek(dest_cursor)
                    require(_sha256(handle.read(len(data))) == checksum, 'receiver_block_corrupt')
                blocks.append({'source_line': source_line, 'source_start': cursor,
                               'dest_start': dest_cursor, 'length': len(data), 'sha256': checksum})
                dest_cursor += len(data)
                # Durable in scratch: delete original bytes through block_stop.
                self._cut_entity(entry, block_stop)
                cut = block_stop
                cuts[str(source_line)] = cut
                self._save_job(job)
                self.enforce_quota()
                self._crash('migrate')
                cursor = block_stop

    def _cut_entity(self, entry, source_end):
        """Delete source [0, source_end), keeping only the surviving suffix."""
        blob = self.blob_path(entry['blob'])
        cut = entry.get('cut', 0)
        # The entity currently holds the physical suffix for logical [cut, initial).
        physical_start = source_end - cut
        with open(blob, 'rb') as handle:
            handle.seek(physical_start)
            surviving = handle.read()
        tmp = blob.with_name(blob.name + '.shrink')
        with open(tmp, 'wb') as handle:
            handle.write(surviving)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, blob)
        _fsync_directory(self.blobs)
        entry['cut'] = source_end
        entry['length'] = len(surviving)
        # Persist the cut alongside the shrunken file so a fresh process maps
        # surviving logical offsets correctly instead of re-reading offset zero.
        self.save_state()

    def _source_read(self, entry, start, stop):
        """Map a logical source range to the cut-adjusted physical suffix."""
        cut = entry.get('cut', 0)
        require(start >= cut, 'receiver_block_boundary', start=start, cut=cut)
        physical = start - cut
        return self.read_blob(entry['blob'], physical, physical + (stop - start))

    @staticmethod
    def _packed_slice(own, scratch, start, stop):
        """Read a fully packed source range back out of the scratch file.

        Packed blocks are stored in source order, so a source offset maps to its
        position among the blocks whose source span covers it.
        """
        pieces = bytearray()
        cursor = start
        for block in sorted(own, key=lambda item: item['source_start']):
            b_start = block['source_start']
            b_stop = b_start + block['length']
            if b_stop <= cursor:
                continue
            require(b_start <= cursor < b_stop, 'receiver_packed_gap', start=start)
            take = min(stop, b_stop) - cursor
            local = block['dest_start'] + (cursor - b_start)
            with open(scratch, 'rb') as handle:
                handle.seek(local)
                pieces.extend(handle.read(take))
            cursor += take
            if cursor == stop:
                break
        require(cursor == stop, 'receiver_packed_gap', start=start, stop=stop, cursor=cursor)
        return bytes(pieces)

    def _retire_entity(self, job, source_line, entry, excerpts):
        """Verify scratch end to end, then promote it to the retired entity."""
        scratch = self._scratch_path(source_line)
        retained = sum(item['stop'] - item['start'] for item in excerpts)
        packed = scratch.read_bytes()
        require(len(packed) == retained, 'receiver_scratch_short')
        compact_offset = 0
        for item in excerpts:
            size = item['stop'] - item['start']
            region = packed[compact_offset:compact_offset + size]
            require(_sha256(region) == item['sha256'], 'receiver_blob_corrupt')
            item['compact_offset'] = compact_offset
            compact_offset += size
        name = _sha256(packed)
        old_blob = self.blob_path(entry['blob'])
        final_path = self.blob_path(name)
        if old_blob.exists():
            old_blob.unlink()
        if final_path.exists():
            scratch.unlink()
        else:
            os.replace(scratch, final_path)
            _fsync_directory(self.blobs)
        self.state['blobs'][name] = retained
        for item in excerpts:
            item['name'] = name
        self.state['lines'][str(source_line)] = {
            'blob': name, 'offset': 0, 'length': retained,
            'initial_length': entry['initial_length'],
            'retired': True, 'excerpts': excerpts}
        self.enforce_quota()
        self.save_state()
        job['migration']['retired'].append(source_line)
        self._save_job(job)

    def _ingest_literals(self, job, body):
        known = {item['sha256'] for item in job['literals']}
        for line, plan in job['targets'].items():
            for part in plan:
                if part['kind'] != 'literal':
                    continue
                data = body[part['body_start']:part['body_stop']]
                name = _sha256(data)
                if name not in known:
                    self.write_blob(name, data)
                    job['literals'].append({'sha256': name, 'length': len(data),
                                            'line': line, 'start': part['start'], 'stop': part['stop']})
                    known.add(name)
                    self._crash('literal')
                    self._save_job(job)

    def _assemble(self, job, packet_result, receiver):
        """Materialize records without ever holding two full 128K bodies.

        A new record is stored as a *virtual* entry: its genuinely new literal
        bytes stay in their content-addressed blobs, while its referenced bytes
        are read on demand from the retired source excerpts (the same physical
        bytes, never copied).  Reads and the manifest hash are therefore
        reconstructed from spans, and the retained footprint stays inside the
        quota even when a new record largely overlaps a previous one.
        """
        rebuilt_records = []
        new_lines = {}
        for row in packet_result['records']:
            number = row['number']
            line_key = str(number)
            plan = sorted(job['targets'][line_key], key=lambda item: item['start'])
            require(plan and plan[0]['start'] == 0, 'receiver_incomplete_mapping', line=number)
            require(plan[-1]['stop'] and all(
                plan[i]['stop'] == plan[i + 1]['start'] for i in range(len(plan) - 1)),
                'receiver_incomplete_mapping', line=number)
            segments = []
            for part in plan:
                if part['kind'] == 'literal':
                    literal = next(item for item in job['literals']
                                   if item['line'] == line_key and item['start'] == part['start'])
                    # Verify the retained literal blob still hashes correctly.
                    data = self.read_blob(literal['sha256'], 0, part['stop'] - part['start'])
                    require(_sha256(data) == literal['sha256'], 'receiver_blob_corrupt')
                    segments.append({'kind': 'literal', 'start': part['start'], 'stop': part['stop'],
                                     'blob': literal['sha256']})
                else:
                    source_entry = self.state['lines'][str(part['source_line'])]
                    require(source_entry.get('retired'), 'receiver_source_not_handoff')
                    excerpt = next(item for item in source_entry['excerpts']
                                   if item['start'] <= part['source_start']
                                   and part['source_start'] + (part['stop'] - part['start']) <= item['stop'])
                    local = part['source_start'] - excerpt['start']
                    base = excerpt.get('compact_offset', 0)
                    data = self.read_blob(excerpt['name'], base + local,
                                          base + local + part['stop'] - part['start'])
                    require(_sha256(data) == part['sha256'], 'receiver_reference_corrupt')
                    segments.append({'kind': 'reference', 'start': part['start'], 'stop': part['stop'],
                                     'source_line': part['source_line'],
                                     'excerpt_start': excerpt['start'],
                                     'compact_offset': excerpt.get('compact_offset', 0) + local,
                                     'blob': excerpt['name'], 'sha256': part['sha256']})
            length = plan[-1]['stop']
            full = self._read_virtual(segments, 0, length)
            name = _sha256(full)
            new_lines[line_key] = {'virtual': True, 'length': length, 'initial_length': length,
                                   'sha256': name, 'segments': segments}
            rebuilt_records.append({'number': number, 'payload_hex': full.hex(), 'spans': row['spans']})
            self.enforce_quota()
        calculated = digest([self.stream, job['batch'], packet_result['revision'], receiver, rebuilt_records])
        require(calculated == job['digest'], 'receiver_manifest_mismatch')
        self.state['lines'].update(new_lines)
        through = max(int(line) for line in new_lines)
        receipt = {'batch': job['batch'], 'receiver': receiver, 'through_line': through,
                   'digest': job['digest'],
                   'seal': receipt_seal(self.stream, job['batch'], receiver, through, job['digest'])}
        job['completed'] = True
        job['receipt'] = receipt
        if receipt not in self.state['deliveries']:
            self.state['deliveries'].append(receipt)
        self.save_state()
        self._save_job(job)
        return receipt

    def watermark(self):
        return max((item['through_line'] for item in self.state['deliveries']), default=0)
