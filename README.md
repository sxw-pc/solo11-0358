# Rotation Cursor and Shipment Desk

An offline Python 3.11+ and SQLite simulator for a runtime writer, a node log collector, an archive officer, and a shipment dispatcher. The collector receives observations for immutable segment identities. The same logical record can include bytes from more than one rotated segment. Archive seals and receiver deliveries are separate commitments over the resulting complete records.

```sh
python -B -m rotcursor --db rotation.sqlite demo
python -B -m rotcursor --db rotation.sqlite snapshot --table lines
python -B -m rotcursor --db rotation.sqlite audit
python -B -m unittest discover -s tests -t . -v
```

Run from the checkout. The demo uses its own request namespace and an unused stream called `api`. Repeating it on the same DB returns the original outcomes. Use a fresh database to rerun a scenario from zero.

## Run the subsystems

`command REQUEST_ID ACTION --file message.json` submits a JSON object. `--json` takes the same object inline. Identifiers are case-sensitive ASCII tokens. Each request names a `stream` and, after registration, an `actor`. Model time is an integer supplied by the caller. Dispatcher and receiver commands that advance the shipment clock require nondecreasing ticks. Lease and permit end ticks are exclusive. Role names are simulator identities supplied by trusted fixture registration. Each of the seven stream roles and the receiver must be independent. SQLite file access is the trust boundary.

| Action | Additional JSON fields | Durable effect |
| --- | --- | --- |
| `register` | `fingerprint`, `writer`, `reader`, `archivist`, `dispatcher`, `incident`, `owner`, `risk` | Creates ordinal 0 and a byte cursor |
| `observe` | `ordinal`, `fingerprint`, `start`, `data_hex` | Adds non-overlapping bytes after exact overlap validation |
| `rotate` | `ordinal`, `fingerprint`, `size`, `successor` | Seals prior extent and opens a new identity atomically |
| `close` | `ordinal`, `fingerprint`, `size` | Declares the terminal extent |
| `scan` | expected `ordinal`, expected `offset`, `budget` | Advances byte cursor, publishes LF-terminated records |
| `mark-loss` | `loss_id`, `ordinal`, `start`, `stop`, `reason` | Records an authorized missing span and discards through the next LF |
| `drop-oversize` | `loss_id`, `ordinal`, `offset` | Quarantines a too-large pending record with observed overflow evidence |
| `note-durable` | `ordinal`, `fingerprint`, `durable_size` | Anchors a runtime fsync marker's durable size at this ledger position |
| `dispose-quarantine` | `loss_id`, `cutoff`, `proofs` | Preserves a quarantined original as a supplement or records a grounded in-boundary-incomplete conclusion |
| `seal` | `seal`, `expected_through`, `through` | Seals a contiguous line range and advances the archive chain |
| `set-route` | `expected_revision`, `receiver`, `policy` | Creates a numbered receiver contract |
| `authorize-live` | `revision`, `through`, `expires`, `incident` | Independently admits a bounded unsealed prefix |
| `offer` | `batch`, `revision`, `expected_through`, `through`, `now`, `lease` | Pins a line range, receiver, manifest digest, and fence |
| `takeover` | `batch`, `fence`, `now`, `lease` | Reoffers the same packet with a new fence after expiration |
| `ack` | `batch`, `fence`, `now`, `digest` | Appends the pinned receiver's receipt and advances shipment |

Run `packet STREAM BATCH FENCE RECEIVER NOW` in place of `command` to inspect the active wire packet without editing SQLite. The packet contains the exact stored bytes and line-to-segment spans. The digest binds the stream, batch, route revision and receiver. A consumer can use the batch and digest as its external idempotency key. The simulator models offer and acknowledgment locally and makes no claim about a real sink's delivery semantics.

## Position and recovery rules

Segments have exclusive end offsets. An observation can arrive after rotation and fill any unobserved range within the retired segment's declared end. A successor may hold bytes while the cursor waits at an earlier gap. Identical overlaps are harmless. A disagreement rejects the entire observation. A budget bounds each scan, and a stale cursor cannot emit another copy of a line. The line includes its line feed and any preceding carriage return. Byte offsets stay meaningful for binary or split UTF-8 content.

An incident officer can finalize a hole only at the current cursor inside a retired or closed extent. Recovery discards the interrupted record until an observed LF. The loss row retains the damaged prefix and provenance. A terminal fragment without LF is quarantined, and an oversized record can be discarded only when an observed continuation proves overflow. The raw observations and recorded losses remain available in the local evidence ledger.

A stream registered with a `preserve` root keeps the runtime's original segment files as the material source for quarantined oversized records. `note-durable` anchors the durable size proven by the runtime's fsync marker at that ledger position; `drop-oversize` and the scan that crosses the record's first LF each snapshot the current anchor. `dispose-quarantine` verifies per-segment identity, offsets, and content digests of the complete original (read from the real files by the driver, e.g. via the `evidence` inspection) and then decides by cutoff: `at-quarantine` requires the original durable when the quarantine committed, `past-newline` when the collector crossed its first LF. A preserved original is archived as a supplement bound to the original segment identities and byte ranges — never a normal line number; an in-boundary-incomplete conclusion is grounded in the recorded anchors. Sealing a range whose framing crossed a quarantine requires its disposition and folds the supplement's provenance or the incomplete conclusion into the seal. Streams without `preserve` are unaffected.

Archive seals form a hash chain over complete records and spans. The shipment head advances on a matching receipt. A route change takes effect for the next offer and leaves an in-flight manifest pinned to its original receiver. `archive-first` waits for the archive checkpoint. `live-if-authorized` can offer a prefix covered by an independent, unexpired permit. A live lease ends by the permit deadline. An expired live offer can recover through a newly completed archive seal. Archiving never consumes the delivery event, and delivery never consumes archive eligibility.

The demo stages the successor first, waits for the old segment's final bytes, frames a spanning record, refuses an unsealed offer, seals the prefix, rejects a stale receipt after takeover, and finally advances the shipment head. `audit` runs every original request against a new empty SQLite database and compares command outputs, the journal head and all persisted business tables. `snapshot` and `audit` open the original in read-only mode. The audit detects individual changes to original commands, original outcomes, and materialized tables. The local database and its journal anchor share the same trust boundary.
