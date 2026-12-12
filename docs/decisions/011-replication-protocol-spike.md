# 011 — M7 replication protocol spike (measurement gates before design)

- Status: **spike run 2026-12-12 — overall NO-GO (G3). G1/G2/G4/G5 pass.
  No protocol is chosen by this ADR; criteria for re-scope are in §7.4.**
- Owner: storage/transport lane
- Scope: what M7 (replication/offline, `docs/architecture.md` Roadmap) must
  prove before anyone designs node-to-node replication. Companion to
  ADR-008 (NXPACK1 replication pack, implemented in `crates/storage`) and
  ADR-006 (decentralized resolution; DHT path gated there).

## 1. Context

M7 is the next roadmap milestone after M6 (WebVM execution, done).
The store-level primitive already exists: ADR-008 gives each node a
verify-then-store way to hand blobs to another node as one file
(`NXPACK1` export/import, tamper-rejecting, capped). What does **not**
exist is everything above the pack:

- how a node learns *which* blobs another node wants or can supply;
- how two nodes converge when both write concurrently;
- how replication behaves across partitions, restarts, and hostile peers;
- what "offline" means operationally (serve stale? serve partial?).

SH­IP_LOG's "Next" line names "M7 replication/offline" with DHT staying
NO-GO per #46. This ADR records the spike that must run before a
replication protocol is designed, following the same pattern as the DHT
spike (#46): measure first, gate on numbers, be willing to get NO-GO.

## 2. Hypotheses to test

| # | Hypothesis | Why it might be false |
|---|---|---|
| H1 | Pack-based transfer (ADR-008) is sufficient bandwidth-wise: set reconciliation by exchanging content-id inventories costs less than the payloads moved. | Inventory exchange could exceed payload for chatty small-blob workloads. |
| H2 | Eventual convergence is achievable with last-writer-wins per content-addressed blob plus signed-record freshness (ADR-004/009), without a consensus protocol. | Concurrent record updates may need causal ordering the current record model lacks. |
| H3 | A hostile peer cannot poison a victim store: every imported blob is hash-verified (ADR-008) and every record is signature-verified before serving. | Metadata-level attacks (record flooding, inventory lies) bypass per-blob checks. |
| H4 | Offline operation degrades acceptably: a node partitioned from its peers keeps serving its local store within existing `Limits`/quota behavior. | Stale-serving could violate freshness expectations of the signed-fetch path. |

## 3. Experiments (spike scope)

1. **Two-node harness (local):** two `FsStore` instances; a throwaway
   sync loop that exchanges inventories, computes the symmetric
   difference, and moves missing blobs as NXPACK1 packs. No new wire
   protocol lands in the tree from the spike; harness lives on a
   spike branch like `experiment/dht-kademlia`.
2. **Convergence measurement:** write K blobs on each side concurrently,
   sync, measure rounds/time/idempotence until inventories match.
3. **Partition experiment:** sever the harness mid-sync (drop packs,
   reorder, duplicate), then heal; assert no partial-pack writes and
   eventual equality.
4. **Adversarial pack fuzz (existing property):** re-run ADR-008 import
   rejection cases through the sync path, plus lying inventories
   (peer claims blobs it does not send, sends blobs nobody asked for).
5. **Cost accounting:** bytes on the wire per converged blob, inventory
   size growth vs store size, wall time at 10³/10⁴-blob scales.

## 4. Gates (GO requires all; any miss is NO-GO or re-scope)

- [x] G1 Convergence: after heal, both stores hold identical content-id
      sets in every trial, with zero partial writes observed.
      → **PASS** (§7.2; quota caveat in §7.1/§7.3).
- [x] G2 Integrity: no tampered pack, lying inventory, or replayed pack
      in the adversarial set results in a served blob or record that
      fails hash/signature verification. → **PASS** (§7.2).
- [ ] G3 Overhead: reconciliation traffic (inventories + control) stays
      below an agreed fraction (to be fixed from measurements, proposed:
      ≤10% of payload bytes at 10⁴ blobs). → **NO-GO** (§7.2): 18.75% at
      512 B blobs, 16.41% with hex inventories, and 62,507% for a +1-blob
      incremental sync at 10⁴ blobs.
- [x] G4 Offline: partitioned node keeps serving local content and
      queues outbound changes without loss across restart. → **PASS** (§7.2).
- [x] G5 No new trust: replication requires no capability beyond ADR-008
      pack verification and ADR-009 signed fetch; any new trust
      assumption is named and justified or the gate fails. → **PASS**
      with named assumptions (§7.2).

## 5. Non-goals

- No protocol implementation in this spike; if gates pass, a follow-up
  ADR records the chosen design (options to evaluate then: inventory
  gossip, anti-entropy rounds, pull-on-request — naming them here is
  scoping, not choosing).
- No DHT (NO-GO per #46 stands; sybil gates were not met).
- M8 (public experiment) is out of scope: it needs M7 plus external
  participants, which is an operational decision, not a code one.

## 6. Consequences of outcomes

- **GO:** a follow-up ADR proposes the protocol with the measured
  numbers as its evidence base; implementation enters the ROADMAP as M7.
- **NO-GO:** SHIP_LOG records the failed gate (same pattern as #46);
  M7 stays pack-only (manual export/import) until the failing
  hypothesis is addressed by other work (e.g. record-model changes).

## 7. Results (spike run 2026-12-12)

Harness: `crates/storage/tests/m7_spike.rs` on branch
`experiment/m7-replication-spike` (commit `cf715f9`, pushed; not merged).
Run:

```bash
cargo test -j2 -p nexus-storage --test m7_spike -- --ignored --nocapture --test-threads=1
```

Two `FsStore` nodes on local disk, binary 32-byte content-id inventories
unless labelled `hex`, NXPACK1 packs chunked at 512 ids, pull-based
anti-entropy rounds (`requester` learns `supplier`'s inventory, requests the
symmetric difference, imports packs). Environment: NixOS laptop (16 threads),
debug build, ~38–50 s total. Wall times include the harness's own directory
scans (see §7.5) and are upper bounds, not protocol timings.

**Overall: NO-GO** — G1/G2/G4/G5 pass, **G3 fails**. No protocol was designed.

### 7.1 Measurements

Full mirror from an empty peer, N=1000 (overhead = inventories + control,
matching G3's definition):

| payload/blob | binary inv | control | overhead (binary) | overhead (hex) | wire/blob (binary) |
|---|---|---|---|---|---|
| 128 B | 64,000 | 32,008 | 75.01% | 131.26% | 260 B |
| 512 B | 64,000 | 32,008 | 18.75% | 32.81% | 644 B |
| 1 KiB | 64,000 | 32,008 | 9.38% | 16.41% | 1,156 B |
| 4 KiB | 64,000 | 32,008 | 2.34% | 4.10% | 4,228 B |
| 16 KiB | 64,000 | 32,008 | 0.59% | 1.03% | 16,516 B |

N=10⁴ (one full mirror, binary ids unless noted):

| case | payload | inventory | control | overhead | wall |
|---|---|---|---|---|---|
| 512 B blobs | 5,120,000 | 640,000 | 320,008 | **18.75%** | 2.49 s |
| 1 KiB blobs | 10,240,000 | 640,000 | 320,008 | **9.38%** | 2.63 s |
| 1 KiB, hex inventory | 10,240,000 | 1,360,000 | 320,008 | **16.41%** | 1.69 s |
| pages profile (548/751/1820 B, the repo's example-site sizes) | 10,396,175 | 640,000 | 320,008 | **9.23%** | 2.34 s |

Incremental deltas after a converged 10⁴ × 1 KiB pair (the actual M7 use
case: periodic/ambient sync, not a cold mirror):

| delta | payload | inventory | control | overhead |
|---|---|---|---|---|
| +1 blob | 1,024 | 640,032 | 40 | **62,507.03%** |
| +10 blobs | 10,240 | 640,384 | 328 | **6,256.95%** |
| +100 blobs | 102,400 | 643,904 | 3,208 | **631.95%** |
| idle pass | 0 | 647,104 | 0 | ∞ (no payload moved) |

Concurrent writes: 25 trials, 120 blobs/side plus 25% shared content,
sizes 64 B–4 KiB — 25/25 converged, 0 lost, 0 unverifiable serves; median
84.5 ms, max 108.6 ms; 2,163.5 wire bytes per converged blob, overhead 4.32%.

Partitions (120+120 disjoint blobs unless noted):

| case | rounds | evidence | result |
|---|---|---|---|
| drop 2 packs | 2 | packs re-requested next round | converged |
| duplicate every pack | 1 | every pack applied twice, sets unchanged | converged |
| reorder packs (16-id chunks, reversed) | 1 | out-of-order imports | converged |
| tamper 1 pack mid-sync | 2 | 1 pack rejected whole, 0 bytes written | converged |
| sever one direction, write both sides, heal | 1 | 40/40 still served while severed | converged |

Adversarial: tampered payload byte → 1 whole-pack reject; flipped embedded
id → 1 reject; truncated pack → 1 reject; replayed pack → idempotent;
lying inventory (64 fabricated ids) → export fails, victim untouched, later
sync converges; unsolicited push of 20 valid blobs (4,731 B) → accepted and
re-hashed, then healed by symmetric push (amplification only); forged
records → 1 valid served, 3 refused (signature flip, content tamper,
foreign signer). Unverified serves: **0**. Partial writes: **0**.

Offline: severed node served 40/40 local blobs through the verifying read
path, 5 new blobs appended to an fsynced outbox, queue survived a
handle-drop/reopen restart (5/5 ids), drained after heal, 85/85 converged.

Quota pressure (2 × 100 slots, 200 disjoint blobs): sets do converge to
identical 100-blob inventories, but the union shrinks **200 → 100** — one
side's local-only blobs are silently evicted during import before they were
ever pushed. Convergence-by-set-equality hides data loss.

### 7.2 Gate verdicts

- **G1 Convergence: PASS.** 25/25 concurrent trials, 5 partition cases,
  sever/heal, and offline restart all ended with identical content-id sets;
  rejected imports never wrote a byte (partial writes 0 across every trial).
  Caveat (named, not a gate text miss): under quota pressure, convergence
  coincides with silent loss of local-only content (§7.1); a protocol needs
  outbox-aware retention/pinning before it may import.
- **G2 Integrity: PASS.** No tampered pack, bad embedded id, truncation,
  replay, lying inventory, or forged/tampered/foreign-signed record produced
  a blob or record that fails hash/signature verification. Verify-on-import
  and verify-on-read held even for adversarial wire input.
- **G3 Overhead: NO-GO.** Against the proposed ≤10% at 10⁴ blobs:
  binary-id full mirror barely passes at 1 KiB (9.38%) and for the repo's
  example-page mix (9.23%), but fails at 512 B (18.75%), fails with the
  naive hex inventory (16.41%), and fails catastrophically for incremental
  sync — 62,507% for +1 blob, 631.95% for +100, with a 647,104-byte idle
  pass that moves zero payload. Full-inventory exchange is O(N) per pass;
  its cost is independent of the delta. The proposed 10% gate is not met for
  the workload M7 exists to serve.
- **G4 Offline: PASS.** Partitioned node served its local store within
  existing `Limits`/quota behaviour; outbound changes were queued durably
  (fsync) and survived restart with zero loss, then drained on heal.
- **G5 No new trust: PASS, with named assumptions.** Replication needs no
  capability beyond ADR-008 pack verification and ADR-009 signed fetch:
  nothing bypassed hash-on-import or signature-verify-on-serve. Named new
  assumptions: (a) the peer is unauthenticated, so it can push *valid*
  blobs nobody requested — measured amplification 20 blobs / 4,731 B, bounded
  only by store quota; (b) an inventory is unauthenticated, so lying or
  withholding costs bandwidth/liveness but cannot corrupt; (c) availability
  still assumes at least one honest supplier exists — inherent to
  replication, not a cryptographic trust change.

**Overall: NO-GO** (G3 fails as written). Per §6, M7 stays pack-only
(manual export/import) until the failing hypothesis is addressed.

### 7.3 Hypothesis outcomes

- **H1 (pack bandwidth sufficiency): partially falsified.** Pack transfer
  itself is fine (2.3%–9.4% overhead for full mirrors ≥1 KiB, 4.32% in the
  concurrent mix), but the reconciliation *around* the pack is O(N) per pass
  and dwarfs payloads for incremental sync at 10⁴ blobs.
- **H2 (LWW + signed freshness without consensus): holds for content,
  fails for records.** Content-addressed blobs converge as a set. Signed
  page records (`ResourceRecord`) carry no version/`seq`: the harness's
  max-expiry merge keeps the *older* write when the newer write has a
  shorter TTL, arrival-order merge flips with delivery order, and equal-expiry
  ties are order-dependent. Deterministic record convergence needs a
  monotonic version (the resolver's `EndpointRecord.seq` is precedent) or an
  equivalent freshness rule before any record replication.
- **H3 (no store poisoning): supported.** Every adversarial input was
  rejected before storage or refused at serve time.
- **H4 (acceptable offline degradation): supported with a quota caveat.**
  Local serving and outbox durability hold; the quota experiment shows
  import-time eviction can destroy local-only content that was never pushed,
  so "within existing quota behaviour" needs a retention rule, not just an
  eviction heuristic.

### 7.4 What would re-scope G3

Measurements point at set reconciliation with sublinear summaries rather than
full inventories: Merkle bucket ranges, IBLT/xor filters with deterministic
fallback, or version vectors per peer, so a pass costs O(delta · log N)
instead of O(N). Alternatively, explicitly scope M7 v0 to *cold full mirrors
only* (binary ids, ≥1 KiB payload floor, budget ~9.4%) and declare
incremental/ambient sync out of scope. Whichever path, the follow-up ADR must
also settle: (a) record versioning (§7.3 H2), (b) quota/outbox retention
(§7.1), and (c) bounded acceptance of unsolicited verifiable blobs (§7.2 G5).

### 7.5 API gaps found (harness workarounds; no changes made to main)

- `FsStore` exposes no public content-id enumeration. The harness scans the
  documented CAS layout (`<dir>/<2 hex>/<62 hex>`) itself. A real
  implementation needs `FsStore::ids() -> Result<Vec<String>>` (sorted,
  excluding `*.tmp`); this also removes the harness's scan time from
  measurements.
- No quota-aware import/preflight: `import` evicts while writing, so a
  replication layer cannot ask "would this pack fit without evicting unpushed
  local blobs?" before committing. Needs a quota dry-run or pin-before-import
  path.
- No `contains(id)` (minor: `get` verifies but reads the whole blob).
