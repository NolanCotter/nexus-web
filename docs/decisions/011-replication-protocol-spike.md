# 011 — M7 replication protocol spike (measurement gates before design)

- Status: **proposed — spike only. No protocol is chosen by this ADR.**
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

- [ ] G1 Convergence: after heal, both stores hold identical content-id
      sets in every trial, with zero partial writes observed.
- [ ] G2 Integrity: no tampered pack, lying inventory, or replayed pack
      in the adversarial set results in a served blob or record that
      fails hash/signature verification.
- [ ] G3 Overhead: reconciliation traffic (inventories + control) stays
      below an agreed fraction (to be fixed from measurements, proposed:
      ≤10% of payload bytes at 10⁴ blobs).
- [ ] G4 Offline: partitioned node keeps serving local content and
      queues outbound changes without loss across restart.
- [ ] G5 No new trust: replication requires no capability beyond ADR-008
      pack verification and ADR-009 signed fetch; any new trust
      assumption is named and justified or the gate fails.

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
