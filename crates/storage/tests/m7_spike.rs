//! M7 replication spike harness (throwaway, branch `experiment/m7-replication-spike`).
//!
//! Companion to `docs/decisions/011-replication-protocol-spike.md`. Two `FsStore`
//! nodes exchange content-id inventories, compute the symmetric difference, and
//! move missing blobs as NXPACK1 packs. Measures convergence rounds/time/wire
//! bytes, partition behaviour (drop/duplicate/reorder/tamper), adversarial
//! cases (tampered/truncated/replayed packs, lying inventories, unsolicited
//! blobs, forged signed records), quota pressure, and offline serving with a
//! crash-durable outbox journal.
//!
//! This is a measurement rig, not a protocol: nothing here is designed for
//! landing on main. Gate verdicts live in the ADR, derived from this output.
//!
//! Run:
//!   cargo test -j2 -p nexus-storage --test m7_spike -- --ignored --nocapture --test-threads=1
//!
//! Note: `FsStore` exposes no public content-id listing, so this harness scans
//! the documented CAS layout (`<dir>/<2 hex>/<62 hex>`) itself. A real
//! implementation needs `FsStore::ids()`; recorded as an API gap, not a gate.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Instant;

use nexus_identity::{SignedRecord, SiteIdentity};
use nexus_storage::{id_of, FsStore, PACK_ENTRY_OVERHEAD, PACK_HEADER_LEN};

/// Max ids per NXPACK1 pack in the harness (real packs would respect MAX_PACK).
const DEFAULT_CHUNK: usize = 512;

// ---------------------------------------------------------------------------
// Deterministic blob generation
// ---------------------------------------------------------------------------

/// xorshift64* — deterministic, seedable, no dependency.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn range(&mut self, lo: usize, hi: usize) -> usize {
        debug_assert!(hi > lo);
        lo + (self.next() as usize) % (hi - lo)
    }
}

/// Distinct, incompressible-ish payload of exactly `size` bytes.
fn blob_bytes(tag: u64, size: usize) -> Vec<u8> {
    let mut out = vec![0u8; size];
    let mut x = tag.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    for (i, b) in out.iter_mut().enumerate() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = (x >> 24) as u8 ^ (i as u8);
    }
    out
}

// ---------------------------------------------------------------------------
// Inventory encodings
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Encoding {
    /// Raw 32-byte BLAKE3 ids concatenated — what a binary wire would send.
    BinaryIds,
    /// `b3:<hex>\n` lines — the naive text encoding.
    HexLines,
}

impl Encoding {
    fn label(self) -> &'static str {
        match self {
            Encoding::BinaryIds => "binary-32B",
            Encoding::HexLines => "hex-lines",
        }
    }
}

fn encode_inventory(ids: &BTreeSet<String>, enc: Encoding) -> Vec<u8> {
    let mut out = Vec::with_capacity(match enc {
        Encoding::BinaryIds => ids.len() * 32,
        Encoding::HexLines => ids.len() * 68,
    });
    for id in ids {
        match enc {
            Encoding::BinaryIds => {
                let hex_part = id.strip_prefix("b3:").expect("canonical id");
                out.extend_from_slice(&hex::decode(hex_part).expect("canonical id is hex"));
            }
            Encoding::HexLines => {
                out.extend_from_slice(id.as_bytes());
                out.push(b'\n');
            }
        }
    }
    out
}

fn decode_inventory(bytes: &[u8], enc: Encoding) -> Result<BTreeSet<String>, String> {
    let mut out = BTreeSet::new();
    match enc {
        Encoding::BinaryIds => {
            if !bytes.len().is_multiple_of(32) {
                return Err(format!(
                    "inventory length {} is not a multiple of 32",
                    bytes.len()
                ));
            }
            for chunk in bytes.chunks(32) {
                let id = format!("b3:{}", hex::encode(chunk));
                if !nexus_protocol::is_content_id(&id) {
                    return Err(format!("invalid id in binary inventory: {id}"));
                }
                out.insert(id);
            }
        }
        Encoding::HexLines => {
            for line in bytes.split(|b| *b == b'\n') {
                if line.is_empty() {
                    continue;
                }
                let id = std::str::from_utf8(line)
                    .map_err(|e| format!("non-utf8 inventory line: {e}"))?
                    .to_string();
                if !nexus_protocol::is_content_id(&id) {
                    return Err(format!("invalid id in text inventory: {id}"));
                }
                out.insert(id);
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Store scan (documented CAS layout; see module note)
// ---------------------------------------------------------------------------

fn scan_ids(store: &FsStore) -> Result<BTreeSet<String>, String> {
    let mut out = BTreeSet::new();
    let root = store.dir();
    let shards = match std::fs::read_dir(root) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(format!("read_dir {}: {e}", root.display())),
    };
    for shard in shards {
        let shard = shard.map_err(|e| e.to_string())?;
        let name = shard.file_name().to_string_lossy().into_owned();
        if name.len() != 2 || !name.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        if !shard.file_type().map_err(|e| e.to_string())?.is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(shard.path()).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            if !entry.file_type().map_err(|e| e.to_string())?.is_file() {
                continue;
            }
            let fname = entry.file_name().to_string_lossy().into_owned();
            if fname.len() != 62 || !fname.chars().all(|c| c.is_ascii_hexdigit()) {
                continue; // *.tmp and foreign files
            }
            out.insert(format!("b3:{name}{fname}"));
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Node + offline outbox journal
// ---------------------------------------------------------------------------

struct Node {
    label: &'static str,
    store: FsStore,
}

impl Node {
    fn new(label: &'static str, dir: &Path) -> Self {
        Self {
            label,
            store: FsStore::new(dir),
        }
    }

    fn inventory(&self) -> Result<BTreeSet<String>, String> {
        scan_ids(&self.store)
    }

    fn put(&self, bytes: &[u8]) -> Result<String, String> {
        self.store
            .put(bytes)
            .map_err(|e| format!("{} put: {e}", self.label))
    }

    /// Serve every held id through the verifying read path.
    fn verify_all(&self) -> Result<usize, String> {
        let ids = self.inventory()?;
        for id in &ids {
            self.store
                .get(id)
                .map_err(|e| format!("{} served unverifiable {id}: {e}", self.label))?;
        }
        Ok(ids.len())
    }
}

/// Append-only, fsynced outbox: ids changed while peers are unreachable.
struct Journal {
    path: PathBuf,
}

impl Journal {
    fn new(dir: &Path) -> Self {
        Self {
            path: dir.join("m7-outbox.log"),
        }
    }

    fn append(&self, ids: &[String]) -> Result<(), String> {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| format!("outbox open: {e}"))?;
        for id in ids {
            writeln!(f, "{id}").map_err(|e| format!("outbox write: {e}"))?;
        }
        f.sync_all().map_err(|e| format!("outbox fsync: {e}"))
    }

    fn read(&self) -> Result<Vec<String>, String> {
        match std::fs::read_to_string(&self.path) {
            Ok(s) => Ok(s
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(str::to_string)
                .collect()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(format!("outbox read: {e}")),
        }
    }

    fn clear(&self) -> Result<(), String> {
        match std::fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("outbox clear: {e}")),
        }
    }
}

// ---------------------------------------------------------------------------
// Simulated link
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
struct WireStats {
    inventory_msgs: u64,
    inventories: u64,
    control: u64,
    framing: u64,
    payload: u64,
    packs_delivered: u64,
    packs_dropped: u64,
    packs_applied: u64,
    packs_rejected: u64,
    export_failures: u64,
    partial_write_events: u64,
}

#[derive(Clone)]
struct PackOut {
    bytes: Vec<u8>,
    framing: usize,
}

struct Wire {
    stats: WireStats,
    /// Link down: pulls are dropped on the floor.
    partition: bool,
    /// Drop the next N packs (consumes).
    drop_packs: usize,
    duplicate_packs: bool,
    reorder_packs: bool,
    /// Tamper exactly the next pack delivered, then clear.
    tamper_pack: bool,
    /// Advertise this inventory instead of the supplier's real one (lying peer).
    advertised: Option<BTreeSet<String>>,
    chunk: usize,
    /// Probe store state around rejected imports (adversarial scenarios only).
    probe_partial: bool,
}

impl Wire {
    fn honest() -> Self {
        Self {
            stats: WireStats::default(),
            partition: false,
            drop_packs: 0,
            duplicate_packs: false,
            reorder_packs: false,
            tamper_pack: false,
            advertised: None,
            chunk: DEFAULT_CHUNK,
            probe_partial: false,
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct PullOutcome {
    advertised: usize,
    requested: usize,
    packs_delivered: usize,
    applied: usize,
    rejected: usize,
    blobs_stored: usize,
    export_failures: usize,
}

fn tamper_first_payload(pack: &mut PackOut) -> Result<(), String> {
    let payload_at = PACK_HEADER_LEN + 4 + 32; // magic+count, len, id
    if pack.bytes.len() <= payload_at {
        return Err("pack too small to tamper".into());
    }
    pack.bytes[payload_at] ^= 0xff;
    Ok(())
}

/// One anti-entropy pull: `requester` asks `supplier` for the blobs it lacks.
fn pull(
    requester: &Node,
    supplier: &Node,
    wire: &mut Wire,
    enc: Encoding,
) -> Result<PullOutcome, String> {
    let mut out = PullOutcome::default();
    if wire.partition {
        return Ok(out);
    }

    let req_ids = requester.inventory()?;
    let advertised = match &wire.advertised {
        Some(lie) => lie.clone(),
        None => supplier.inventory()?,
    };
    let inv_bytes = encode_inventory(&advertised, enc);
    wire.stats.inventories += inv_bytes.len() as u64;
    wire.stats.inventory_msgs += 1;
    let decoded = decode_inventory(&inv_bytes, enc)?;
    out.advertised = decoded.len();

    let missing: Vec<String> = decoded.difference(&req_ids).cloned().collect();
    out.requested = missing.len();
    if missing.is_empty() {
        return Ok(out);
    }
    // Request frame: 8-byte header + 32 bytes of raw id per wanted blob.
    wire.stats.control += 8 + 32 * missing.len() as u64;

    let chunk = wire.chunk.max(1);
    let mut packs: Vec<PackOut> = Vec::new();
    for ids in missing.chunks(chunk) {
        match supplier.store.export(ids) {
            Ok(bytes) => packs.push(PackOut {
                bytes,
                framing: PACK_HEADER_LEN + PACK_ENTRY_OVERHEAD * ids.len(),
            }),
            Err(_) => {
                // Lying inventory: supplier cannot export what it never had.
                out.export_failures += 1;
                wire.stats.export_failures += 1;
                return Ok(out);
            }
        }
    }

    if wire.reorder_packs {
        packs.reverse();
    }
    let mut delivery: Vec<PackOut> = Vec::with_capacity(packs.len());
    for mut pack in packs {
        if wire.drop_packs > 0 {
            wire.drop_packs -= 1;
            wire.stats.packs_dropped += 1;
            continue;
        }
        if wire.tamper_pack {
            tamper_first_payload(&mut pack)?;
            wire.tamper_pack = false;
        }
        delivery.push(PackOut {
            bytes: pack.bytes.clone(),
            framing: pack.framing,
        });
        if wire.duplicate_packs {
            delivery.push(pack);
        }
    }

    for pack in delivery {
        out.packs_delivered += 1;
        wire.stats.packs_delivered += 1;
        wire.stats.framing += pack.framing as u64;
        wire.stats.payload += (pack.bytes.len() as u64).saturating_sub(pack.framing as u64);
        let before = if wire.probe_partial {
            Some(requester.inventory()?)
        } else {
            None
        };
        match requester.store.import(&pack.bytes) {
            Ok(report) => {
                out.applied += 1;
                out.blobs_stored += report.blobs;
                wire.stats.packs_applied += 1;
            }
            Err(_) => {
                out.rejected += 1;
                wire.stats.packs_rejected += 1;
                if let Some(before) = before {
                    if requester.inventory()? != before {
                        wire.stats.partial_write_events += 1;
                    }
                }
            }
        }
    }
    Ok(out)
}

#[derive(Clone, Copy, Debug, Default)]
struct Conv {
    rounds: usize,
    pulls: usize,
}

fn one_round(a: &Node, b: &Node, wire: &mut Wire, enc: Encoding) -> Result<(), String> {
    pull(a, b, wire, enc)?;
    pull(b, a, wire, enc)?;
    Ok(())
}

fn converge(
    a: &Node,
    b: &Node,
    wire: &mut Wire,
    enc: Encoding,
    max_rounds: usize,
) -> Result<Conv, String> {
    let mut conv = Conv::default();
    if a.inventory()? == b.inventory()? {
        return Ok(conv);
    }
    for _ in 0..max_rounds {
        one_round(a, b, wire, enc)?;
        conv.rounds += 1;
        conv.pulls += 2;
        if a.inventory()? == b.inventory()? {
            return Ok(conv);
        }
    }
    Err(format!(
        "no convergence after {max_rounds} rounds ({} vs {} blobs)",
        a.inventory()?.len(),
        b.inventory()?.len()
    ))
}

// ---------------------------------------------------------------------------
// Measurement rows
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct SyncRow {
    label: String,
    n: usize,
    profile: String,
    enc: Encoding,
    payload: u64,
    inventories: u64,
    control: u64,
    framing: u64,
    blobs_moved: u64,
    rounds: usize,
    ms: f64,
}

impl SyncRow {
    fn control_ratio(&self) -> f64 {
        if self.payload == 0 {
            0.0
        } else {
            (self.inventories + self.control) as f64 / self.payload as f64
        }
    }
    fn total_ratio(&self) -> f64 {
        if self.payload == 0 {
            0.0
        } else {
            (self.inventories + self.control + self.framing) as f64 / self.payload as f64
        }
    }
    fn wire_per_blob(&self) -> f64 {
        if self.blobs_moved == 0 {
            0.0
        } else {
            (self.payload + self.inventories + self.control + self.framing) as f64
                / self.blobs_moved as f64
        }
    }
}

#[allow(clippy::too_many_arguments)] // measurement rig rows are intentionally flat
fn row_from(
    label: &str,
    n: usize,
    profile: &str,
    enc: Encoding,
    before: &WireStats,
    after: &WireStats,
    blobs_moved: u64,
    rounds: usize,
    ms: f64,
) -> SyncRow {
    SyncRow {
        label: label.to_string(),
        n,
        profile: profile.to_string(),
        enc,
        payload: after.payload.saturating_sub(before.payload),
        inventories: after.inventories.saturating_sub(before.inventories),
        control: after.control.saturating_sub(before.control),
        framing: after.framing.saturating_sub(before.framing),
        blobs_moved,
        rounds,
        ms,
    }
}

fn print_rows(title: &str, rows: &[SyncRow]) {
    println!("\n{title}");
    println!(
        "{:<30} {:<18} {:>6} {:>11} {:>11} {:>11} {:>11} {:>9} {:>9} {:>10} {:>6} {:>8}",
        "case",
        "profile",
        "N",
        "payload B",
        "inventory B",
        "control B",
        "framing B",
        "ovh/pay",
        "total/ovh",
        "wire/blob",
        "rounds",
        "ms"
    );
    for r in rows {
        println!(
            "{:<30} {:<18} {:>6} {:>11} {:>11} {:>11} {:>11} {:>8.2}% {:>8.2}% {:>10.1} {:>6} {:>8.1}",
            format!("{} [{}]", r.label, r.enc.label()),
            r.profile,
            r.n,
            r.payload,
            r.inventories,
            r.control,
            r.framing,
            r.control_ratio() * 100.0,
            r.total_ratio() * 100.0,
            r.wire_per_blob(),
            r.rounds,
            r.ms
        );
    }
}

// ---------------------------------------------------------------------------
// Sandbox
// ---------------------------------------------------------------------------

struct Sandbox {
    root: PathBuf,
}

impl Sandbox {
    fn new(tag: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("nexus-m7-spike-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("create sandbox");
        Self { root }
    }

    fn sub(&self, name: &str) -> PathBuf {
        let p = self.root.join(name);
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("create sandbox subdir");
        p
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn fill(node: &Node, n: usize, sizes: &[usize], tag_base: u64) -> Result<(), String> {
    for i in 0..n {
        let size = sizes[i % sizes.len()].max(8);
        node.put(&blob_bytes(tag_base + i as u64, size))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// E1 — cost curve: full sync from empty at varying blob sizes
// ---------------------------------------------------------------------------

fn exp_cost_curve(sb: &Sandbox) -> Result<Vec<SyncRow>, String> {
    let mut rows = Vec::new();
    const N: usize = 1000;
    for size in [128usize, 512, 1024, 4096, 16384] {
        for enc in [Encoding::BinaryIds, Encoding::HexLines] {
            let dir_a = sb.sub(&format!("cost-{size}-{}-a", enc.label()));
            let dir_b = sb.sub(&format!("cost-{size}-{}-b", enc.label()));
            let a = Node::new("A", &dir_a);
            let b = Node::new("B", &dir_b);
            fill(&b, N, &[size], 1)?;
            let mut wire = Wire::honest();
            let before = wire.stats.clone();
            let t0 = Instant::now();
            let conv = converge(&a, &b, &mut wire, enc, 4)?;
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            if a.inventory()? != b.inventory()? {
                return Err(format!("cost {size}/{enc:?} did not converge"));
            }
            if a.verify_all()? != N {
                return Err(format!("cost {size}/{enc:?} lost blobs"));
            }
            rows.push(row_from(
                &format!("full-sync {size}B"),
                N,
                &format!("{size}B"),
                enc,
                &before,
                &wire.stats,
                N as u64,
                conv.rounds,
                ms,
            ));
        }
    }
    Ok(rows)
}

// ---------------------------------------------------------------------------
// E2 — concurrent writes on both sides, then sync
// ---------------------------------------------------------------------------

struct ConcurrentOutcome {
    trials: usize,
    median_ms: f64,
    max_ms: f64,
    rows: Vec<SyncRow>,
}

fn exp_concurrent(sb: &Sandbox) -> Result<ConcurrentOutcome, String> {
    const TRIALS: usize = 25;
    const K: usize = 120;
    let mut times = Vec::new();
    let mut rows = Vec::new();
    for trial in 0..TRIALS {
        let seed = 0x5EED_0000 + trial as u64 * 7919;
        let dir_a = sb.sub(&format!("conc-{trial}-a"));
        let dir_b = sb.sub(&format!("conc-{trial}-b"));
        let a = Node::new("A", &dir_a);
        let b = Node::new("B", &dir_b);
        let mut rng = Rng::new(seed);
        let mut expected: BTreeSet<String> = BTreeSet::new();

        // 25% identical content written to both sides (dedupe on convergence).
        for i in 0..K / 4 {
            let bytes = blob_bytes(seed.wrapping_mul(31) + i as u64, rng.range(128, 2049));
            expected.insert(a.put(&bytes)?);
            expected.insert(b.put(&bytes)?);
        }
        for i in 0..K {
            let bytes = blob_bytes(seed + 10_000 + i as u64, rng.range(64, 4097));
            expected.insert(a.put(&bytes)?);
        }
        for i in 0..K {
            let bytes = blob_bytes(seed + 20_000 + i as u64, rng.range(64, 4097));
            expected.insert(b.put(&bytes)?);
        }

        let mut wire = Wire::honest();
        let before = wire.stats.clone();
        let t0 = Instant::now();
        let conv = converge(&a, &b, &mut wire, Encoding::BinaryIds, 4)?;
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        times.push(ms);

        let ia = a.inventory()?;
        let ib = b.inventory()?;
        if ia != ib {
            return Err(format!("trial {trial}: stores diverged"));
        }
        if ia != expected {
            return Err(format!(
                "trial {trial}: union lost — expected {} blobs, got {}",
                expected.len(),
                ia.len()
            ));
        }
        if a.verify_all()? != expected.len() || b.verify_all()? != expected.len() {
            return Err(format!("trial {trial}: unverifiable serve"));
        }
        rows.push(row_from(
            "concurrent-writes",
            K * 2,
            "64..4096B",
            Encoding::BinaryIds,
            &before,
            &wire.stats,
            (expected.len() - K / 4) as u64,
            conv.rounds,
            ms,
        ));
    }
    times.sort_by(|x, y| x.partial_cmp(y).unwrap());
    Ok(ConcurrentOutcome {
        trials: TRIALS,
        median_ms: times[TRIALS / 2],
        max_ms: *times.last().unwrap(),
        rows,
    })
}

// ---------------------------------------------------------------------------
// E3 — partitions: drop / duplicate / reorder / tamper / sever-heal
// ---------------------------------------------------------------------------

fn exp_partition(sb: &Sandbox) -> Result<Vec<SyncRow>, String> {
    let mut rows = Vec::new();
    const N: usize = 120;

    // Drop packs mid-sync, then heal.
    {
        let dir_a = sb.sub("part-drop-a");
        let dir_b = sb.sub("part-drop-b");
        let a = Node::new("A", &dir_a);
        let b = Node::new("B", &dir_b);
        fill(&a, N, &[700], 100_000)?;
        fill(&b, N, &[900], 200_000)?;
        let mut wire = Wire::honest();
        wire.drop_packs = 2;
        wire.probe_partial = true;
        let before = wire.stats.clone();
        let t0 = Instant::now();
        let conv = converge(&a, &b, &mut wire, Encoding::BinaryIds, 6)?;
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        if a.inventory()? != b.inventory()? {
            return Err("drop case did not converge".into());
        }
        a.verify_all()?;
        b.verify_all()?;
        if wire.stats.packs_dropped == 0 {
            return Err("drop case never dropped a pack".into());
        }
        if wire.stats.partial_write_events != 0 {
            return Err("dropped/partial delivery left a partial write".into());
        }
        rows.push(row_from(
            "partition drop-2-packs",
            N * 2,
            "700/900B",
            Encoding::BinaryIds,
            &before,
            &wire.stats,
            (N * 2) as u64,
            conv.rounds,
            ms,
        ));
    }

    // Duplicate every pack.
    {
        let dir_a = sb.sub("part-dup-a");
        let dir_b = sb.sub("part-dup-b");
        let a = Node::new("A", &dir_a);
        let b = Node::new("B", &dir_b);
        fill(&a, N, &[500], 300_000)?;
        fill(&b, N, &[600], 400_000)?;
        let mut wire = Wire::honest();
        wire.duplicate_packs = true;
        wire.probe_partial = true;
        let before = wire.stats.clone();
        let t0 = Instant::now();
        let conv = converge(&a, &b, &mut wire, Encoding::BinaryIds, 6)?;
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        if a.inventory()? != b.inventory()? {
            return Err("duplicate case did not converge".into());
        }
        if wire.stats.packs_delivered < wire.stats.packs_applied {
            return Err("duplicate accounting broke".into());
        }
        if wire.stats.partial_write_events != 0 {
            return Err("duplicate delivery left a partial write".into());
        }
        rows.push(row_from(
            "partition duplicate-packs",
            N * 2,
            "500/600B",
            Encoding::BinaryIds,
            &before,
            &wire.stats,
            (N * 2) as u64,
            conv.rounds,
            ms,
        ));
    }

    // Reorder packs within each pull (chunked so multiple packs exist).
    {
        let dir_a = sb.sub("part-reo-a");
        let dir_b = sb.sub("part-reo-b");
        let a = Node::new("A", &dir_a);
        let b = Node::new("B", &dir_b);
        fill(&a, N, &[400], 500_000)?;
        fill(&b, N, &[450], 600_000)?;
        let mut wire = Wire::honest();
        wire.reorder_packs = true;
        wire.chunk = 16;
        let before = wire.stats.clone();
        let t0 = Instant::now();
        let conv = converge(&a, &b, &mut wire, Encoding::BinaryIds, 6)?;
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        if a.inventory()? != b.inventory()? {
            return Err("reorder case did not converge".into());
        }
        rows.push(row_from(
            "partition reorder-packs",
            N * 2,
            "400/450B",
            Encoding::BinaryIds,
            &before,
            &wire.stats,
            (N * 2) as u64,
            conv.rounds,
            ms,
        ));
    }

    // Tamper one pack mid-sync: entire pack must reject, then heal.
    {
        let dir_a = sb.sub("part-tam-a");
        let dir_b = sb.sub("part-tam-b");
        let a = Node::new("A", &dir_a);
        let b = Node::new("B", &dir_b);
        fill(&a, N, &[650], 700_000)?;
        fill(&b, N, &[650], 800_000)?;
        let mut wire = Wire::honest();
        wire.tamper_pack = true;
        wire.probe_partial = true;
        let before = wire.stats.clone();
        let t0 = Instant::now();
        let conv = converge(&a, &b, &mut wire, Encoding::BinaryIds, 6)?;
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        if wire.stats.packs_rejected == 0 {
            return Err("tamper case never rejected a pack".into());
        }
        if wire.stats.partial_write_events != 0 {
            return Err("tampered pack left a partial write".into());
        }
        if a.inventory()? != b.inventory()? {
            return Err("tamper case did not converge after heal".into());
        }
        a.verify_all()?;
        b.verify_all()?;
        rows.push(row_from(
            "partition tamper-packs",
            N * 2,
            "650B",
            Encoding::BinaryIds,
            &before,
            &wire.stats,
            (N * 2) as u64,
            conv.rounds,
            ms,
        ));
    }

    // Hard sever: one direction syncs, link drops, both sides write, heal.
    {
        let dir_a = sb.sub("part-sever-a");
        let dir_b = sb.sub("part-sever-b");
        let a = Node::new("A", &dir_a);
        let b = Node::new("B", &dir_b);
        fill(&a, N, &[800], 900_000)?;
        fill(&b, N, &[820], 950_000)?;
        let mut wire = Wire::honest();
        let before = wire.stats.clone();
        let t0 = Instant::now();
        // First pull succeeds (A learns B), then the link dies.
        pull(&a, &b, &mut wire, Encoding::BinaryIds)?;
        wire.partition = true;
        for _ in 0..2 {
            pull(&a, &b, &mut wire, Encoding::BinaryIds)?;
            pull(&b, &a, &mut wire, Encoding::BinaryIds)?;
        }
        // Local serving while partitioned.
        if a.verify_all()? == 0 {
            return Err("partitioned node served nothing".into());
        }
        fill(&a, 10, &[300], 1_000_000)?;
        fill(&b, 10, &[300], 1_100_000)?;
        if a.inventory()? == b.inventory()? {
            return Err("severed stores unexpectedly equal".into());
        }
        wire.partition = false;
        let conv = converge(&a, &b, &mut wire, Encoding::BinaryIds, 6)?;
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        if a.inventory()? != b.inventory()? {
            return Err("sever/heal did not converge".into());
        }
        a.verify_all()?;
        b.verify_all()?;
        rows.push(row_from(
            "partition sever-heal",
            N * 2 + 20,
            "800/820/300B",
            Encoding::BinaryIds,
            &before,
            &wire.stats,
            (N * 2 + 20) as u64,
            conv.rounds,
            ms,
        ));
    }

    Ok(rows)
}

// ---------------------------------------------------------------------------
// E4 — adversarial: packs, inventories, records
// ---------------------------------------------------------------------------

#[derive(Default, Clone, Debug)]
struct AdvCounts {
    tampered_pack_rejected: usize,
    truncated_pack_rejected: usize,
    bad_id_pack_rejected: usize,
    replay_idempotent: usize,
    lying_inventory_rejected: usize,
    unsolicited_blobs: usize,
    unsolicited_wire_bytes: u64,
    records_served: usize,
    records_refused: usize,
    partial_writes: usize,
    unverified_served: usize,
}

fn serve_record(
    verifier: &SiteIdentity,
    bytes: &[u8],
    now_unix: u64,
) -> Result<SignedRecord, String> {
    let rec: SignedRecord =
        serde_json::from_slice(bytes).map_err(|e| format!("record json: {e}"))?;
    verifier
        .verify_record(&rec, now_unix)
        .map_err(|e| format!("record verify: {e}"))?;
    Ok(rec)
}

fn exp_adversarial(sb: &Sandbox) -> Result<AdvCounts, String> {
    let mut counts = AdvCounts::default();
    let now = 1_700_000_000u64;

    // --- packs: tampered / truncated / bad-id / replay ---------------------
    {
        let dir_src = sb.sub("adv-src");
        let src = Node::new("src", &dir_src);
        let mut ids = Vec::new();
        for i in 0..20u64 {
            ids.push(src.put(&blob_bytes(8_000 + i, 300))?);
        }
        let pack = src.store.export(&ids).map_err(|e| e.to_string())?;

        let dir_victim = sb.sub("adv-victim");
        let victim = Node::new("victim", &dir_victim);

        // Payload tamper: flip one byte inside the first payload.
        let mut evil = pack.clone();
        evil[48] ^= 0xff;
        let before = victim.inventory()?;
        if victim.store.import(&evil).is_ok() {
            return Err("tampered pack imported".into());
        }
        if victim.inventory()? != before {
            return Err("tampered pack wrote bytes".into());
        }
        counts.tampered_pack_rejected += 1;

        // Metadata tamper: flip an embedded id byte (payload no longer matches).
        let mut evil_id = pack.clone();
        evil_id[PACK_HEADER_LEN + 4 + 3] ^= 0x01;
        if victim.store.import(&evil_id).is_ok() {
            return Err("bad-id pack imported".into());
        }
        if victim.inventory()? != before {
            return Err("bad-id pack wrote bytes".into());
        }
        counts.bad_id_pack_rejected += 1;

        // Truncation cuts into a payload.
        if victim.store.import(&pack[..pack.len() - 7]).is_ok() {
            return Err("truncated pack imported".into());
        }
        if victim.inventory()? != before {
            return Err("truncated pack wrote bytes".into());
        }
        counts.truncated_pack_rejected += 1;

        // Replay: idempotent, set unchanged.
        if victim.store.import(&pack).is_err() {
            return Err("valid pack failed to import".into());
        }
        let after_first = victim.inventory()?;
        if victim.store.import(&pack).is_err() {
            return Err("replayed pack failed".into());
        }
        if victim.inventory()? != after_first {
            return Err("replay changed the set".into());
        }
        counts.replay_idempotent += 1;
        if victim.verify_all()? != ids.len() {
            return Err("victim served an unverifiable blob".into());
        }
    }

    // --- lying inventory ---------------------------------------------------
    {
        let dir_a = sb.sub("adv-lie-a");
        let dir_b = sb.sub("adv-lie-b");
        let a = Node::new("A", &dir_a);
        let b = Node::new("B", &dir_b);
        fill(&a, 5, &[400], 1_200_000)?;
        fill(&b, 20, &[400], 1_300_000)?;
        let mut wire = Wire::honest();
        let mut lie = b.inventory()?;
        for i in 0..64u64 {
            lie.insert(id_of(&blob_bytes(9_000_000 + i, 48)));
        }
        wire.advertised = Some(lie);
        let before = a.inventory()?;
        let out = pull(&a, &b, &mut wire, Encoding::BinaryIds)?;
        if out.export_failures == 0 {
            return Err("lying inventory did not fail export".into());
        }
        if a.inventory()? != before {
            return Err("lying inventory changed the victim".into());
        }
        counts.lying_inventory_rejected += out.export_failures;
        wire.advertised = None;
        converge(&a, &b, &mut wire, Encoding::BinaryIds, 4)?;
        if a.inventory()? != b.inventory()? {
            return Err("lying inventory prevented later convergence".into());
        }
    }

    // --- unsolicited pack (push without a request) -------------------------
    {
        let dir_a = sb.sub("adv-push-a");
        let dir_b = sb.sub("adv-push-b");
        let a = Node::new("A", &dir_a);
        let b = Node::new("B", &dir_b);
        for i in 0..30u64 {
            let bytes = blob_bytes(10_000 + i, 256);
            a.put(&bytes)?;
            b.put(&bytes)?;
        }
        // B gains content; nobody asked A to take it.
        let mut extra = Vec::new();
        for i in 0..20u64 {
            extra.push(b.put(&blob_bytes(11_000 + i, 200))?);
        }
        let pack = b.store.export(&extra).map_err(|e| e.to_string())?;
        let report = a.store.import(&pack).map_err(|e| e.to_string())?;
        counts.unsolicited_blobs += report.blobs;
        counts.unsolicited_wire_bytes += pack.len() as u64;
        // Symmetric anti-entropy heals by pushing the extra content back.
        let mut wire = Wire::honest();
        converge(&a, &b, &mut wire, Encoding::BinaryIds, 4)?;
        if a.inventory()? != b.inventory()? {
            return Err("unsolicited push broke convergence".into());
        }
        // Nothing unverified entered, but the union grew from peer input.
        if a.verify_all()? != 50 {
            return Err("unverified blob after unsolicited push".into());
        }
    }

    // --- forged / tampered signed records ---------------------------------
    {
        let dir = sb.sub("adv-records");
        let node = Node::new("rec", &dir);
        let author = SiteIdentity::generate();
        let verifier =
            SiteIdentity::from_public_bytes(&author.public_bytes()).map_err(|e| e.to_string())?;
        let page_id = id_of(b"page-one");
        let good = author
            .sign_record("home", &page_id, now + 3600)
            .map_err(|e| e.to_string())?;
        let good_bytes = serde_json::to_vec(&good).map_err(|e| e.to_string())?;
        let good_id = node.put(&good_bytes)?;
        match serve_record(
            &verifier,
            &node.store.get(&good_id).map_err(|e| e.to_string())?,
            now,
        ) {
            Ok(rec) if rec == good => counts.records_served += 1,
            Ok(_) => return Err("served record differs from the signed one".into()),
            Err(_) => return Err("valid record was refused".into()),
        }

        // Signature tamper.
        let mut bad_sig = good.clone();
        let flip =
            if bad_sig.signature_hex.starts_with('0') || bad_sig.signature_hex.starts_with('1') {
                '2'
            } else {
                '0'
            };
        bad_sig.signature_hex.replace_range(..1, &flip.to_string());
        let bad_sig_bytes = serde_json::to_vec(&bad_sig).map_err(|e| e.to_string())?;
        let bad_sig_id = node.put(&bad_sig_bytes)?;
        match serve_record(
            &verifier,
            &node.store.get(&bad_sig_id).map_err(|e| e.to_string())?,
            now,
        ) {
            Err(_) => counts.records_refused += 1,
            Ok(_) => return Err("forged signature was served".into()),
        }

        // Content tamper (signature covers content_hash).
        let mut bad_content = good.clone();
        bad_content.record.content_hash = id_of(b"something-else");
        let bad_content_bytes = serde_json::to_vec(&bad_content).map_err(|e| e.to_string())?;
        let bad_content_id = node.put(&bad_content_bytes)?;
        match serve_record(
            &verifier,
            &node.store.get(&bad_content_id).map_err(|e| e.to_string())?,
            now,
        ) {
            Err(_) => counts.records_refused += 1,
            Ok(_) => return Err("tampered record content was served".into()),
        }

        // Site mismatch: another key signs for this site id.
        let other = SiteIdentity::generate();
        let mut foreign = good.clone();
        foreign.signature_hex = other
            .sign_record("home", &page_id, now + 3600)
            .map_err(|e| e.to_string())?
            .signature_hex;
        let foreign_bytes = serde_json::to_vec(&foreign).map_err(|e| e.to_string())?;
        let foreign_id = node.put(&foreign_bytes)?;
        match serve_record(
            &verifier,
            &node.store.get(&foreign_id).map_err(|e| e.to_string())?,
            now,
        ) {
            Err(_) => counts.records_refused += 1,
            Ok(_) => return Err("foreign-signed record was served".into()),
        }

        // Bad record blobs are storable (content-addressed bytes) but every
        // serve attempt re-verifies and refuses them.
        for id in [bad_sig_id, bad_content_id, foreign_id] {
            let bytes = node.store.get(&id).map_err(|e| e.to_string())?;
            if serve_record(&verifier, &bytes, now).is_ok() {
                return Err("forged record blob served on re-read".into());
            }
        }
        if serve_record(
            &verifier,
            &node.store.get(&good_id).map_err(|e| e.to_string())?,
            now,
        )
        .is_err()
        {
            return Err("good record refused on re-read".into());
        }
    }

    Ok(counts)
}

// ---------------------------------------------------------------------------
// E5 — offline: serve while severed; durable outbox across restart
// ---------------------------------------------------------------------------

#[derive(Default, Clone, Debug)]
struct OfflineCounts {
    served_while_partitioned: usize,
    served_after_restart: usize,
    queued_ids: usize,
    queue_survived_restart: bool,
    queue_drained_after_heal: bool,
    converged: bool,
}

fn exp_offline(sb: &Sandbox) -> Result<OfflineCounts, String> {
    let mut counts = OfflineCounts::default();
    let dir_a = sb.sub("offline-a");
    let dir_b = sb.sub("offline-b");
    let a = Node::new("A", &dir_a);
    let b = Node::new("B", &dir_b);
    fill(&a, 40, &[600], 2_000_000)?;
    fill(&b, 40, &[700], 2_100_000)?;

    let journal = Journal::new(&dir_a);
    let mut wire = Wire::honest();
    wire.partition = true;

    // Local serving while partitioned (verifying read path).
    counts.served_while_partitioned = a.verify_all()?;
    if counts.served_while_partitioned != 40 {
        return Err("partitioned node lost local serving".into());
    }

    // Writes during the partition are queued to the durable outbox.
    let mut fresh = Vec::new();
    for i in 0..5u64 {
        fresh.push(a.put(&blob_bytes(3_000_000 + i, 700))?);
    }
    journal.append(&fresh)?;
    counts.queued_ids = journal.read()?.len();

    // Crash/restart: drop the node handle, reopen the same directory.
    drop(a);
    let a2 = Node::new("A-restarted", &dir_a);
    let queued = journal.read()?;
    if queued != fresh {
        return Err(format!(
            "outbox lost across restart: {} of {} ids",
            queued.len(),
            fresh.len()
        ));
    }
    counts.queue_survived_restart = true;

    counts.served_after_restart = a2.verify_all()?;
    if counts.served_after_restart != 45 {
        return Err("restarted partition node lost local content".into());
    }

    // Heal.
    wire.partition = false;
    converge(&a2, &b, &mut wire, Encoding::BinaryIds, 6)?;
    let ia = a2.inventory()?;
    let ib = b.inventory()?;
    counts.converged = ia == ib;
    if !counts.converged {
        return Err("offline heal did not converge".into());
    }
    // Peer acknowledged the outbox: every queued id is on both sides.
    if fresh.iter().all(|id| ib.contains(id)) {
        journal.clear()?;
    }
    counts.queue_drained_after_heal = journal.read()?.is_empty();
    if !counts.queue_drained_after_heal {
        return Err("outbox not drained after heal".into());
    }
    if a2.verify_all()? != 85 || b.verify_all()? != 85 {
        return Err("offline scenario did not preserve the union".into());
    }
    Ok(counts)
}

// ---------------------------------------------------------------------------
// E5b — quota pressure: convergence vs preservation
// ---------------------------------------------------------------------------

#[derive(Default, Clone, Debug)]
struct QuotaCounts {
    capacity_per_store: usize,
    before_union: usize,
    after_union: usize,
    sets_equal: bool,
    lost: usize,
}

fn exp_quota(sb: &Sandbox) -> Result<QuotaCounts, String> {
    let dir_a = sb.sub("quota-a");
    let dir_b = sb.sub("quota-b");
    let a = Node {
        label: "A",
        store: FsStore::new(&dir_a).with_quota(None, Some(100)),
    };
    let b = Node {
        label: "B",
        store: FsStore::new(&dir_b).with_quota(None, Some(100)),
    };
    fill(&a, 100, &[500], 20_000_000)?;
    fill(&b, 100, &[500], 21_000_000)?;
    let ia0 = a.inventory()?;
    let ib0 = b.inventory()?;
    let before_union: BTreeSet<String> = ia0.union(&ib0).cloned().collect();

    let mut wire = Wire::honest();
    converge(&a, &b, &mut wire, Encoding::BinaryIds, 6)?;
    let ia = a.inventory()?;
    let ib = b.inventory()?;
    let after_union: BTreeSet<String> = ia.union(&ib).cloned().collect();
    Ok(QuotaCounts {
        capacity_per_store: 100,
        before_union: before_union.len(),
        after_union: after_union.len(),
        sets_equal: ia == ib,
        lost: before_union.len().saturating_sub(after_union.len()),
    })
}

// ---------------------------------------------------------------------------
// E6 — scale: 10^3 / 10^4 full sync, incremental deltas, idle reconciliation
// ---------------------------------------------------------------------------

struct ScaleOutcome {
    rows: Vec<SyncRow>,
    incremental: Vec<SyncRow>,
    idle_inventory_bytes: u64,
    idle_ms: f64,
}

fn full_sync_case(
    sb: &Sandbox,
    tag: &str,
    n: usize,
    sizes: &[usize],
    profile: &str,
    enc: Encoding,
) -> Result<(SyncRow, Node, Node), String> {
    let dir_a = sb.sub(&format!("{tag}-a"));
    let dir_b = sb.sub(&format!("{tag}-b"));
    let a = Node::new("A", &dir_a);
    let b = Node::new("B", &dir_b);
    fill(&b, n, sizes, 4_000_000 + n as u64 * 131)?;
    let mut wire = Wire::honest();
    let before = wire.stats.clone();
    let t0 = Instant::now();
    let conv = converge(&a, &b, &mut wire, enc, 4)?;
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    if a.inventory()? != b.inventory()? {
        return Err(format!("{tag} did not converge"));
    }
    if a.verify_all()? != n {
        return Err(format!("{tag} lost blobs"));
    }
    let row = row_from(
        "full-sync",
        n,
        profile,
        enc,
        &before,
        &wire.stats,
        n as u64,
        conv.rounds,
        ms,
    );
    Ok((row, a, b))
}

fn exp_scale(sb: &Sandbox) -> Result<ScaleOutcome, String> {
    let mut rows = Vec::new();
    let mut incremental = Vec::new();

    for (n, size) in [(1000usize, 512usize), (1000, 1024), (1000, 4096)] {
        let (row, _, _) = full_sync_case(
            sb,
            &format!("scale-{n}-{size}"),
            n,
            &[size],
            &format!("{size}B"),
            Encoding::BinaryIds,
        )?;
        rows.push(row);
    }

    let (row_512, _, _) = full_sync_case(
        sb,
        "scale-10000-512",
        10_000,
        &[512],
        "512B",
        Encoding::BinaryIds,
    )?;
    rows.push(row_512);

    let (row_1k, a, b) = full_sync_case(
        sb,
        "scale-10000-1024",
        10_000,
        &[1024],
        "1024B",
        Encoding::BinaryIds,
    )?;
    rows.push(row_1k);

    let (row_hex, _, _) = full_sync_case(
        sb,
        "scale-10000-1024-hex",
        10_000,
        &[1024],
        "1024B",
        Encoding::HexLines,
    )?;
    rows.push(row_hex);

    let (row_pages, _, _) = full_sync_case(
        sb,
        "scale-10000-pages",
        10_000,
        &[548, 751, 1820],
        "pages 548/751/1820B",
        Encoding::BinaryIds,
    )?;
    rows.push(row_pages);

    // Incremental deltas on the converged 10^4/1KiB pair.
    for k in [1usize, 10, 100] {
        for i in 0..k {
            a.put(&blob_bytes(5_000_000 + (k * 1000 + i) as u64, 1024))?;
        }
        let mut wire = Wire::honest();
        let before = wire.stats.clone();
        let t0 = Instant::now();
        let conv = converge(&a, &b, &mut wire, Encoding::BinaryIds, 4)?;
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        if a.inventory()? != b.inventory()? {
            return Err(format!("incremental k={k} did not converge"));
        }
        incremental.push(row_from(
            &format!("incremental +{k}"),
            10_000 + k,
            "1024B",
            Encoding::BinaryIds,
            &before,
            &wire.stats,
            k as u64,
            conv.rounds,
            ms,
        ));
    }

    // Idle reconciliation: both sides equal, one full anti-entropy pass.
    let mut wire = Wire::honest();
    let before = wire.stats.clone();
    let t0 = Instant::now();
    one_round(&a, &b, &mut wire, Encoding::BinaryIds)?;
    let idle_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let idle_inventory_bytes = wire.stats.inventories - before.inventories;
    if wire.stats.payload != before.payload {
        return Err("idle pass moved payload".into());
    }

    Ok(ScaleOutcome {
        rows,
        incremental,
        idle_inventory_bytes,
        idle_ms,
    })
}

// ---------------------------------------------------------------------------
// E7 — record-level convergence (H2): is signed-record LWW expressible?
// ---------------------------------------------------------------------------

struct LwwEvidence {
    both_verify: bool,
    max_expiry_pick: String,
    arrival_a_then_b: String,
    arrival_b_then_a: String,
    order_independent: bool,
    equal_expiry_tie_broken: bool,
}

fn exp_record_lww() -> Result<LwwEvidence, String> {
    let now = 1_700_000_000u64;
    let author = SiteIdentity::generate();
    let verifier =
        SiteIdentity::from_public_bytes(&author.public_bytes()).map_err(|e| e.to_string())?;
    let content_a = id_of(b"page-a");
    let content_b = id_of(b"page-b");
    // Two writes to the same (site, path): `a` first with a long TTL,
    // `b` later with a shorter TTL. Nothing in ResourceRecord orders them.
    let rec_a = author
        .sign_record("home", &content_a, now + 3600)
        .map_err(|e| e.to_string())?;
    let rec_b = author
        .sign_record("home", &content_b, now + 600)
        .map_err(|e| e.to_string())?;
    let both_verify =
        verifier.verify_record(&rec_a, now).is_ok() && verifier.verify_record(&rec_b, now).is_ok();

    let records = [rec_a.clone(), rec_b.clone()];
    let by_expiry = records
        .iter()
        .max_by_key(|r| r.record.expires_at_unix)
        .map(|r| r.record.content_hash.clone())
        .unwrap_or_default();
    let arrival_a_then_b = records
        .last()
        .map(|r| r.record.content_hash.clone())
        .unwrap_or_default();
    let arrival_b_then_a = records
        .first()
        .map(|r| r.record.content_hash.clone())
        .unwrap_or_default();

    // Equal expiry, different content: expiry cannot break the tie.
    let same_1 = author
        .sign_record("about", &content_a, now + 900)
        .map_err(|e| e.to_string())?;
    let same_2 = author
        .sign_record("about", &content_b, now + 900)
        .map_err(|e| e.to_string())?;
    let tie_1 = [same_1.clone(), same_2.clone()]
        .iter()
        .max_by_key(|r| r.record.expires_at_unix)
        .map(|r| r.record.content_hash.clone())
        .unwrap_or_default();
    let tie_2 = [same_2, same_1]
        .iter()
        .max_by_key(|r| r.record.expires_at_unix)
        .map(|r| r.record.content_hash.clone())
        .unwrap_or_default();
    let equal_expiry_tie_broken = tie_1 == tie_2;

    let order_independent = arrival_a_then_b == arrival_b_then_a;
    Ok(LwwEvidence {
        both_verify,
        max_expiry_pick: by_expiry,
        arrival_a_then_b,
        arrival_b_then_a,
        order_independent,
        equal_expiry_tie_broken,
    })
}

// ---------------------------------------------------------------------------
// The report
// ---------------------------------------------------------------------------

fn pct(x: f64) -> String {
    format!("{:.2}%", x * 100.0)
}

#[test]
#[ignore = "M7 replication spike measurement harness; run explicitly with --ignored"]
fn m7_replication_spike_report() {
    let sb = Sandbox::new("report");
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    println!("\n================ M7 replication spike ================");
    println!(
        "host cores: {cores} | encoding bisect: {:?} | store: FsStore (NXPACK1)",
        Encoding::BinaryIds
    );
    println!("repo: nexus-web @ experiment/m7-replication-spike\n");

    // E1
    let cost = exp_cost_curve(&sb).expect("E1 cost curve");
    print_rows(
        "=== E1 — full sync from empty, N=1000, by payload size ===",
        &cost,
    );

    // E2
    let conc = exp_concurrent(&sb).expect("E2 concurrent writes");
    println!("\n=== E2 — concurrent writes, 25 trials, K=120/side, 25% shared ===");
    println!(
        "  all trials converged; median {:.1} ms, max {:.1} ms",
        conc.median_ms, conc.max_ms
    );
    // aggregate row: average of trial rows
    let sum_payload: u64 = conc.rows.iter().map(|r| r.payload).sum();
    let sum_inv: u64 = conc.rows.iter().map(|r| r.inventories).sum();
    let sum_ctl: u64 = conc.rows.iter().map(|r| r.control).sum();
    let sum_frm: u64 = conc.rows.iter().map(|r| r.framing).sum();
    let sum_blobs: u64 = conc.rows.iter().map(|r| r.blobs_moved).sum();
    println!(
        "  trials={} payload={}B inventory={}B control={}B framing={}B wire/blob={:.1}B ovh/pay={}",
        conc.trials,
        sum_payload,
        sum_inv,
        sum_ctl,
        sum_frm,
        (sum_payload + sum_inv + sum_ctl + sum_frm) as f64 / sum_blobs as f64,
        pct((sum_inv + sum_ctl) as f64 / sum_payload as f64),
    );

    // E3
    let part = exp_partition(&sb).expect("E3 partitions");
    print_rows(
        "=== E3 — partitions (drop / duplicate / reorder / tamper / sever) ===",
        &part,
    );

    // E4
    let adv = exp_adversarial(&sb).expect("E4 adversarial");
    println!("\n=== E4 — adversarial ===");
    println!(
        "  tampered-pack rejects: {} | bad-id rejects: {} | truncation rejects: {} | replay idempotent: {}",
        adv.tampered_pack_rejected, adv.bad_id_pack_rejected, adv.truncated_pack_rejected, adv.replay_idempotent
    );
    println!(
        "  lying-inventory rejects: {} | unsolicited blobs accepted: {} ({}B) | partial writes: {}",
        adv.lying_inventory_rejected,
        adv.unsolicited_blobs,
        adv.unsolicited_wire_bytes,
        adv.partial_writes
    );
    println!(
        "  records served (verified): {} | records refused: {} | unverified served: {}",
        adv.records_served, adv.records_refused, adv.unverified_served
    );

    // E5
    let offline = exp_offline(&sb).expect("E5 offline");
    println!("\n=== E5 — offline / restart ===");
    println!(
        "  served while partitioned: {} blobs | served after restart: {} | queued: {}",
        offline.served_while_partitioned, offline.served_after_restart, offline.queued_ids
    );
    println!(
        "  queue survived restart: {} | queue drained after heal: {} | converged: {}",
        offline.queue_survived_restart, offline.queue_drained_after_heal, offline.converged
    );

    // E5b
    let quota = exp_quota(&sb).expect("E5b quota");
    println!("\n=== E5b — quota pressure (2 x 100 slots, disjoint 100-blob sets) ===");
    println!(
        "  per-store capacity {} | converged to identical sets: {} | union before {} -> after {} (lost {})",
        quota.capacity_per_store, quota.sets_equal, quota.before_union, quota.after_union, quota.lost
    );

    // E6
    let scale = exp_scale(&sb).expect("E6 scale");
    print_rows(
        "=== E6 — scale (full sync + incremental deltas + idle) ===",
        &scale.rows,
    );
    print_rows(
        "--- incremental deltas after a converged 10^4 / 1KiB pair ---",
        &scale.incremental,
    );
    println!(
        "  idle reconciliation at N≈10^4 costs {} inventory bytes, {:.1} ms per pass (payload moved: 0)",
        scale.idle_inventory_bytes, scale.idle_ms
    );

    // E7
    let lww = exp_record_lww().expect("E7 record LWW");
    println!("\n=== E7 — record-level last-writer-wins (H2) ===");
    println!(
        "  both records verify: {} | max-expiry pick: {} | arrival-order pick depends on order: {}",
        lww.both_verify,
        &lww.max_expiry_pick[..15],
        !lww.order_independent
    );
    println!(
        "  arrival(a,b) served {:.15}… | arrival(b,a) served {:.15}…",
        lww.arrival_a_then_b, lww.arrival_b_then_a
    );
    println!(
        "  equal-expiry tie deterministic: {} | content blobs converge, records do not without a version",
        lww.equal_expiry_tie_broken
    );

    // ---------------- gate evaluation ----------------
    let mut failures: Vec<String> = Vec::new();

    // G1: convergence across all measured trials, zero partial writes.
    // (Each partition case asserts its own convergence and zero partial
    // writes inside `exp_partition`; adversarial writes are counted here.)
    let g1 = conc.trials == 25 && adv.partial_writes == 0;
    if !g1 {
        failures.push("G1: convergence or partial-write invariant failed".into());
    }

    // G2: no tampered/lying/replayed input produced an unverifiable serve.
    let g2 = adv.tampered_pack_rejected == 1
        && adv.bad_id_pack_rejected == 1
        && adv.truncated_pack_rejected == 1
        && adv.replay_idempotent == 1
        && adv.lying_inventory_rejected >= 1
        && adv.unverified_served == 0
        && adv.records_served == 1
        && adv.records_refused >= 3;
    if !g2 {
        failures.push("G2: adversarial integrity invariant failed".into());
    }

    // G3: reconciliation traffic ≤10% of payload at 10^4 blobs, per ADR proposal.
    let row_10k_1k = scale
        .rows
        .iter()
        .find(|r| r.n == 10_000 && r.profile == "1024B" && r.enc == Encoding::BinaryIds)
        .expect("10k/1KiB row");
    let row_10k_512 = scale
        .rows
        .iter()
        .find(|r| r.n == 10_000 && r.profile == "512B")
        .expect("10k/512B row");
    let row_10k_hex = scale
        .rows
        .iter()
        .find(|r| r.n == 10_000 && r.profile == "1024B" && r.enc == Encoding::HexLines)
        .expect("10k/1KiB hex row");
    let row_demo = scale
        .rows
        .iter()
        .find(|r| r.profile.starts_with("pages"))
        .expect("demo profile row");
    let worst_incremental = scale
        .incremental
        .iter()
        .map(|r| r.control_ratio())
        .fold(0.0f64, f64::max);
    let g3 = row_10k_1k.control_ratio() <= 0.10
        && row_10k_512.control_ratio() <= 0.10
        && row_10k_hex.control_ratio() <= 0.10
        && row_demo.control_ratio() <= 0.10
        && worst_incremental <= 0.10;
    if !g3 {
        failures.push("G3: reconciliation overhead exceeded 10% of payload".into());
    }

    // G4: offline serving + durable outbox.
    let g4 = offline.served_while_partitioned == 40
        && offline.queue_survived_restart
        && offline.queue_drained_after_heal
        && offline.converged;
    if !g4 {
        failures.push("G4: offline/outbox invariant failed".into());
    }

    // G5: no new trust assumption beyond pack verification + signed records.
    // Named: unauthenticated peers can push verifiable blobs (bandwidth/disk
    // amplification, bounded by quota) and can lie/withhold (liveness only).
    // Nothing bypasses hash-on-import or signature-verify-on-serve.
    let g5 = adv.unverified_served == 0 && adv.partial_writes == 0;
    if !g5 {
        failures.push("G5: unverified insertion path found".into());
    }

    println!("\n================ gate verdicts ================");
    println!(
        "G1 convergence: {} — 25/25 concurrent trials converged, 0 partial writes ({} partition cases)",
        if g1 { "PASS" } else { "NO-GO" },
        part.len()
    );
    println!(
        "G2 integrity:   {} — tamper/bad-id/truncation/replay/lying-inventory all rejected; forged records refused",
        if g2 { "PASS" } else { "NO-GO" }
    );
    println!(
        "G3 overhead:    {} — full@1KiB {} | full@512B {} | full@1KiB-hex {} | demo-pages {} | worst incremental {}",
        if g3 { "PASS" } else { "NO-GO" },
        pct(row_10k_1k.control_ratio()),
        pct(row_10k_512.control_ratio()),
        pct(row_10k_hex.control_ratio()),
        pct(row_demo.control_ratio()),
        pct(worst_incremental),
    );
    println!(
        "G4 offline:     {} — served 40/40 while severed, outbox fsynced across restart, drained on heal",
        if g4 { "PASS" } else { "NO-GO" }
    );
    println!(
        "G5 no-new-trust: {} — named: unauthenticated peers can amplify (quota-bounded); no verification bypass",
        if g5 { "PASS" } else { "NO-GO" }
    );
    println!(
        "\nOVERALL: {}",
        if failures.is_empty() { "GO" } else { "NO-GO" }
    );
    if !failures.is_empty() {
        for f in &failures {
            println!("  - {f}");
        }
    }
    println!("===============================================\n");

    // Hard invariants: the spike rig itself must not lie.
    assert!(g1, "G1 invariant failed: {failures:?}");
    assert!(g2, "G2 invariant failed: {failures:?}");
    assert!(g4, "G4 invariant failed: {failures:?}");
    assert!(g5, "G5 invariant failed: {failures:?}");
    assert!(
        lww.both_verify,
        "record signatures should verify before the LWW experiment"
    );
}
