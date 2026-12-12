//! ADR 0001 §7 item 4 checklist coverage for `ProcessBackend`:
//! site code runs in a separate OS process; killing/crashing/hanging the
//! worker never takes the browser with it; the worker still enforces the
//! interpreter's memory/string/storage caps; per-page isolation means
//! grants and storage cannot leak across pages.

use std::io::Cursor;
use std::time::Duration;

use nexus_content::{Capability, Component, Metadata, Page};
use nexus_webvm::process::{run_worker, ProcessBackend, WorkerSpec, MAX_WIRE_BYTES};
use nexus_webvm::VmError;
use serde_json::json;

const WORKER: &str = env!("CARGO_BIN_EXE_nexus-webvm-worker");

fn page_with(components: Vec<Component>, capabilities: Vec<Capability>) -> Page {
    Page {
        metadata: Metadata {
            schema: 1,
            site: "example".into(),
            path: "home".into(),
            title: "T".into(),
            revision: 1,
        },
        components,
        capabilities,
    }
}

fn app(app_id: &str, props: serde_json::Value) -> Component {
    Component::App {
        app_id: app_id.into(),
        props,
    }
}

fn real_worker() -> ProcessBackend {
    ProcessBackend::local(WorkerSpec {
        program: WORKER.into(),
        args: Vec::new(),
    })
}

#[test]
fn isolated_page_executes_apps_and_surfaces_notify() {
    let mut backend = real_worker();
    let page = page_with(
        vec![
            app("expr", json!({"expr": "1 + 2"})),
            app("expr", json!({"expr": "notify(\"hello from child\")"})),
        ],
        vec![Capability::Notify],
    );
    let out = backend.run_page(&page);
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].result.as_deref(), Ok("3"));
    assert_eq!(out[1].result.as_deref(), Ok("hello from child"));
    assert_eq!(
        backend.take_notifications(),
        vec!["hello from child".to_string()]
    );
    assert!(backend.take_notifications().is_empty());
}

#[test]
fn grants_die_with_the_worker_process() {
    // Page 1: notify works because the page declared it. Page 2 asks for
    // the same effect without declaring it — the broker denies it in the
    // parent and no worker state can carry the grant over anyway.
    let mut backend = real_worker();
    let p1 = page_with(
        vec![app("expr", json!({"expr": "notify(\"a\")"}))],
        vec![Capability::Notify],
    );
    assert!(backend.run_page(&p1)[0].result.is_ok());
    let p2 = page_with(
        vec![app("expr", json!({"expr": "notify(\"b\")"}))],
        vec![], // no capabilities declared
    );
    assert!(matches!(
        backend.run_page(&p2)[0].result,
        Err(VmError::Denied(_))
    ));
}

#[test]
fn per_page_storage_isolation_no_cross_page_leak() {
    // Two run_page calls spawn two different worker processes: storage
    // written by page A's worker cannot exist in page B's.
    let mut backend = real_worker();
    let writer = page_with(
        vec![app("counter", json!({"start": 0, "step": 7, "times": 1}))],
        vec![Capability::Storage { max_kb: 4 }],
    );
    // Output is the stepped list "0"; the app stores final value 7.
    assert_eq!(backend.run_page(&writer)[0].result.as_deref(), Ok("0"));
    let reader = page_with(
        vec![app("expr", json!({"expr": "store_get(\"counter\")"}))],
        vec![Capability::Storage { max_kb: 4 }],
    );
    assert_eq!(backend.run_page(&reader)[0].result.as_deref(), Ok("null"));
}

#[test]
fn worker_enforces_string_and_storage_caps() {
    let mut backend = real_worker();
    // String literal over the 1 KiB cap is denied inside the worker.
    let big = "x".repeat(2048);
    let page = page_with(
        vec![app("expr", json!({"expr": format!("notify(\"{big}\")")}))],
        vec![Capability::Notify],
    );
    assert!(matches!(
        backend.run_page(&page)[0].result,
        Err(VmError::Denied(_)) | Err(VmError::Exhausted(_))
    ));
    // Zero-quota storage page: any write exceeds the cap at write time.
    let writer = page_with(
        vec![app("expr", json!({"expr": "store_put(\"k\", 1)"}))],
        vec![Capability::Storage { max_kb: 0 }],
    );
    assert!(matches!(
        backend.run_page(&writer)[0].result,
        Err(VmError::Exhausted(_))
    ));
}

#[test]
fn infinite_loop_watchdog_kills_worker_parent_survives() {
    // A worker that never answers stands in for a wedged app engine:
    // the watchdog fires, the outcome is a bounded error, and the backend
    // itself stays usable afterwards.
    let mut backend = ProcessBackend::local(WorkerSpec {
        program: "sleep".into(),
        args: vec!["30".into()],
    })
    .with_deadlines(Duration::from_millis(300), Duration::from_secs(10));
    let page = page_with(
        vec![
            app("expr", json!({"expr": "1 + 1"})),
            app("expr", json!({"expr": "2 + 2"})),
        ],
        vec![],
    );
    let started = std::time::Instant::now();
    let out = backend.run_page(&page);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "watchdog did not fire"
    );
    assert_eq!(out.len(), 2);
    for o in &out {
        assert!(matches!(o.result, Err(VmError::Exhausted(_))));
    }
    // Parent alive: a healthy worker still runs afterwards.
    let mut backend = real_worker();
    let page = page_with(vec![app("expr", json!({"expr": "1 + 1"}))], vec![]);
    assert_eq!(backend.run_page(&page)[0].result.as_deref(), Ok("2"));
}

#[test]
fn crashed_or_missing_worker_is_data_not_death() {
    // Worker exits instantly without speaking the protocol.
    let mut backend = ProcessBackend::local(WorkerSpec {
        program: "false".into(),
        args: Vec::new(),
    });
    let page = page_with(
        vec![
            app("expr", json!({"expr": "1"})),
            app("expr", json!({"expr": "2"})),
        ],
        vec![],
    );
    let out = backend.run_page(&page);
    assert_eq!(out.len(), 2);
    assert!(out.iter().all(|o| o.result.is_err()));

    // Worker program that cannot even be spawned.
    let mut backend = ProcessBackend::local(WorkerSpec {
        program: "nexus-webvm-no-such-binary".into(),
        args: Vec::new(),
    });
    let out = backend.run_page(&page);
    assert_eq!(out.len(), 2);
    assert!(out.iter().all(|o| matches!(
        o.result,
        Err(VmError::NotImplemented(_)) | Err(VmError::Exhausted(_))
    )));
}

#[test]
fn worker_ceiling_rejects_grants_beyond_local_policy() {
    // Drive the worker directly: even if a request claims camera/network
    // grants, the worker's compiled-in ceiling strips them — and no host
    // call exists for them anyway. notify still needs its real grant.
    let mut input = Vec::new();
    for grants in [
        vec!["camera".to_string(), "network".to_string()],
        vec!["notify".to_string()],
    ] {
        let req = serde_json::json!({
            "app_id": "expr",
            "props": {"expr": "notify(\"n\")"},
            "grants": grants,
            "storage_quota_bytes": null,
        });
        input.extend_from_slice(serde_json::to_string(&req).unwrap().as_bytes());
        input.push(b'\n');
    }
    let mut output = Vec::new();
    run_worker(Cursor::new(input), &mut output).unwrap();
    let text = String::from_utf8(output).unwrap();
    let mut lines = text.lines();
    let denied: serde_json::Value = serde_json::from_str(lines.next().unwrap()).unwrap();
    assert!(denied["result"]["Err"]["Denied"].is_string(), "{denied}");
    let allowed: serde_json::Value = serde_json::from_str(lines.next().unwrap()).unwrap();
    assert_eq!(allowed["result"]["Ok"], "n");
}

#[test]
fn worker_refuses_over_cap_lines() {
    let mut input = vec![b'x'; MAX_WIRE_BYTES + 10];
    input.push(b'\n');
    let mut output = Vec::new();
    run_worker(Cursor::new(input), &mut output).unwrap();
    assert!(output.is_empty(), "worker must exit on over-cap line");
}

#[test]
fn page_without_apps_never_spawns_a_worker() {
    // A spec that would fail to spawn proves no child was created.
    let mut backend = ProcessBackend::local(WorkerSpec {
        program: "nexus-webvm-no-such-binary".into(),
        args: Vec::new(),
    });
    let page = page_with(vec![], vec![]);
    assert!(backend.run_page(&page).is_empty());
}
