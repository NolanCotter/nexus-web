//! Process isolation for app execution (ADR 0001 §7 item 4, milestone M6).
//!
//! [`ProcessBackend`] runs page apps in a *separate OS process* speaking a
//! length-capped JSON line protocol over the child's stdin/stdout. The
//! worker is the same safe interpreter ([`InterpreterBackend`] under
//! `Policy::local_apps()`), so memory/step/string/storage bounds are still
//! enforced inside the child; on top of that the parent applies a
//! wall-clock watchdog — a hung, crashed, or protocol-violating worker is
//! killed and its remaining apps reported as `Exhausted`, never as
//! browser failures. There are no network/file host functions for the
//! worker to reach in the first place.
//!
//! One worker is spawned **per page run** and dies with it, which makes
//! "grants die with the page" literal: app storage and notifications live
//! only inside that child. Cross-page app state therefore cannot leak —
//! at the cost of losing the in-process backend's session storage, which
//! is the deliberate v0 trade for isolation.
//!
//! The workspace forbids `unsafe`, so no `setrlimit`/seccomp is applied
//! here; the memory bound is the interpreter's [`Limits`] inside the
//! worker plus the parent's kill-on-deadline. If a WASM engine backend
//! lands later it should be hosted inside this worker so the isolation
//! boundary stays identical.

use std::ffi::OsString;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use nexus_content::{Capability, Page};
use serde::{Deserialize, Serialize};

use crate::{
    collect_apps, trim_audit, AppOutcome, Broker, InterpreterBackend, Limits, Policy, VmError,
};

/// Max bytes of one wire line in either direction. Larger than the
/// biggest legal request (bounded props + grants + quota) and the
/// biggest legal response (bounded output + notifications), so a line
/// that exceeds it is by definition hostile or corrupt.
pub const MAX_WIRE_BYTES: usize = 512 * 1024;

/// Capability kinds the worker may ever be granted, independent of what
/// a request asks for. Matches [`Policy::local_apps`]: storage and
/// notify only — network/audio/sensors are structurally impossible here.
fn worker_allowed_kinds() -> Vec<String> {
    Policy::local_apps().allow
}

/// One app execution request, parent → worker.
#[derive(Debug, Serialize, Deserialize)]
struct WorkerRequest {
    app_id: String,
    props: serde_json::Value,
    /// Capability kinds the parent's broker granted for this page
    /// (intersected with the worker's own ceiling before running).
    grants: Vec<String>,
    /// Smallest storage quota the page declared, if any.
    storage_quota_bytes: Option<u64>,
}

/// One app execution response, worker → parent.
#[derive(Debug, Serialize, Deserialize)]
struct WorkerResponse {
    result: Result<String, VmError>,
    /// `notify` effects recorded since the previous response.
    notifications: Vec<String>,
}

/// How to spawn the worker process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerSpec {
    /// Program path or name resolvable by `execvp`.
    pub program: OsString,
    /// Arguments that switch the program into worker mode.
    pub args: Vec<OsString>,
}

impl WorkerSpec {
    /// `current_exe() --webvm-worker`: the invoking binary doubles as the
    /// worker. Works anywhere the current exe can re-exec itself — no
    /// sibling-binary discovery needed.
    pub fn current_exe_worker() -> io::Result<Self> {
        Ok(Self {
            program: std::env::current_exe()?.into_os_string(),
            args: vec![OsString::from("--webvm-worker")],
        })
    }

    /// A binary named `name` located next to the current executable.
    pub fn adjacent_binary(name: &str) -> io::Result<Self> {
        let dir = std::env::current_exe()?
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no exe dir"))?
            .to_path_buf();
        Ok(Self {
            program: dir.join(name).into_os_string(),
            args: Vec::new(),
        })
    }
}

/// App executor that runs every app inside a spawned child process.
///
/// The backend itself is cheap: no child exists between page runs.
#[derive(Debug)]
pub struct ProcessBackend {
    spec: WorkerSpec,
    policy: Policy,
    limits: Limits,
    /// Wall-clock budget for a single app request/response.
    request_deadline: Duration,
    /// Wall-clock budget for an entire page's app batch.
    page_deadline: Duration,
    notifications: Vec<String>,
    notifications_bytes: usize,
    audit: Vec<String>,
}

impl ProcessBackend {
    /// Backend spawning `spec` with `policy` (broker side) and `limits`
    /// (clamped; `max_apps_per_page` is enforced parent-side like the
    /// in-process backend).
    pub fn new(spec: WorkerSpec, policy: Policy, limits: Limits) -> Self {
        Self {
            spec,
            policy,
            limits: limits.clamped(),
            request_deadline: Duration::from_secs(2),
            page_deadline: Duration::from_secs(15),
            notifications: Vec::new(),
            notifications_bytes: 0,
            audit: Vec::new(),
        }
    }

    /// The stock local policy (`storage` + `notify`) and default limits.
    pub fn local(spec: WorkerSpec) -> Self {
        Self::new(spec, Policy::local_apps(), Limits::default())
    }

    /// Override the watchdog deadlines (per-request and per-page).
    pub fn with_deadlines(mut self, request: Duration, page: Duration) -> Self {
        self.request_deadline = request;
        self.page_deadline = page;
        self
    }

    /// Notifications recorded by worker `notify` effects, in order.
    pub fn notifications(&self) -> &[String] {
        &self.notifications
    }

    /// Drain recorded notifications (mirrors [`InterpreterBackend`]).
    pub fn take_notifications(&mut self) -> Vec<String> {
        self.notifications_bytes = 0;
        std::mem::take(&mut self.notifications)
    }

    /// Broker audit entries accumulated across page runs.
    pub fn audit_log(&self) -> &[String] {
        &self.audit
    }

    fn push_notification(&mut self, msg: String) {
        if self.notifications.len() >= self.limits.max_notifications {
            return;
        }
        let total = self.notifications_bytes.saturating_add(msg.len());
        if total > crate::HARD_MAX_NOTIFICATION_BYTES {
            return;
        }
        self.notifications_bytes = total;
        self.notifications.push(msg);
    }

    /// Spawn the worker. On failure there is no process — the error is
    /// data for the caller, never a panic.
    fn spawn_worker(&self) -> Result<Child, VmError> {
        Command::new(&self.spec.program)
            .args(&self.spec.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| {
                VmError::NotImplemented(format!(
                    "webvm worker {:?} not spawnable: {e}",
                    self.spec.program
                ))
            })
    }

    /// Run a batch of app requests through one worker, stopping at the
    /// first watchdog violation. `results` is appended to; callers pass
    /// the granted kinds the page's broker check produced.
    fn drive_worker(
        &mut self,
        child: &mut Child,
        requests: &[WorkerRequest],
        remaining: Duration,
        results: &mut Vec<Result<String, VmError>>,
    ) -> Result<(), VmError> {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| VmError::Exhausted("webvm worker stdin unavailable".into()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| VmError::Exhausted("webvm worker stdout unavailable".into()))?;

        // A reader thread owns stdout for the life of this batch; the
        // main thread applies the watchdog via recv_timeout so a blocked
        // worker can never hang the browser.
        let (tx, rx) = mpsc::channel::<io::Result<String>>();
        thread::spawn(move || {
            let mut lines = BufReader::new(stdout);
            loop {
                let mut line = String::new();
                let read = {
                    // Bounded read: refuse lines over the wire cap.
                    let mut limited = lines.by_ref().take(MAX_WIRE_BYTES as u64 + 2);
                    limited.read_line(&mut line)
                };
                let done = match &read {
                    Ok(0) => true,
                    Ok(_) => line.len() > MAX_WIRE_BYTES,
                    Err(_) => true,
                };
                let _ = tx.send(read.map(|_| line));
                if done {
                    break;
                }
            }
        });

        let started = Instant::now();
        for req in requests {
            let spent = started.elapsed();
            if spent >= remaining {
                // Kill below; the caller maps the rest to Exhausted.
                return Err(VmError::Exhausted("webvm page deadline exceeded".into()));
            }
            let budget = remaining.saturating_sub(spent).min(self.request_deadline);

            let line = serde_json::to_string(req)
                .map_err(|e| VmError::BadProgram(format!("request not serializable: {e}")))?;
            if line.len() > MAX_WIRE_BYTES {
                results.push(Err(VmError::Exhausted("app request over wire cap".into())));
                continue;
            }
            if writeln!(stdin, "{line}").is_err() {
                return Err(VmError::Exhausted("webvm worker died".into()));
            }
            let _ = stdin.flush();

            match rx.recv_timeout(budget) {
                Ok(Ok(resp_line)) => match serde_json::from_str::<WorkerResponse>(&resp_line) {
                    Ok(resp) => {
                        for n in resp.notifications {
                            self.push_notification(n);
                        }
                        results.push(resp.result);
                    }
                    Err(_) => {
                        results.push(Err(VmError::Exhausted("webvm worker spoke garbage".into())));
                    }
                },
                Ok(Err(_)) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(VmError::Exhausted("webvm worker died".into()));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    return Err(VmError::Exhausted("webvm worker killed by watchdog".into()));
                }
            }
        }
        Ok(())
    }

    /// Execute every app on `page` inside one fresh worker process.
    /// Semantics mirror [`InterpreterBackend::run_page`]: the page's
    /// declared capabilities are broker-checked first (one denial fails
    /// the whole page's apps), extra apps get `Exhausted`, and grants do
    /// not survive the call — here they do not survive the *process*.
    pub fn run_page(&mut self, page: &Page) -> Vec<AppOutcome> {
        let apps = collect_apps(page);
        if apps.is_empty() {
            return Vec::new();
        }
        let page_quota = page
            .capabilities
            .iter()
            .filter_map(|c| match c {
                Capability::Storage { max_kb } => Some((*max_kb as usize).saturating_mul(1024)),
                _ => None,
            })
            .min();
        let mut broker = Broker::new(self.policy.clone());
        let grants = match broker.check_all(&page.capabilities) {
            Ok(grants) => grants,
            Err(e) => {
                self.audit.extend(broker.audit_log().iter().cloned());
                trim_audit(&mut self.audit);
                return apps
                    .into_iter()
                    .map(|(app_id, _)| AppOutcome {
                        app_id,
                        result: Err(e.clone()),
                    })
                    .collect();
            }
        };
        self.audit.extend(broker.audit_log().iter().cloned());
        trim_audit(&mut self.audit);
        let granted_kinds: Vec<String> = grants.iter().map(|g| g.capability.clone()).collect();

        let cap = self.limits.max_apps_per_page;
        let requests: Vec<WorkerRequest> = apps
            .iter()
            .take(cap)
            .map(|(app_id, props)| WorkerRequest {
                app_id: app_id.clone(),
                props: props.clone(),
                grants: granted_kinds.clone(),
                storage_quota_bytes: page_quota.map(|q| q as u64),
            })
            .collect();

        let mut results: Vec<Result<String, VmError>> = Vec::with_capacity(apps.len());
        let mut batch_err: Option<VmError> = None;
        let mut child_result = self.spawn_worker();
        if let Ok(child) = &mut child_result {
            if let Err(e) = self.drive_worker(child, &requests, self.page_deadline, &mut results) {
                batch_err = Some(e);
                let _ = child.kill();
            }
            let _ = child.wait();
        }
        if let Err(e) = child_result {
            batch_err = Some(e);
        }

        // Apps with no produced result (watchdog/crash mid-batch) get the
        // batch's own error — never an earlier per-app error.
        let shortfall = apps.len().saturating_sub(results.len());
        if shortfall > 0 {
            let cause =
                batch_err.unwrap_or_else(|| VmError::Exhausted("webvm worker stopped".into()));
            results.extend(std::iter::repeat_n(Err(cause), shortfall));
        }

        apps.into_iter()
            .zip(results)
            .map(|((app_id, _), result)| AppOutcome { app_id, result })
            .collect()
    }
}

impl crate::AppRunner for ProcessBackend {
    fn run_page(&mut self, page: &Page) -> Vec<AppOutcome> {
        ProcessBackend::run_page(self, page)
    }
    fn take_notifications(&mut self) -> Vec<String> {
        ProcessBackend::take_notifications(self)
    }
}

impl crate::Backend for ProcessBackend {
    /// Single app with no grants (pure apps only) — same contract as
    /// [`InterpreterBackend`]'s `Backend::run`.
    fn run(&mut self, app_id: &str, props: &serde_json::Value) -> Result<String, VmError> {
        let requests = [WorkerRequest {
            app_id: app_id.to_string(),
            props: props.clone(),
            grants: Vec::new(),
            storage_quota_bytes: None,
        }];
        let mut child = self.spawn_worker()?;
        let mut results = Vec::with_capacity(1);
        let batch = self.drive_worker(&mut child, &requests, self.request_deadline, &mut results);
        if batch.is_err() {
            let _ = child.kill();
        }
        let _ = child.wait();
        match results.into_iter().next() {
            Some(r) => r,
            None => Err(batch.unwrap_err()),
        }
    }
}

// ---------------------------------------------------------------------------
// Worker side (the child process)
// ---------------------------------------------------------------------------

/// Apply one request against the worker's interpreter backend. Grants in
/// the request are intersected with the worker's compiled-in ceiling so
/// a corrupt request can never widen the sandbox.
fn serve_request(backend: &mut InterpreterBackend, req: &WorkerRequest) -> WorkerResponse {
    let ceiling = worker_allowed_kinds();
    let grants: Vec<String> = req
        .grants
        .iter()
        .filter(|g| ceiling.iter().any(|c| c == *g))
        .cloned()
        .collect();
    let quota = req.storage_quota_bytes.map(|q| q as usize);
    let result = backend.run_app_scoped(&req.app_id, &req.props, &grants, quota);
    WorkerResponse {
        result,
        notifications: backend.take_notifications(),
    }
}

/// The worker loop: read one length-capped JSON request line, answer
/// with one JSON response line, repeat until stdin closes. A line over
/// the wire cap, or output the parent can no longer read, ends the
/// process cleanly rather than hanging a watchdog parent.
pub fn run_worker<R: BufRead, W: Write>(mut input: R, mut output: W) -> io::Result<()> {
    let mut backend = InterpreterBackend::new(Policy::local_apps(), Limits::default());
    loop {
        let mut line = String::new();
        let read = {
            let mut limited = input.by_ref().take(MAX_WIRE_BYTES as u64 + 2);
            limited.read_line(&mut line)
        }?;
        if read == 0 {
            return Ok(()); // EOF: page run finished
        }
        if line.len() > MAX_WIRE_BYTES {
            return Ok(()); // over-cap line: refuse and exit
        }
        let resp = match serde_json::from_str::<WorkerRequest>(&line) {
            Ok(req) => serve_request(&mut backend, &req),
            Err(e) => WorkerResponse {
                result: Err(VmError::BadProgram(format!("bad request: {e}"))),
                notifications: Vec::new(),
            },
        };
        let out = serde_json::to_string(&resp)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        writeln!(output, "{out}")?;
        output.flush()?;
    }
}

/// Worker entry point over real stdio; used by `--webvm-worker` modes
/// and the `nexus-webvm-worker` binary.
pub fn worker_stdio() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let input = stdin.lock();
    let output = stdout.lock();
    // Any protocol error ends the worker; the parent maps a dead worker
    // to Exhausted outcomes, so exiting is always the safe move.
    let _ = run_worker(input, output);
}
