//! Standalone webvm worker: serves app-execution requests on stdin,
//! answers on stdout. Spawned by `nexus_webvm::process::ProcessBackend`;
//! never invoked by hand.

fn main() {
    nexus_webvm::process::worker_stdio();
}
