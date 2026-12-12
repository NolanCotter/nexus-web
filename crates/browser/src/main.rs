use nexus_browser::{navigate_cached, navigate_cached_verified, CacheStatus, OfflineCache};
use nexus_resolver::{LocalResolver, Route};

fn usage() -> &'static str {
    "usage: nexus-browser [--server HOST:PORT] [--site NAME] [--path PATH] [--pin SITE_ID] [--enable-apps | --isolate-apps]\n\
     --enable-apps   opt in to the safe WebVM interpreter (storage+notify only; off by default)\n\
     --isolate-apps  same policy, but apps execute in a separate OS process under a watchdog"
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    // Hidden mode: this binary doubling as the isolated webvm worker.
    if argv.first().is_some_and(|a| a == "--webvm-worker") {
        nexus_webvm::process::worker_stdio();
        return;
    }
    let mut server = "127.0.0.1:7843".to_string();
    let mut site = "example".to_string();
    let mut path = "home".to_string();
    let mut pin: Option<String> = None;
    let mut enable_apps = false;
    let mut isolate_apps = false;

    let mut args = argv.into_iter().peekable();
    while let Some(a) = args.next() {
        match a.as_str() {
            "--server" => {
                server = args.next().unwrap_or_else(|| {
                    eprintln!("{}", usage());
                    std::process::exit(2);
                })
            }
            "--site" => {
                site = args.next().unwrap_or_else(|| {
                    eprintln!("{}", usage());
                    std::process::exit(2);
                })
            }
            "--path" => {
                path = args.next().unwrap_or_else(|| {
                    eprintln!("{}", usage());
                    std::process::exit(2);
                })
            }
            "--pin" => {
                pin = Some(args.next().unwrap_or_else(|| {
                    eprintln!("{}", usage());
                    std::process::exit(2);
                }))
            }
            "--enable-apps" => enable_apps = true,
            "--isolate-apps" => isolate_apps = true,
            "--help" | "-h" => {
                println!("{}", usage());
                return;
            }
            other => {
                eprintln!("unknown arg: {other}\n{}", usage());
                std::process::exit(2);
            }
        }
    }

    // M1: petname resolver with a single static entry pointing at --server.
    // Distributed resolution plugs in behind the same Resolver trait later.
    let mut resolver = LocalResolver::new();
    if let Err(e) = resolver.insert(
        &site,
        Route {
            endpoints: vec![server.clone()],
            pinned_site_id: pin.clone(),
        },
    ) {
        eprintln!("bad site name '{site}': {e}");
        std::process::exit(2);
    }

    // Pinned fetches verify against the record chain and fall back to the
    // verified cache offline; unpinned fetches use the plain cache path.
    // (The two paths share one index: an unverified `put` supersedes a
    // verified entry, so a pin can never be satisfied by unpinned bytes.)
    let cache = OfflineCache::open_default();
    let result = if pin.is_some() {
        navigate_cached_verified(&resolver, &cache, &site, &path)
    } else {
        navigate_cached(&resolver, &cache, &site, &path)
    };
    match result {
        Ok((page, status)) => {
            match status {
                CacheStatus::Fresh => {}
                CacheStatus::Stale => println!("[STALE (offline)] served from local cache"),
                CacheStatus::StaleVerified => {
                    println!("[STALE VERIFIED (offline)] served from local cache")
                }
            }
            if enable_apps || isolate_apps {
                // Opt-in only: apps run under the local-apps policy
                // (storage+notify) — in a child process when isolated.
                let mut backend: Box<dyn nexus_webvm::AppRunner> = if isolate_apps {
                    match nexus_webvm::process::WorkerSpec::current_exe_worker() {
                        Ok(spec) => Box::new(nexus_webvm::process::ProcessBackend::local(spec)),
                        Err(e) => {
                            eprintln!("isolated worker unavailable: {e}");
                            std::process::exit(2);
                        }
                    }
                } else {
                    Box::new(nexus_webvm::InterpreterBackend::new(
                        nexus_webvm::Policy::local_apps(),
                        nexus_webvm::Limits::default(),
                    ))
                };
                let outcomes = backend.run_page(&page);
                let outputs: Vec<String> = outcomes.iter().map(|o| o.output_or_error()).collect();
                print!(
                    "{}",
                    nexus_renderer::render_text_with_app_outputs(&page, &outputs)
                );
                for msg in backend.take_notifications() {
                    println!("[notify] {msg}");
                }
            } else {
                print!("{}", nexus_renderer::render_text(&page));
            }
        }
        Err(e) => {
            eprintln!("fetch {site}/{path} from {server}: {e}");
            std::process::exit(1);
        }
    }
}
