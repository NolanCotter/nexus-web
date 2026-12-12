//! Unified `nexus` CLI browser (Milestone F).
//!
//! `nexus browse <site[/path]> [--server HOST:PORT]` renders a page via
//! nexus-renderer, then drops into an interactive session with back/forward
//! navigation, reload, and history. The wire protocol (NXP/0.1) is unchanged;
//! this binary shares the resolve->fetch path of `nexus-browser`.

use nexus_browser::ClientSession;
use std::io::{self, BufRead, Write};

const DEFAULT_SERVER: &str = "127.0.0.1:7843";

fn usage() -> &'static str {
    "usage:\n\
      nexus browse <site[/path]> [--server HOST:PORT] [--pin SITE_ID] [--enable-apps | --isolate-apps]\n\
      (--enable-apps opts in to the safe WebVM interpreter: storage+notify only;\n\
       --isolate-apps runs apps in a separate OS process under a watchdog)\n\
      nexus sync --server HOST:PORT --site NAME --dir PATH [--pin SITE_ID] [--delete]\n\
      nexus cache-gc [--dir PATH]\n\
      nexus export --server HOST:PORT --site NAME --out FILE [--pin SITE_ID]\n\
      nexus history\n\
     \n\
     commands at the prompt:\n\
       b | back       go back in history\n\
       f | forward    go forward in history\n\
       h | history    list history (=> marks current)\n\
       g <target>     goto <site[/path]> (or type it bare)\n\
       r | reload     refetch the current page\n\
       ? | help       this text\n\
       q | quit       exit"
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Back,
    Forward,
    History,
    Open(String),
    Reload,
    Help,
    Quit,
    Noop,
}

fn parse_command(line: &str) -> Command {
    let line = line.trim();
    let (word, rest) = match line.split_once(' ') {
        Some((w, r)) => (w, r.trim()),
        None => (line, ""),
    };
    match word {
        "b" | "back" => Command::Back,
        "f" | "forward" => Command::Forward,
        "h" | "history" => Command::History,
        "g" | "goto" => Command::Open(rest.to_string()),
        "r" | "reload" => Command::Reload,
        "q" | "quit" | "exit" => Command::Quit,
        "?" | "help" => Command::Help,
        "" => Command::Noop,
        _ => Command::Open(line.to_string()),
    }
}

/// Parsed `nexus browse` arguments.
#[derive(Debug, PartialEq, Eq)]
struct BrowseArgs {
    server: String,
    target: Option<String>,
    pin: Option<String>,
    enable_apps: bool,
    isolate_apps: bool,
}

/// Err(code) once the process should exit (help/version printed, or bad args).
fn parse_args(args: &[String]) -> Result<BrowseArgs, i32> {
    let mut server = DEFAULT_SERVER.to_string();
    let mut target = None;
    let mut pin: Option<String> = None;
    let mut enable_apps = false;
    let mut isolate_apps = false;
    let mut it = args.iter().peekable();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-h" | "--help" => {
                println!("{}", usage());
                return Err(0);
            }
            "--version" => {
                println!("nexus {}", env!("CARGO_PKG_VERSION"));
                return Err(0);
            }
            "--server" => {
                server = match it.next() {
                    Some(v) => v.clone(),
                    None => {
                        eprintln!("{}", usage());
                        return Err(2);
                    }
                };
            }
            "--pin" => {
                pin = Some(match it.next() {
                    Some(v) => v.clone(),
                    None => {
                        eprintln!("{}", usage());
                        return Err(2);
                    }
                });
            }
            "--enable-apps" => enable_apps = true,
            "--isolate-apps" => isolate_apps = true,
            "browse" => {}
            s if s.starts_with('-') => {
                eprintln!("unknown arg: {s}\n{}", usage());
                return Err(2);
            }
            s => target = Some(s.to_string()),
        }
    }
    Ok(BrowseArgs {
        server,
        target,
        pin,
        enable_apps,
        isolate_apps,
    })
}

fn sync_usage() -> &'static str {
    "usage: nexus sync --server HOST:PORT --site NAME --dir PATH [--pin SITE_ID]"
}

#[derive(Debug, PartialEq, Eq)]
struct SyncArgs {
    server: String,
    site: String,
    dir: std::path::PathBuf,
    pin: Option<String>,
    delete: bool,
}

fn parse_sync_args(args: &[String]) -> Result<SyncArgs, i32> {
    let mut server = None;
    let mut site = None;
    let mut dir = None;
    let mut pin = None;
    let mut delete = false;
    let mut it = args.iter().peekable();
    while let Some(a) = it.next() {
        match a.as_str() {
            "sync" => {}
            "--delete" => {
                delete = true;
            }
            "--server" | "--site" | "--dir" | "--pin" => {
                let v = match it.next() {
                    Some(v) => v.clone(),
                    None => {
                        eprintln!("{}", sync_usage());
                        return Err(2);
                    }
                };
                match a.as_str() {
                    "--server" => server = Some(v),
                    "--site" => site = Some(v),
                    "--dir" => dir = Some(v.into()),
                    _ => pin = Some(v),
                }
            }
            s if s.starts_with('-') => {
                eprintln!("unknown arg: {s}\n{}", sync_usage());
                return Err(2);
            }
            s => {
                eprintln!("unexpected arg: {s}\n{}", sync_usage());
                return Err(2);
            }
        }
    }
    match (server, site, dir) {
        (Some(server), Some(site), Some(dir)) => Ok(SyncArgs {
            server,
            site,
            dir,
            pin,
            delete,
        }),
        _ => {
            eprintln!("{}", sync_usage());
            Err(2)
        }
    }
}

/// Mirror a whole site to a directory. Exit code is the process contract:
/// 0 = all listed pages synced (and verified, with --pin), 1 = fetch /
/// verify / write failure, 2 = bad arguments.
fn cmd_sync(args: &[String]) -> i32 {
    let parsed = match parse_sync_args(args) {
        Ok(a) => a,
        Err(code) => return code,
    };
    match nexus_browser::sync_site_opts(
        &parsed.server,
        &parsed.site,
        parsed.pin.as_deref(),
        &parsed.dir,
        nexus_browser::SyncOptions {
            delete: parsed.delete,
        },
    ) {
        Ok(report) => {
            println!(
                "synced {} page(s) ({} verified, {} skipped, {} deleted) from {} to {}",
                report.pages,
                report.verified,
                report.skipped,
                report.deleted,
                parsed.site,
                parsed.dir.display()
            );
            0
        }
        Err(e) => {
            eprintln!("nexus sync: {e}");
            1
        }
    }
}

/// Delete orphaned cache blobs and interrupted-write leftovers.
/// Exit 0 with a report line; never fails on a missing/empty cache.
fn cmd_cache_gc(args: &[String]) -> i32 {
    let mut dir: Option<std::path::PathBuf> = None;
    let mut it = args.iter().peekable();
    while let Some(a) = it.next() {
        match a.as_str() {
            "cache-gc" => {}
            "--dir" => match it.next() {
                Some(v) => dir = Some(v.into()),
                None => {
                    eprintln!("usage: nexus cache-gc [--dir PATH]");
                    return 2;
                }
            },
            s if s.starts_with('-') => {
                eprintln!("unknown arg: {s}\nusage: nexus cache-gc [--dir PATH]");
                return 2;
            }
            s => {
                eprintln!("unexpected arg: {s}\nusage: nexus cache-gc [--dir PATH]");
                return 2;
            }
        }
    }
    let cache = match dir {
        Some(d) => nexus_browser::OfflineCache::new(d),
        None => nexus_browser::OfflineCache::open_default(),
    };
    let report = cache.gc();
    println!(
        "collected {} file(s), freed {} byte(s)",
        report.files_removed, report.bytes_freed
    );
    0
}

/// Cross-session visit log: same `$NEXUS_CACHE_DIR/history.json` file the
/// TUI writes ([`tui::HistoryVisit`] rows), so both browsers share recall.
/// Writes are best-effort and atomic; corrupt files read back as empty.
fn history_path() -> std::path::PathBuf {
    nexus_browser::OfflineCache::default_dir().join("history.json")
}

fn read_visit_log(path: &std::path::Path) -> Vec<nexus_browser::tui::HistoryVisit> {
    let Ok(bytes) = std::fs::read(path) else {
        return Vec::new();
    };
    let mut entries: Vec<nexus_browser::tui::HistoryVisit> =
        serde_json::from_slice(&bytes).unwrap_or_default();
    entries.retain(|v| {
        nexus_protocol::is_valid_site(&v.site) && nexus_protocol::is_valid_path(&v.path)
    });
    if entries.len() > nexus_browser::tui::HISTORY_MAX_ENTRIES {
        entries.drain(..entries.len() - nexus_browser::tui::HISTORY_MAX_ENTRIES);
    }
    entries
}

fn record_visit_to(path: &std::path::Path, site: &str, visit_path: &str) -> Result<(), String> {
    if !nexus_protocol::is_valid_site(site) || !nexus_protocol::is_valid_path(visit_path) {
        return Ok(());
    }
    let mut entries = read_visit_log(path);
    if entries
        .last()
        .is_some_and(|v| v.site == site && v.path == visit_path)
    {
        return Ok(());
    }
    entries.push(nexus_browser::tui::HistoryVisit {
        site: site.into(),
        path: visit_path.into(),
    });
    if entries.len() > nexus_browser::tui::HISTORY_MAX_ENTRIES {
        entries.drain(..entries.len() - nexus_browser::tui::HISTORY_MAX_ENTRIES);
    }
    let bytes = serde_json::to_vec(&entries).map_err(|e| e.to_string())?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    Ok(())
}

fn record_visit(site: &str, visit_path: &str) {
    let _ = record_visit_to(&history_path(), site, visit_path);
}

/// Print the cross-session visit log, most recent last.
fn cmd_history() -> i32 {
    let entries = read_visit_log(&history_path());
    if entries.is_empty() {
        println!("(no visits recorded yet)");
        return 0;
    }
    for (i, v) in entries.iter().enumerate() {
        println!("{}. @{} /{}", i + 1, v.site, v.path);
    }
    0
}

/// Pack a whole site into one NXPACK1 file (sneakernet export).
/// Exit 0 + byte count on success, 1 on fetch/verify/write failure,
/// 2 on bad arguments.
fn cmd_export(args: &[String]) -> i32 {
    let mut server = None;
    let mut site = None;
    let mut out = None;
    let mut pin = None;
    let mut it = args.iter().peekable();
    while let Some(a) = it.next() {
        match a.as_str() {
            "export" => {}
            "--server" | "--site" | "--out" | "--pin" => {
                let v = match it.next() {
                    Some(v) => v.clone(),
                    None => {
                        eprintln!("usage: nexus export --server HOST:PORT --site NAME --out FILE [--pin SITE_ID]");
                        return 2;
                    }
                };
                match a.as_str() {
                    "--server" => server = Some(v),
                    "--site" => site = Some(v),
                    "--out" => out = Some(v),
                    _ => pin = Some(v),
                }
            }
            s if s.starts_with('-') => {
                eprintln!("unknown arg: {s}\nusage: nexus export --server HOST:PORT --site NAME --out FILE [--pin SITE_ID]");
                return 2;
            }
            s => {
                eprintln!("unexpected arg: {s}\nusage: nexus export --server HOST:PORT --site NAME --out FILE [--pin SITE_ID]");
                return 2;
            }
        }
    }
    let (Some(server), Some(site), Some(out)) = (server, site, out) else {
        eprintln!("usage: nexus export --server HOST:PORT --site NAME --out FILE [--pin SITE_ID]");
        return 2;
    };
    match nexus_browser::export_site(&server, &site, pin.as_deref()) {
        Ok(pack) => {
            if let Err(e) = std::fs::write(&out, &pack) {
                eprintln!("nexus export: write {out}: {e}");
                return 1;
            }
            println!("exported {} byte(s) to {out}", pack.len());
            0
        }
        Err(e) => {
            eprintln!("nexus export: {e}");
            1
        }
    }
}

fn render(session: &mut ClientSession) {
    if let Some(v) = session.history.current() {
        println!(
            "[{} of {}] @{} /{}",
            session.history.position() + 1,
            session.history.len(),
            v.site,
            v.path
        );
    }
    match session.last_status() {
        // Fresh fetches render silently; cached ones say so.
        Some(nexus_browser::CacheStatus::Stale) => {
            println!("[STALE (offline)] served from local cache");
        }
        Some(nexus_browser::CacheStatus::StaleVerified) => {
            println!("[STALE VERIFIED (offline)] served from local cache");
        }
        _ => {}
    }
    print!("{}", session.render_current());
    for msg in session.take_app_notifications() {
        println!("[notify] {msg}");
    }
    let _ = io::stdout().flush();
}

fn print_history(session: &ClientSession) {
    let pos = session.history.position();
    for (i, v) in session.history.entries().iter().enumerate() {
        let marker = if i == pos { "=>" } else { "" };
        println!(
            "{marker:>2} {}. @{} /{}   {}",
            i + 1,
            v.site,
            v.path,
            v.page.metadata.title
        );
    }
}

fn run_nav(session: &mut ClientSession, cmd: Command) {
    let target = match &cmd {
        Command::Open(t) => Some(t.clone()),
        _ => None,
    };
    let res = match cmd {
        Command::Back => session.back(),
        Command::Forward => session.forward(),
        Command::Reload => session.reload(),
        Command::Open(t) => session.open(&t),
        _ => return,
    };
    match res {
        Ok(()) => {
            // Record successful opens for cross-session `nexus history`.
            if let Some(t) = target {
                if let Ok((site, path)) = nexus_browser::parse_target(&t) {
                    record_visit(&site, &path);
                }
            }
            render(session)
        }
        Err(e) => eprintln!("nexus: {e}"),
    }
}

fn interactive(session: &mut ClientSession) {
    let stdin = io::stdin();
    let mut input = stdin.lock();
    loop {
        print!("nexus> ");
        let _ = io::stdout().flush();
        let mut line = String::new();
        match input.read_line(&mut line) {
            Ok(0) | Err(_) => return, // EOF (Ctrl-D) or read error
            Ok(_) => {}
        }
        match parse_command(&line) {
            Command::Quit => return,
            Command::Noop => {}
            Command::Help => println!("{}", usage()),
            Command::History => print_history(session),
            cmd => run_nav(session, cmd),
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Hidden mode: this binary doubling as the isolated webvm worker
    // (see nexus_webvm::process / --isolate-apps). Never for users.
    if args.first().is_some_and(|a| a == "--webvm-worker") {
        nexus_webvm::process::worker_stdio();
        return;
    }
    if args.first().is_some_and(|a| a == "sync") {
        std::process::exit(cmd_sync(&args));
    }
    if args.first().is_some_and(|a| a == "cache-gc") {
        std::process::exit(cmd_cache_gc(&args));
    }
    if args.first().is_some_and(|a| a == "export") {
        std::process::exit(cmd_export(&args));
    }
    if args.first().is_some_and(|a| a == "history") {
        std::process::exit(cmd_history());
    }
    let parsed = match parse_args(&args) {
        Ok(a) => a,
        Err(code) => std::process::exit(code),
    };
    let Some(target) = parsed.target else {
        eprintln!("{}", usage());
        std::process::exit(2);
    };

    let mut session = ClientSession::new(parsed.server)
        .with_pin(parsed.pin)
        .with_cache(nexus_browser::OfflineCache::open_default())
        .with_apps_enabled(parsed.enable_apps);
    if parsed.isolate_apps {
        session = session.with_apps_isolated(None);
    }
    if let Err(e) = session.open(&target) {
        eprintln!("nexus: {target}: {e}");
        std::process::exit(1);
    }
    if let Ok((site, path)) = nexus_browser::parse_target(&target) {
        record_visit(&site, &path);
    }
    render(&mut session);
    interactive(&mut session);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nav_commands() {
        assert_eq!(parse_command("b"), Command::Back);
        assert_eq!(parse_command("back"), Command::Back);
        assert_eq!(parse_command("f"), Command::Forward);
        assert_eq!(parse_command("h"), Command::History);
        assert_eq!(parse_command("r"), Command::Reload);
        assert_eq!(parse_command("q"), Command::Quit);
        assert_eq!(parse_command("exit"), Command::Quit);
        assert_eq!(parse_command("?"), Command::Help);
        assert_eq!(parse_command(""), Command::Noop);
    }

    #[test]
    fn parses_goto_and_bare_targets() {
        assert_eq!(
            parse_command("g example/about"),
            Command::Open("example/about".into())
        );
        assert_eq!(
            parse_command("goto   example  "),
            Command::Open("example".into())
        );
        assert_eq!(
            parse_command("example/blog/1"),
            Command::Open("example/blog/1".into())
        );
    }

    #[test]
    fn parses_cli_args() {
        assert_eq!(
            parse_args(&[
                "browse".into(),
                "example/home".into(),
                "--server".into(),
                "127.0.0.1:9".into()
            ])
            .unwrap(),
            BrowseArgs {
                server: "127.0.0.1:9".to_string(),
                target: Some("example/home".to_string()),
                pin: None,
                enable_apps: false,
                isolate_apps: false,
            }
        );
        assert_eq!(
            parse_args(&["example".into()]).unwrap(),
            BrowseArgs {
                server: DEFAULT_SERVER.to_string(),
                target: Some("example".to_string()),
                pin: None,
                enable_apps: false,
                isolate_apps: false,
            }
        );
        assert_eq!(
            parse_args(&[
                "browse".into(),
                "example".into(),
                "--pin".into(),
                "abc123".into()
            ])
            .unwrap(),
            BrowseArgs {
                server: DEFAULT_SERVER.to_string(),
                target: Some("example".to_string()),
                pin: Some("abc123".to_string()),
                enable_apps: false,
                isolate_apps: false,
            }
        );
        assert_eq!(
            parse_args(&["browse".into(), "example".into(), "--enable-apps".into()]).unwrap(),
            BrowseArgs {
                server: DEFAULT_SERVER.to_string(),
                target: Some("example".to_string()),
                pin: None,
                enable_apps: true,
                isolate_apps: false,
            }
        );
        assert_eq!(
            parse_args(&["browse".into(), "example".into(), "--isolate-apps".into()]).unwrap(),
            BrowseArgs {
                server: DEFAULT_SERVER.to_string(),
                target: Some("example".to_string()),
                pin: None,
                enable_apps: false,
                isolate_apps: true,
            }
        );
        assert_eq!(parse_args(&["--nope".into()]), Err(2));
        assert_eq!(parse_args(&["--help".into()]), Err(0));
        assert_eq!(parse_args(&["browse".into(), "--pin".into()]), Err(2));
    }

    #[test]
    fn visit_log_roundtrip_caps_and_corrupt() {
        let dir = std::env::temp_dir().join(format!("nexus-hist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let file = dir.join("history.json");
        assert!(read_visit_log(&file).is_empty());
        record_visit_to(&file, "example", "home").unwrap();
        record_visit_to(&file, "example", "home").unwrap(); // dupe collapses
        record_visit_to(&file, "EXAMPLE", "home").unwrap(); // invalid: ignored
        assert_eq!(read_visit_log(&file).len(), 1);
        for i in 0..(nexus_browser::tui::HISTORY_MAX_ENTRIES + 10) {
            record_visit_to(&file, "example", &format!("p{i}")).unwrap();
        }
        let entries = read_visit_log(&file);
        assert_eq!(entries.len(), nexus_browser::tui::HISTORY_MAX_ENTRIES);
        assert_eq!(entries.last().unwrap().path, "p109");
        std::fs::write(&file, b"{corrupt").unwrap();
        assert!(read_visit_log(&file).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_sync_args() {
        let a = parse_sync_args(&[
            "sync".into(),
            "--server".into(),
            "10.0.0.1:1".into(),
            "--site".into(),
            "example".into(),
            "--dir".into(),
            "/tmp/x".into(),
        ])
        .unwrap();
        assert_eq!(a.server, "10.0.0.1:1");
        assert_eq!(a.site, "example");
        assert_eq!(a.pin, None);
        assert!(!a.delete);
        let a = parse_sync_args(&[
            "sync".into(),
            "--server".into(),
            "10.0.0.1:1".into(),
            "--site".into(),
            "example".into(),
            "--dir".into(),
            "/tmp/x".into(),
            "--pin".into(),
            "abc".into(),
        ])
        .unwrap();
        assert_eq!(a.pin, Some("abc".to_string()));
        let a = parse_sync_args(&[
            "sync".into(),
            "--server".into(),
            "10.0.0.1:1".into(),
            "--site".into(),
            "example".into(),
            "--dir".into(),
            "/tmp/x".into(),
            "--delete".into(),
        ])
        .unwrap();
        assert!(a.delete);
        assert_eq!(
            parse_sync_args(&["sync".into(), "--site".into(), "e".into()]),
            Err(2)
        );
        assert_eq!(parse_sync_args(&["sync".into(), "--bogus".into()]), Err(2));
    }
}
