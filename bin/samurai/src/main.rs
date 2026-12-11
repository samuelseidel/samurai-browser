//! `samurai` CLI. Build per family:
//!   cargo build --release                                            # chrome
//!   cargo build --release --no-default-features --features firefox  # firefox

mod mcp;

use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use lb_agent::AgentConfig;
use lb_cdp::{Server, ServerConfig};
use lb_net::fetch::{NetContext, Request};
use lb_net::{ClientHelloProfile, HttpVersion};
use lb_page::PageOptions;
use lb_persona::Persona;

const USAGE: &str = "\
samurai - razor-thin headless browser written in Rust

USAGE:
  samurai --version
  samurai fetch <url> [OPTIONS]
  samurai serve [OPTIONS]
  samurai mcp [OPTIONS]
  samurai tcp-shim [--queue N] [--tcp-dir DIR] [--no-rules]   (Linux, root)

FETCH OPTIONS:
  --dump html|text       print the post-JS DOM (text = visible text); default: none
  --no-js                skip HTML/V8 JS execution (raw HTTP/TLS fetch only)
  --block-trackers       skip third-party analytics/ad/consent scripts for faster crawls
  --eval EXPR            evaluate a JS expression after load and print the result
  --wait-ms N            extra milliseconds to pump the event loop after load (default: 0)
  --timeout-ms N         max event loop time in milliseconds (default: 10000)
  --proxy URL            route via proxy (socks5://, socks5h://, or http://)
  --persona NAME|PATH    chrome | firefox | PATH.json (default: compiled family;
                         JSON files are validated against persona rules R01-R10)
  --profiles-dir DIR     TLS profiles (default: nearest profiles/tls above
                         the current directory or the executable)
  --tcp-profile NAME     shape the TCP SYN like a Windows, macOS or Linux host:
                         persona (the persona's tcp_profile_id) | off | a
                         profile id from profiles/tcp. Default: off. Windows and
                         macOS profiles need `tcp-shim` running (ADR 0007).
  --insecure             accept invalid certificates (local test servers only)
  -v, --verbose          print status, headers, script count, and console logs to stderr

SERVE OPTIONS:
  --host ADDR            bind address (default: 127.0.0.1)
  --port N               listen port for CDP WS, Agent /sessions & POST /render (default: 9222)
  --concurrency N        max concurrent V8 render workers (default: 8)
  --proxy URL            default outbound proxy (socks5://, socks5h://, or http://)
  --persona NAME|PATH    chrome | firefox | PATH.json (default: compiled family)
  --profiles-dir DIR     TLS profiles directory
  --tcp-profile NAME     shape TCP SYN for all server requests (persona | off | id)
  --allow-private-net    allow requests to loopback/RFC1918/metadata IPs (blocked by default for SSRF safety)
  --insecure             accept invalid certificates

MCP OPTIONS (stdio Model Context Protocol server for AI agents):
  --proxy URL            outbound proxy (socks5://, socks5h://, or http://)
  --persona NAME|PATH    chrome | firefox | PATH.json (default: compiled family)
  --profiles-dir DIR     TLS profiles directory
  --tcp-profile NAME     shape TCP SYN (persona | off | id)
  --allow-domain DOMAIN  restrict navigation to DOMAIN (repeatable)
  --deny-domain DOMAIN   block navigation to DOMAIN (repeatable)
  --allow-private-net    allow loopback/RFC1918/metadata IPs (blocked by default)
  --insecure             accept invalid certificates

TCP-SHIM OPTIONS:
  --queue N              netfilter queue number (default 4100)
  --tcp-dir DIR          TCP profiles (default: nearest profiles/tcp)
  --no-rules             do not install the iptables rule; you manage it
  Rewrites the SYN, IP ID and SYN retransmissions of connections marked by
  `fetch --tcp-profile`. Needs CAP_NET_ADMIN and CAP_NET_RAW. If it stops, marked connections fail: they never leak the
  host's own stack. Runs until Ctrl-C.

Exit code: 0 on 2xx/3xx, 1 on other statuses or errors, 2 on bad usage.
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dump {
    None,
    Html,
    Text,
}

#[derive(Debug)]
struct FetchArgs {
    url: String,
    dump: Dump,
    no_js: bool,
    block_trackers: bool,
    eval: Option<String>,
    wait_ms: u64,
    timeout_ms: u64,
    proxy: Option<String>,
    persona: Option<String>,
    profiles_dir: Option<PathBuf>,
    tcp_profile: Option<String>,
    insecure: bool,
    verbose: bool,
}

#[derive(Debug)]
struct ServeArgs {
    host: String,
    port: u16,
    concurrency: usize,
    proxy: Option<String>,
    persona: Option<String>,
    profiles_dir: Option<PathBuf>,
    tcp_profile: Option<String>,
    allow_private_net: bool,
    insecure: bool,
}

#[derive(Debug)]
struct McpArgs {
    proxy: Option<String>,
    persona: Option<String>,
    profiles_dir: Option<PathBuf>,
    tcp_profile: Option<String>,
    allowed_domains: Vec<String>,
    denied_domains: Vec<String>,
    allow_private_net: bool,
    insecure: bool,
}

fn parse_fetch_args(args: &[String]) -> Result<FetchArgs, String> {
    let mut url = None;
    let mut out = FetchArgs {
        url: String::new(),
        dump: Dump::None,
        no_js: false,
        block_trackers: false,
        eval: None,
        wait_ms: 0,
        timeout_ms: 10_000,
        proxy: None,
        persona: None,
        profiles_dir: None,
        tcp_profile: None,
        insecure: false,
        verbose: false,
    };
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v.to_owned())),
            _ => (arg.as_str(), None),
        };
        let mut value = |name: &str| {
            inline
                .clone()
                .or_else(|| it.next().cloned())
                .ok_or_else(|| format!("{name} needs a value"))
        };
        match flag {
            "--dump" => {
                out.dump = match value("--dump")?.as_str() {
                    "html" => Dump::Html,
                    "text" => Dump::Text,
                    other => return Err(format!("--dump must be html or text, got {other:?}")),
                }
            }
            "--no-js" => out.no_js = true,
            "--block-trackers" => out.block_trackers = true,
            "--eval" => out.eval = Some(value("--eval")?),
            "--wait-ms" => {
                out.wait_ms = value("--wait-ms")?
                    .parse()
                    .map_err(|_| "--wait-ms needs a non-negative integer".to_owned())?;
            }
            "--timeout-ms" => {
                out.timeout_ms = value("--timeout-ms")?
                    .parse()
                    .map_err(|_| "--timeout-ms needs a non-negative integer".to_owned())?;
            }
            "--proxy" => out.proxy = Some(value("--proxy")?),
            "--persona" => out.persona = Some(value("--persona")?),
            "--profiles-dir" => out.profiles_dir = Some(PathBuf::from(value("--profiles-dir")?)),
            "--tcp-profile" => out.tcp_profile = Some(value("--tcp-profile")?),
            "--insecure" => out.insecure = true,
            "-v" | "--verbose" => out.verbose = true,
            f if f.starts_with('-') => return Err(format!("unknown option: {f}")),
            _ => {
                if url.replace(arg.clone()).is_some() {
                    return Err("only one url is accepted".into());
                }
            }
        }
    }
    out.url = url.ok_or("fetch needs a url")?;
    Ok(out)
}

fn parse_serve_args(args: &[String]) -> Result<ServeArgs, String> {
    let mut out = ServeArgs {
        host: "127.0.0.1".into(),
        port: 9222,
        concurrency: 8,
        proxy: None,
        persona: None,
        profiles_dir: None,
        tcp_profile: None,
        allow_private_net: false,
        insecure: false,
    };
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v.to_owned())),
            _ => (arg.as_str(), None),
        };
        let mut value = |name: &str| {
            inline
                .clone()
                .or_else(|| it.next().cloned())
                .ok_or_else(|| format!("{name} needs a value"))
        };
        match flag {
            "--host" => out.host = value("--host")?,
            "--port" => {
                out.port = value("--port")?
                    .parse()
                    .map_err(|_| "--port needs a number from 0 to 65535".to_owned())?;
            }
            "--concurrency" => {
                out.concurrency = value("--concurrency")?
                    .parse()
                    .map_err(|_| "--concurrency needs a positive integer".to_owned())?;
            }
            "--proxy" => out.proxy = Some(value("--proxy")?),
            "--persona" => out.persona = Some(value("--persona")?),
            "--profiles-dir" => out.profiles_dir = Some(PathBuf::from(value("--profiles-dir")?)),
            "--tcp-profile" => out.tcp_profile = Some(value("--tcp-profile")?),
            "--allow-private-net" => out.allow_private_net = true,
            "--insecure" => out.insecure = true,
            other => return Err(format!("unknown option: {other}")),
        }
    }
    Ok(out)
}

fn parse_mcp_args(args: &[String]) -> Result<McpArgs, String> {
    let mut out = McpArgs {
        proxy: None,
        persona: None,
        profiles_dir: None,
        tcp_profile: None,
        allowed_domains: Vec::new(),
        denied_domains: Vec::new(),
        allow_private_net: false,
        insecure: false,
    };
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v.to_owned())),
            _ => (arg.as_str(), None),
        };
        let mut value = |name: &str| {
            inline
                .clone()
                .or_else(|| it.next().cloned())
                .ok_or_else(|| format!("{name} needs a value"))
        };
        match flag {
            "--proxy" => out.proxy = Some(value("--proxy")?),
            "--persona" => out.persona = Some(value("--persona")?),
            "--profiles-dir" => out.profiles_dir = Some(PathBuf::from(value("--profiles-dir")?)),
            "--tcp-profile" => out.tcp_profile = Some(value("--tcp-profile")?),
            "--allow-domain" => out.allowed_domains.push(value("--allow-domain")?),
            "--deny-domain" => out.denied_domains.push(value("--deny-domain")?),
            "--allow-private-net" => out.allow_private_net = true,
            "--insecure" => out.insecure = true,
            other => return Err(format!("unknown option: {other}")),
        }
    }
    Ok(out)
}

/// Pick and validate the persona. Named personas or `PATH.json` files must
/// match the compiled engine family and pass consistency rules `R01–R10`.
fn select_persona(name: Option<&str>) -> Result<Persona, String> {
    let compiled = lb_js::COMPILED_FAMILY;
    let persona = match name {
        Some("chrome") => Persona::default_chrome(),
        Some("firefox") => Persona::default_firefox(),
        Some(path) => {
            let p = Persona::load(Path::new(path))
                .map_err(|e| format!("loading persona {path:?}: {e}"))?;
            if let Err(errs) = p.validate() {
                let joined = errs
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; ");
                return Err(format!("invalid persona {path:?}: {joined}"));
            }
            p
        }
        None => match compiled {
            Some(lb_persona::BrowserFamily::Firefox) => Persona::default_firefox(),
            _ => Persona::default_chrome(),
        },
    };
    match compiled {
        Some(f) if f == persona.family => Ok(persona),
        Some(f) => Err(format!(
            "persona family {} does not match this build ({f}); rebuild with {}",
            persona.family,
            match persona.family {
                lb_persona::BrowserFamily::Chrome => "the default features",
                lb_persona::BrowserFamily::Firefox => "--no-default-features --features firefox",
            }
        )),
        None => Err("this build has no JS engine family enabled".into()),
    }
}

/// Nearest `profiles/<kind>` directory at or above `start`.
fn find_profiles_upward(start: &Path, kind: &str) -> Option<PathBuf> {
    start
        .ancestors()
        .map(|d| d.join("profiles").join(kind))
        .find(|d| d.is_dir())
}

/// `profiles/<kind>` above the current directory or the executable.
fn find_profiles_dir(kind: &str) -> Option<PathBuf> {
    std::env::current_dir()
        .ok()
        .and_then(|d| find_profiles_upward(&d, kind))
        .or_else(|| {
            let exe = std::env::current_exe().ok()?;
            find_profiles_upward(exe.parent()?, kind)
        })
}

fn load_tls_profile(
    persona: &Persona,
    profiles_dir: Option<&PathBuf>,
) -> Result<ClientHelloProfile, String> {
    let dir = match profiles_dir {
        Some(d) => d.clone(),
        None => find_profiles_dir("tls").ok_or(
            "no profiles/tls directory found above the current directory or the executable; \
             pass --profiles-dir",
        )?,
    };
    let profile_path = dir.join(format!("{}.json", persona.tls_profile_id));
    ClientHelloProfile::load(&profile_path)
        .map_err(|e| format!("loading {}: {e}", profile_path.display()))
}

fn load_tcp_profile(
    persona: &Persona,
    tcp_profile: Option<&str>,
    profiles_dir: Option<&PathBuf>,
) -> Result<Option<Arc<lb_net::tcpfp::TcpProfile>>, String> {
    let tcp_id = match tcp_profile {
        None | Some("off") => return Ok(None),
        Some("persona") => persona.tcp_profile_id.clone(),
        Some(id) => id.to_owned(),
    };
    let tcp_dir = profiles_dir
        .and_then(|d| d.parent().map(|p| p.join("tcp")))
        .or_else(|| find_profiles_dir("tcp"))
        .ok_or("no profiles/tcp directory found; pass --profiles-dir")?;
    let path = tcp_dir.join(format!("{tcp_id}.json"));
    let tcp = lb_net::tcpfp::TcpProfile::load(&path)
        .map_err(|e| format!("loading {}: {e}", path.display()))?;
    Ok(Some(Arc::new(tcp)))
}

fn run_fetch(args: &FetchArgs) -> Result<i32, String> {
    let persona = Arc::new(select_persona(args.persona.as_deref())?);
    let url = url::Url::parse(&args.url).map_err(|e| format!("invalid url {:?}: {e}", args.url))?;
    let profile = load_tls_profile(&persona, args.profiles_dir.as_ref())?;

    let mut ctx =
        NetContext::new(Arc::clone(&persona), Arc::new(profile)).map_err(|e| e.to_string())?;
    ctx.danger_accept_invalid_certs = args.insecure;

    if let Some(proxy_str) = &args.proxy {
        let proxy_url =
            url::Url::parse(proxy_str).map_err(|e| format!("invalid proxy {proxy_str:?}: {e}"))?;
        ctx = ctx.with_proxy(&proxy_url).map_err(|e| e.to_string())?;
    }

    if let Some(tcp) = load_tcp_profile(
        &persona,
        args.tcp_profile.as_deref(),
        args.profiles_dir.as_ref(),
    )? {
        ctx = ctx.with_tcp_profile(tcp).map_err(|e| e.to_string())?;
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("starting runtime: {e}"))?;

    if args.no_js {
        let resp = rt
            .block_on(lb_net::fetch(&mut ctx, Request::get(url)))
            .map_err(|e| e.to_string())?;
        return emit_raw_response(args, &resp);
    }

    let opts = PageOptions {
        execute_scripts: true,
        wait_after_load: Duration::from_millis(args.wait_ms),
        max_event_loop_time: Duration::from_millis(args.timeout_ms.max(500)),
        eval_after_load: args.eval.clone(),
        block_trackers: args.block_trackers,
        ..PageOptions::default()
    };

    let page = rt
        .block_on(lb_page::navigate(&mut ctx, url, opts))
        .map_err(|e| e.to_string())?;

    let resp = &page.response;
    let version = match resp.version {
        HttpVersion::Http1 => "HTTP/1.1",
        HttpVersion::Http2 => "HTTP/2",
    };
    if args.verbose {
        eprintln!("{version} {}", resp.status);
        for (n, v) in &resp.headers {
            eprintln!("{n}: {v}");
        }
        eprintln!(
            "scripts={} fetches={} errors={}",
            page.scripts_executed,
            page.fetches_completed,
            page.script_errors.len()
        );
        for c in &page.console {
            eprintln!("[console.{}] {}", c.level, c.message);
        }
        for err in &page.script_errors {
            eprintln!("[js error] {err}");
        }
        eprintln!();
    }
    let output_html = if page.document.is_empty() {
        String::from_utf8_lossy(&resp.body).into_owned()
    } else {
        page.document.to_html()
    };
    eprintln!(
        "{} {} {} ({} bytes, {} scripts)",
        version,
        resp.status.as_u16(),
        page.final_url,
        output_html.len(),
        page.scripts_executed
    );

    let mut stdout = std::io::stdout().lock();
    let written = if let Some(eval_res) = &page.eval_result {
        match eval_res {
            Ok(v) => writeln!(stdout, "{}", v.to_display_string()),
            Err(e) => return Err(format!("eval error: {e}")),
        }
    } else {
        match args.dump {
            Dump::None => Ok(()),
            Dump::Html => stdout.write_all(output_html.as_bytes()),
            Dump::Text => {
                let text = if page.document.is_empty() {
                    String::from_utf8_lossy(&resp.body).into_owned()
                } else {
                    page.document.to_text()
                };
                stdout.write_all(text.as_bytes())
            }
        }
    };
    if let Err(e) = written.and_then(|()| stdout.flush())
        && e.kind() != std::io::ErrorKind::BrokenPipe
    {
        return Err(format!("writing output: {e}"));
    }

    let code = resp.status.as_u16();
    Ok(if (200..400).contains(&code) { 0 } else { 1 })
}

fn emit_raw_response(args: &FetchArgs, resp: &lb_net::Response) -> Result<i32, String> {
    let version = match resp.version {
        HttpVersion::Http1 => "HTTP/1.1",
        HttpVersion::Http2 => "HTTP/2",
    };
    if args.verbose {
        eprintln!("{version} {}", resp.status);
        for (n, v) in &resp.headers {
            eprintln!("{n}: {v}");
        }
        eprintln!();
    }
    eprintln!(
        "{} {} {} ({} bytes)",
        version,
        resp.status.as_u16(),
        resp.final_url,
        resp.body.len()
    );
    let mut stdout = std::io::stdout().lock();
    let written = match args.dump {
        Dump::None => Ok(()),
        Dump::Html => stdout.write_all(&resp.body),
        Dump::Text => {
            let doc = lb_dom::Document::parse_html(&String::from_utf8_lossy(&resp.body));
            stdout.write_all(doc.to_text().as_bytes())
        }
    };
    if let Err(e) = written.and_then(|()| stdout.flush())
        && e.kind() != std::io::ErrorKind::BrokenPipe
    {
        return Err(format!("writing output: {e}"));
    }
    let code = resp.status.as_u16();
    Ok(if (200..400).contains(&code) { 0 } else { 1 })
}

fn run_serve(args: &ServeArgs) -> Result<(), String> {
    let persona = Arc::new(select_persona(args.persona.as_deref())?);
    let profile = Arc::new(load_tls_profile(&persona, args.profiles_dir.as_ref())?);
    let tcp_profile = load_tcp_profile(
        &persona,
        args.tcp_profile.as_deref(),
        args.profiles_dir.as_ref(),
    )?;
    let bind: SocketAddr = format!("{}:{}", args.host, args.port)
        .parse()
        .map_err(|e| format!("invalid bind address {}:{}: {e}", args.host, args.port))?;
    let default_proxy = match &args.proxy {
        Some(p) => Some(url::Url::parse(p).map_err(|e| format!("invalid proxy {p:?}: {e}"))?),
        None => None,
    };

    // Warm the V8 startup snapshot up front so the very first request is fast.
    if lb_js::HAS_JS_ENGINE {
        lb_webapi_warm()?;
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("starting runtime: {e}"))?;

    rt.block_on(async move {
        let srv = Server::bind(ServerConfig {
            bind,
            persona,
            tls_profile: profile,
            tcp_profile,
            default_proxy,
            danger_accept_invalid_certs: args.insecure,
            block_private_net: !args.allow_private_net,
            max_concurrency: args.concurrency,
        })
        .await
        .map_err(|e| format!("binding {bind}: {e}"))?;
        let addr = srv.local_addr();
        let family = lb_js::COMPILED_FAMILY.map_or("none", |f| f.as_str());
        eprintln!(
            "samurai serve listening on http://{addr} (family={family}, ssrf_guard={}, cdp=ws://{addr}/devtools/browser/samurai, sessions=http://{addr}/sessions, fetch=POST http://{addr}/fetch, render=POST http://{addr}/render)",
            !args.allow_private_net
        );
        srv.run().await.map_err(|e| e.to_string())
    })
}

fn run_mcp(args: &McpArgs) -> Result<(), String> {
    let persona = Arc::new(select_persona(args.persona.as_deref())?);
    let profile = Arc::new(load_tls_profile(&persona, args.profiles_dir.as_ref())?);
    let tcp_profile = load_tcp_profile(
        &persona,
        args.tcp_profile.as_deref(),
        args.profiles_dir.as_ref(),
    )?;
    let default_proxy = match &args.proxy {
        Some(p) => Some(url::Url::parse(p).map_err(|e| format!("invalid proxy {p:?}: {e}"))?),
        None => None,
    };
    if lb_js::HAS_JS_ENGINE {
        lb_webapi_warm()?;
    }
    mcp::run_stdio(AgentConfig {
        persona,
        tls_profile: profile,
        tcp_profile,
        default_proxy,
        danger_accept_invalid_certs: args.insecure,
        block_private_net: !args.allow_private_net,
        block_trackers: true,
        allowed_domains: args.allowed_domains.clone(),
        denied_domains: args.denied_domains.clone(),
    })
}

fn lb_webapi_warm() -> Result<(), String> {
    lb_webapi::runtime_snapshot()
        .map(|_| ())
        .map_err(|e| format!("warming V8 runtime snapshot: {e}"))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--version" | "-V") => {
            let family = lb_js::COMPILED_FAMILY.map_or("none", |f| f.as_str());
            println!("samurai {} ({family})", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("fetch") => {
            if args[1..].iter().any(|a| a == "--help" || a == "-h") {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            let parsed = match parse_fetch_args(&args[1..]) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {e}\n");
                    eprint!("{USAGE}");
                    return ExitCode::from(2);
                }
            };
            match run_fetch(&parsed) {
                Ok(code) => ExitCode::from(code as u8),
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Some("serve") => {
            if args[1..].iter().any(|a| a == "--help" || a == "-h") {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            let parsed = match parse_serve_args(&args[1..]) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {e}\n");
                    eprint!("{USAGE}");
                    return ExitCode::from(2);
                }
            };
            match run_serve(&parsed) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Some("mcp") => {
            if args[1..].iter().any(|a| a == "--help" || a == "-h") {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            let parsed = match parse_mcp_args(&args[1..]) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {e}\n");
                    eprint!("{USAGE}");
                    return ExitCode::from(2);
                }
            };
            match run_mcp(&parsed) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Some("tcp-shim") => match tcp_shim::run(&args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(1)
            }
        },
        None | Some("--help" | "-h" | "help") => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("unknown argument: {other}\n");
            eprint!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// `samurai tcp-shim`: the privileged packet shim (ADR 0007).
mod tcp_shim {
    #[cfg(target_os = "linux")]
    pub fn run(args: &[String]) -> Result<(), String> {
        use std::sync::atomic::{AtomicBool, Ordering};

        use lb_net::tcpfp::TcpProfile;
        use lb_net::tcpfp::nfq::{RuleGuard, Shim};

        static STOP: AtomicBool = AtomicBool::new(false);
        extern "C" fn on_signal(_: libc::c_int) {
            STOP.store(true, Ordering::Relaxed);
        }

        let (mut queue, mut dir, mut rules) = (4100u16, None, true);
        let mut it = args.iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "--queue" => {
                    queue = it
                        .next()
                        .and_then(|v| v.parse().ok())
                        .ok_or("--queue needs a number from 0 to 65535")?;
                }
                "--tcp-dir" => dir = it.next().map(std::path::PathBuf::from),
                "--no-rules" => rules = false,
                other => return Err(format!("unknown option: {other}")),
            }
        }
        let dir = dir
            .or_else(|| super::find_profiles_dir("tcp"))
            .ok_or("no profiles/tcp directory found; pass --tcp-dir")?;
        let profiles = TcpProfile::load_dir(&dir).map_err(|e| e.to_string())?;
        let shim = Shim::bind(queue, profiles.clone()).map_err(|e| {
            format!("cannot bind netfilter queue {queue} (needs CAP_NET_ADMIN, and the queue must be free): {e}")
        })?;
        let _rules = if rules {
            Some(
                RuleGuard::install(queue)
                    .map_err(|e| format!("installing the iptables rule: {e}"))?,
            )
        } else {
            None
        };
        // SAFETY: the handler only stores to an atomic, which is
        // async-signal-safe.
        unsafe {
            libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
            libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
        }
        eprintln!(
            "tcp-shim: queue {queue}, {} profiles ({}), Ctrl-C to stop",
            profiles.len(),
            profiles
                .iter()
                .map(|p| p.profile_id.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
        let stats = shim.run(&STOP).map_err(|e| e.to_string())?;
        eprintln!("tcp-shim: stopped. {stats:?}");
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    pub fn run(_: &[String]) -> Result<(), String> {
        Err("tcp-shim needs Linux".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fetch_args() {
        let a = |v: &[&str]| parse_fetch_args(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        let p = a(&[
            "http://x/",
            "--dump=text",
            "--no-js",
            "--wait-ms",
            "250",
            "--timeout-ms=5000",
            "--proxy",
            "socks5h://127.0.0.1:9050",
            "--eval",
            "document.title",
            "--insecure",
            "-v",
            "--persona",
            "firefox",
            "--tcp-profile",
            "persona",
        ])
        .unwrap();
        assert_eq!(p.tcp_profile.as_deref(), Some("persona"));
        assert_eq!(p.dump, Dump::Text);
        assert!(p.no_js && p.insecure && p.verbose);
        assert_eq!(p.wait_ms, 250);
        assert_eq!(p.timeout_ms, 5000);
        assert_eq!(p.proxy.as_deref(), Some("socks5h://127.0.0.1:9050"));
        assert_eq!(p.eval.as_deref(), Some("document.title"));
        assert_eq!(p.persona.as_deref(), Some("firefox"));
        assert!(a(&[]).is_err());
        assert!(a(&["u", "v"]).is_err());
        assert!(a(&["u", "--dump", "pdf"]).is_err());
        assert!(a(&["u", "--bogus"]).is_err());
    }

    #[test]
    fn parses_serve_args() {
        let a = |v: &[&str]| parse_serve_args(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        let s = a(&[
            "--host",
            "0.0.0.0",
            "--port=9223",
            "--concurrency",
            "16",
            "--proxy",
            "socks5h://tor:9050",
            "--tcp-profile",
            "persona",
        ])
        .unwrap();
        assert_eq!(s.host, "0.0.0.0");
        assert_eq!(s.port, 9223);
        assert_eq!(s.concurrency, 16);
        assert_eq!(s.proxy.as_deref(), Some("socks5h://tor:9050"));
        assert_eq!(s.tcp_profile.as_deref(), Some("persona"));
    }

    #[test]
    fn persona_files_validate_and_wrong_family_is_refused() {
        assert!(select_persona(Some("nonexistent_persona.json")).is_err());
        let sample = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../profiles/personas/chrome_153_win10.json"
        );
        match lb_js::COMPILED_FAMILY {
            Some(lb_persona::BrowserFamily::Chrome) => {
                let p = select_persona(Some(sample)).unwrap();
                assert_eq!(p.family, lb_persona::BrowserFamily::Chrome);
                assert_eq!(p.hardware.gpu_vendor, "Google Inc. (NVIDIA)");
            }
            Some(lb_persona::BrowserFamily::Firefox) => {
                assert!(
                    select_persona(Some(sample))
                        .unwrap_err()
                        .contains("does not match")
                );
            }
            None => {}
        }
        let other = match lb_js::COMPILED_FAMILY {
            Some(lb_persona::BrowserFamily::Chrome) => "firefox",
            _ => "chrome",
        };
        assert!(
            select_persona(Some(other))
                .unwrap_err()
                .contains("does not match")
        );
        assert!(select_persona(None).is_ok());
    }
}
