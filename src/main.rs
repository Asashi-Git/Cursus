//! Cursus: WireGuard server manager with a 2FA-protected web interface.

mod activity;
mod auth;
mod capture;
mod cluster;
mod logs;
mod metrics;
mod state;
mod system;
mod transfer;
mod update;
mod web;
mod wg;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use state::{Admin, Settings, State, TunnelMode};
use std::io::{BufRead, IsTerminal, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(
    name = "cursus",
    version,
    about = "WireGuard VPN manager with a 2FA web interface"
)]
struct Cli {
    /// State file (settings, admin account, clients)
    #[arg(long, global = true, env = "CURSUS_STATE", default_value = state::DEFAULT_STATE_PATH)]
    state: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once at startup
enum Cmd {
    /// Create the server keys, settings and the admin account (password + TOTP)
    Init(InitArgs),
    /// Configure the network and start the web interface
    Serve(ServeArgs),
    /// Configure WireGuard interface, forwarding and firewall, then exit
    Apply {
        /// Print the commands instead of running them
        #[arg(long)]
        dry_run: bool,
    },
    /// Remove the WireGuard interface and Cursus firewall rules
    Down,
    /// Install the missing system dependencies (WireGuard tools, iproute, firewall, keepalived)
    InstallDeps,
    /// Check that this host can run Cursus
    Doctor,
    /// Manage clients from the command line
    #[command(subcommand)]
    Peer(PeerCmd),
    /// Check for a new release and install it (`--check` only reports)
    Update {
        #[arg(long)]
        check: bool,
    },
    /// Reset a user's password and TOTP secret (lost phone / password)
    ResetAdmin {
        /// Account to reset (default: the first one)
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        password_stdin: bool,
    },
    /// High availability: health check for keepalived, status
    #[command(subcommand)]
    Cluster(ClusterCmd),
    /// Manage WireGuard interfaces (wg0, wg1...)
    #[command(subcommand)]
    Interface(IfaceCmd),
    /// Manage web interface users (administrators and operators)
    #[command(subcommand)]
    User(UserCmd),
}

/// Advanced WireGuard options of `cursus peer add`.
#[derive(Args)]
struct PeerExtra {
    /// Fixed VPN address (default: first free one)
    #[arg(long)]
    ip: Option<String>,
    /// Public key generated on the device (its private key stays there)
    #[arg(long)]
    public_key: Option<String>,
    #[arg(long)]
    description: Option<String>,
    /// Full tunnel that leaves private networks (RFC 1918) local
    #[arg(long)]
    exclude_private: bool,
    /// With --exclude-private: private networks still reached through the VPN
    #[arg(long)]
    keep_private: Option<String>,
    /// Networks behind this client, routed to it (site-to-site), comma-separated
    #[arg(long)]
    routes: Option<String>,
    /// Split tunnel enforced by the server firewall
    #[arg(long)]
    restrict: bool,
    /// PersistentKeepalive for this client (0 = off)
    #[arg(long)]
    keepalive: Option<String>,
    #[arg(long)]
    mtu: Option<String>,
    /// Endpoint host for this client only
    #[arg(long)]
    endpoint: Option<String>,
    /// Client routing table (wg-quick Table: off, auto, number, name)
    #[arg(long)]
    table: Option<String>,
    /// Keepalive sent by the server to this client (seconds)
    #[arg(long)]
    server_keepalive: Option<String>,
    /// Interface of the new client (default: the first one)
    #[arg(long)]
    interface: Option<String>,
    /// Unix time after which the client is disabled
    #[arg(long)]
    expires_at: Option<String>,
}

#[derive(Subcommand)]
enum ClusterCmd {
    /// Exit 0 when every WireGuard interface of Cursus is up (keepalived check)
    Check,
    /// Show the high availability status of this node
    Status,
}

#[derive(Subcommand)]
enum IfaceCmd {
    /// List interfaces
    List,
    /// Create an interface with its own key pair, UDP port and VPN network
    Add {
        name: String,
        /// UDP port (default: next free one from 51820)
        #[arg(long)]
        port: Option<u16>,
        /// VPN network (default: next free 10.N.0.0/24)
        #[arg(long)]
        vpn_cidr: Option<String>,
    },
    /// Remove an interface without clients
    Remove { name: String },
    /// Stop an interface: it leaves the host, its settings and clients are kept
    Stop { name: String },
    /// Start a stopped interface again
    Start { name: String },
}

#[derive(Subcommand)]
enum UserCmd {
    /// List users
    List,
    /// Create a user (password + new TOTP secret)
    Add {
        username: String,
        #[arg(long)]
        password_stdin: bool,
        /// Make an operator of these interfaces (repeat or comma-separate);
        /// without it the user is an administrator
        #[arg(long = "operator", value_delimiter = ',', value_name = "IFACE")]
        operator: Vec<String>,
    },
    /// Delete a user
    Remove { username: String },
}

#[derive(Args)]
struct InitArgs {
    /// Public host (IP or FQDN) clients connect to; "auto" = detect via ifconfig.me
    #[arg(long)]
    endpoint: Option<String>,
    #[arg(long, default_value = "admin")]
    username: String,
    /// Read the admin password from stdin (automation)
    #[arg(long)]
    password_stdin: bool,
    #[arg(long, default_value_t = 51820)]
    port: u16,
    #[arg(long, default_value = "10.0.0.0/24")]
    vpn_cidr: String,
    /// Masquerade clients behind the server IP (default: keep client IPs)
    #[arg(long)]
    nat: bool,
    /// Also carry IPv6 in the tunnel (random ULA prefix, NAT66)
    #[arg(long)]
    ipv6: bool,
    /// Overwrite an existing state file (keeps nothing)
    #[arg(long)]
    force: bool,
}

#[derive(Args)]
struct ServeArgs {
    /// Web interface addresses (comma-separated). The first is the main one;
    /// 8443 stays open by default for bookmarks made with Cursus <= 0.2.
    #[arg(
        long,
        env = "CURSUS_LISTEN",
        value_delimiter = ',',
        default_value = "0.0.0.0:443,0.0.0.0:8443"
    )]
    listen: Vec<SocketAddr>,
    /// Plain HTTP address that redirects to the HTTPS interface
    #[arg(long, env = "CURSUS_REDIRECT_HTTP", default_value = "0.0.0.0:80")]
    redirect_http: SocketAddr,
    /// Do not open the HTTP to HTTPS redirect
    #[arg(long)]
    no_redirect: bool,
    #[arg(long, env = "CURSUS_TLS_CERT")]
    tls_cert: Option<PathBuf>,
    #[arg(long, env = "CURSUS_TLS_KEY")]
    tls_key: Option<PathBuf>,
    /// Serve plain HTTP (only behind a TLS reverse proxy)
    #[arg(long)]
    insecure_http: bool,
    /// Do not touch the network (UI demo / development)
    #[arg(long)]
    no_apply: bool,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once at startup
enum PeerCmd {
    /// List clients
    List,
    /// Add a client and print its configuration
    Add {
        name: String,
        /// Split tunnel networks (comma-separated); omit for full tunnel
        #[arg(long)]
        split: Option<String>,
        #[arg(long)]
        dns: Option<String>,
        #[arg(long)]
        no_psk: bool,
        #[command(flatten)]
        extra: PeerExtra,
    },
    /// Print a client configuration
    Show {
        name: String,
        /// Interface of the client, when the name exists on several
        #[arg(long)]
        interface: Option<String>,
    },
    /// Revoke a client
    Remove {
        name: String,
        /// Interface of the client, when the name exists on several
        #[arg(long)]
        interface: Option<String>,
    },
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "cursus=info".into()),
        )
        .with_target(false)
        .init();
    if let Err(e) = run(Cli::parse()) {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.cmd {
        Cmd::Init(a) => init(&cli.state, a),
        Cmd::Serve(a) => serve(cli.state, a),
        Cmd::Apply { dry_run } => {
            let st = State::load(&cli.state)?;
            let sys = system::Sys::new(dry_run);
            let report = system::apply(&sys, &st)?;
            if dry_run {
                for l in sys.log.lock().unwrap().iter() {
                    println!("{l}");
                }
            }
            for n in &st.nets {
                let s = &n.settings;
                if !n.enabled {
                    println!("stopped: interface {} (removed from the host)", s.interface);
                    continue;
                }
                println!(
                    "applied: interface {} ({}, udp {}), firewall {:?}, {} mode",
                    s.interface,
                    s.vpn_cidr,
                    s.listen_port,
                    report.backend,
                    if s.nat { "NAT" } else { "routed" }
                );
            }
            for w in report.warnings {
                println!("warning: {w}");
            }
            Ok(())
        }
        Cmd::Down => {
            let st = State::load(&cli.state)?;
            system::teardown(&system::Sys::new(false), &st)?;
            for n in &st.nets {
                println!("interface {} removed", n.name());
            }
            Ok(())
        }
        Cmd::Interface(i) => interface(&cli.state, i),
        Cmd::Cluster(c) => cluster_cmd(&cli.state, c),
        Cmd::Doctor => doctor(&cli.state),
        Cmd::InstallDeps => {
            let installed = system::ensure_dependencies(&system::Sys::new(false))?;
            if installed.is_empty() {
                println!("all dependencies are already installed");
            } else {
                println!("installed: {}", installed.join(" "));
            }
            Ok(())
        }
        Cmd::Peer(p) => peer(&cli.state, p),
        Cmd::Update { check } => self_update(check),
        Cmd::ResetAdmin {
            username,
            password_stdin,
        } => {
            let mut st = State::load(&cli.state)?;
            let username = username
                .or_else(|| st.users.first().map(|u| u.username.clone()))
                .unwrap_or_else(|| "admin".into());
            let mut fresh = create_admin(&username, password_stdin)?;
            match st.user_mut(&username) {
                Some(u) => {
                    // New password and TOTP secret; the role stays.
                    fresh.role = u.role;
                    fresh.interfaces = std::mem::take(&mut u.interfaces);
                    fresh.created_at = u.created_at;
                    *u = fresh;
                }
                None => st.users.push(fresh),
            }
            st.save(&cli.state)?;
            println!("user {username} reset; restart the service to close existing sessions");
            Ok(())
        }
        Cmd::User(u) => user(&cli.state, u),
    }
}

fn user(path: &Path, cmd: UserCmd) -> Result<()> {
    let mut st = State::load(path)?;
    match cmd {
        UserCmd::List => {
            for u in &st.users {
                if u.is_admin() {
                    println!("{}\tadmin", u.username);
                } else {
                    println!("{}\toperator\t{}", u.username, u.interfaces.join(","));
                }
            }
        }
        UserCmd::Add {
            username,
            password_stdin,
            operator,
        } => {
            state::validate_peer_name(&username).context("invalid username")?;
            if st.user(&username).is_some() {
                bail!("user {username} already exists");
            }
            let interfaces = state::check_assignments(&st, &operator)?;
            let mut user = create_admin(&username, password_stdin)?;
            if !operator.is_empty() {
                user.role = state::Role::Operator;
                user.interfaces = interfaces;
            }
            st.users.push(user);
            st.save(path)?;
            println!("user {username} created; restart the service to load it");
        }
        UserCmd::Remove { username } => {
            let Some(u) = st.user(&username) else {
                bail!("user {username} not found");
            };
            if u.is_admin() && st.admin_count() == 1 {
                bail!("cannot remove the last administrator");
            }
            st.users.retain(|u| u.username != username);
            st.save(path)?;
            println!("user {username} removed; restart the service to close their sessions");
        }
    }
    Ok(())
}

fn init(path: &Path, a: InitArgs) -> Result<()> {
    if path.exists() && !a.force {
        bail!(
            "{} already exists (use --force to start over, or `cursus reset-admin`)",
            path.display()
        );
    }
    let mut settings = Settings {
        listen_port: a.port,
        nat: a.nat,
        ipv6: a.ipv6,
        ..Settings::default()
    };
    settings.vpn_cidr = a.vpn_cidr.parse().context("invalid --vpn-cidr")?;
    settings.vpn_cidr = settings.vpn_cidr.trunc();
    let endpoint = match a.endpoint {
        Some(e) if e == "auto" => {
            let ip = system::detect_public_ip().context(
                "cannot detect the public IP (ifconfig.me unreachable); pass --endpoint",
            )?;
            println!("Detected public IP: {ip}");
            ip
        }
        Some(e) => e,
        None if std::io::stdin().is_terminal() => {
            println!("Detecting the public IP (ifconfig.me)...");
            let guess = system::detect_public_ip().unwrap_or_else(|| {
                println!("Public IP not found, suggesting the LAN IP instead.");
                system::detect_net(&system::Sys::new(false), &settings).lan_ip
            });
            prompt(&format!(
                "Public endpoint (IP or FQDN clients will connect to) [{guess}]: "
            ))?
            .filter(|s| !s.is_empty())
            .unwrap_or(guess)
        }
        None => bail!("--endpoint is required in non-interactive mode"),
    };
    if endpoint.is_empty() {
        bail!("an endpoint is required");
    }
    settings.endpoint = endpoint;

    let kp = wg::generate_keypair();
    let mut st = State::new(kp.private, kp.public, settings);
    st.users.push(create_admin(&a.username, a.password_stdin)?);
    st.save(path)?;
    println!("\nState saved to {}", path.display());
    println!("Next: `cursus serve` (or `systemctl enable --now cursus`).");
    let s = &st.nets[0].settings;
    if !s.nat {
        let lan = system::detect_net(&system::Sys::new(false), s).lan_ip;
        println!(
            "\nRouted mode: clients keep their VPN IP. On your router add the static route\n    {}\nso replies find their way back.",
            system::route_hint(s, &lan)
        );
    }
    Ok(())
}

fn create_admin(username: &str, password_stdin: bool) -> Result<Admin> {
    let password = if password_stdin {
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        line.trim_end_matches(['\r', '\n']).to_string()
    } else {
        let p1 = rpassword::prompt_password(format!("Password for {username} (min 12 chars): "))?;
        let p2 = rpassword::prompt_password("Repeat password: ")?;
        if p1 != p2 {
            bail!("passwords do not match");
        }
        p1
    };
    auth::check_password_strength(&password)?;
    let secret = auth::generate_totp_secret();
    let url = auth::otpauth_url(&secret, username);
    println!("\nTwo-factor authentication is mandatory.");
    println!("Scan this QR code with your authenticator app (Aegis, Google Authenticator, ...):\n");
    if let Ok(code) = qrcode::QrCode::new(url.as_bytes()) {
        let qr = code
            .render::<qrcode::render::unicode::Dense1x2>()
            .dark_color(qrcode::render::unicode::Dense1x2::Light)
            .light_color(qrcode::render::unicode::Dense1x2::Dark)
            .build();
        println!("{qr}");
    }
    println!("Or enter this key manually: {secret}");
    println!("TOTP_SECRET={secret}");
    if !password_stdin && std::io::stdin().is_terminal() {
        loop {
            let code = prompt("Enter the 6-digit code to confirm: ")?.unwrap_or_default();
            if auth::verify_totp(&secret, &code, state::now()).is_some() {
                println!("Code OK.");
                break;
            }
            println!("Wrong code, try again (check the phone clock).");
        }
    }
    Ok(Admin {
        username: username.to_string(),
        password_hash: auth::hash_password(&password)?,
        totp_secret: secret,
        created_at: state::now(),
        role: state::Role::Admin,
        interfaces: Vec::new(),
        must_change_password: false,
        totp_pending: false,
    })
}

fn prompt(msg: &str) -> Result<Option<String>> {
    print!("{msg}");
    std::io::stdout().flush()?;
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line)? == 0 {
        return Ok(None);
    }
    Ok(Some(line.trim().to_string()))
}

fn serve(path: PathBuf, a: ServeArgs) -> Result<()> {
    let tls = if a.insecure_http {
        None
    } else {
        let dir = path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
            .join("tls");
        let cert = a.tls_cert.unwrap_or_else(|| dir.join("cert.pem"));
        let key = a.tls_key.unwrap_or_else(|| dir.join("key.pem"));
        let st = State::load(&path)?;
        let first = st
            .nets
            .first()
            .map(|n| n.settings.clone())
            .unwrap_or_default();
        let net = system::detect_net(&system::Sys::new(false), &first);
        let mut names = vec!["localhost".to_string(), "127.0.0.1".to_string()];
        for n in [first.endpoint.clone(), net.lan_ip, hostname()] {
            if !n.is_empty() && !names.contains(&n) {
                names.push(n);
            }
        }
        web::ensure_self_signed(&cert, &key, names)?;
        Some((cert, key))
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(web::serve(
        path,
        web::ServeOptions {
            listen: a.listen,
            redirect: (!a.no_redirect && !a.insecure_http).then_some(a.redirect_http),
            tls,
            apply: !a.no_apply,
            dry_run: false,
        },
    ))
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn doctor(path: &Path) -> Result<()> {
    let settings = State::load(path)
        .ok()
        .and_then(|s| s.nets.first().map(|n| n.settings.clone()))
        .unwrap_or_default();
    let checks = system::doctor(&system::Sys::new(false), &settings);
    let mut failed = 0;
    for c in &checks {
        if !c.ok {
            failed += 1;
        }
        println!(
            "[{}] {:<20} {}",
            if c.ok { " OK " } else { "WARN" },
            c.name,
            c.detail
        );
    }
    println!(
        "\n{}",
        if failed == 0 {
            "All checks passed."
        } else {
            "Some checks need attention."
        }
    );
    Ok(())
}

fn peer(path: &Path, cmd: PeerCmd) -> Result<()> {
    let mut st = State::load(path)?;
    match cmd {
        PeerCmd::List => {
            println!(
                "{:<20} {:<12} {:<15} {:<6} {:<8}",
                "NAME", "INTERFACE", "IP", "MODE", "ENABLED"
            );
            for n in &st.nets {
                for p in &n.peers {
                    let mode = match p.mode {
                        TunnelMode::Full => "full",
                        TunnelMode::Split => "split",
                    };
                    println!(
                        "{:<20} {:<12} {:<15} {:<6} {:<8}",
                        p.name,
                        n.name(),
                        p.ip,
                        mode,
                        p.enabled
                    );
                }
            }
        }
        PeerCmd::Add {
            name,
            split,
            dns,
            no_psk,
            extra,
        } => {
            let split_mode = split.is_some();
            let input = web::PeerInput {
                name: Some(name),
                mode: Some(if split_mode {
                    TunnelMode::Split
                } else {
                    TunnelMode::Full
                }),
                split_networks: split.or(extra.keep_private).map(|s| vec![s]),
                dns,
                preshared_key: Some(!no_psk),
                enabled: Some(true),
                ip: extra.ip,
                public_key: extra.public_key,
                description: extra.description,
                exclude_private: Some(extra.exclude_private),
                routed_networks: extra.routes.map(|r| vec![r]),
                restrict: Some(extra.restrict),
                keepalive: extra.keepalive,
                mtu: extra.mtu,
                endpoint: extra.endpoint,
                expires_at: extra.expires_at,
                table: extra.table,
                server_keepalive: extra.server_keepalive,
                interface: extra.interface,
                ..Default::default()
            };
            let p = web::new_peer(&st, &input)?;
            let iface = input
                .interface
                .clone()
                .unwrap_or_else(|| st.nets[0].name().to_string());
            let net = st.net_mut(&iface).context("unknown interface")?;
            net.peers.push(p.clone());
            print!("{}", wg::render_client_conf(net, &p));
            st.save(path)?;
            eprintln!("client added; run `cursus apply` (or use the web UI) to activate it");
        }
        PeerCmd::Show { name, interface } => {
            let (n, p) = st.find_peer(&name, interface.as_deref())?;
            print!("{}", wg::render_client_conf(n, p));
        }
        PeerCmd::Remove { name, interface } => {
            let iface = st
                .find_peer(&name, interface.as_deref())?
                .0
                .name()
                .to_string();
            if let Some(n) = st.net_mut(&iface) {
                n.peers.retain(|p| p.name != name);
            }
            st.save(path)?;
            println!("client {name} removed from {iface}; run `cursus apply` to enforce it");
        }
    }
    Ok(())
}

fn interface(path: &Path, cmd: IfaceCmd) -> Result<()> {
    let mut st = State::load(path)?;
    match cmd {
        IfaceCmd::List => {
            println!(
                "{:<12} {:<8} {:<18} {:<8} STATE",
                "INTERFACE", "PORT", "NETWORK", "CLIENTS"
            );
            for n in &st.nets {
                println!(
                    "{:<12} {:<8} {:<18} {:<8} {}",
                    n.name(),
                    n.settings.listen_port,
                    n.settings.vpn_cidr.to_string(),
                    n.peers.len(),
                    if n.enabled { "enabled" } else { "stopped" }
                );
            }
        }
        IfaceCmd::Add {
            name,
            port,
            vpn_cidr,
        } => {
            let net = web::new_interface(&st, &name, port, vpn_cidr.as_deref())?;
            println!(
                "interface {} created: udp {}, {}",
                net.name(),
                net.settings.listen_port,
                net.settings.vpn_cidr
            );
            st.nets.push(net);
            st.save(path)?;
            eprintln!("run `cursus apply` (or restart the service) to bring it up");
        }
        IfaceCmd::Remove { name } => {
            let net = st.net(&name).context("unknown interface")?.clone();
            if st.nets.len() == 1 {
                bail!("cannot remove the last interface");
            }
            if !net.peers.is_empty() {
                bail!(
                    "{name} still has {} client(s): remove them first",
                    net.peers.len()
                );
            }
            system::teardown_net(&system::Sys::new(false), &net)?;
            st.nets.retain(|n| n.name() != name);
            st.save(path)?;
            println!("interface {name} removed");
        }
        IfaceCmd::Stop { name } => {
            let net = st.net_mut(&name).context("unknown interface")?;
            net.enabled = false;
            let net = net.clone();
            st.save(path)?;
            system::teardown_net(&system::Sys::new(false), &net)?;
            println!("interface {name} stopped");
        }
        IfaceCmd::Start { name } => {
            st.net_mut(&name).context("unknown interface")?.enabled = true;
            st.save(path)?;
            println!("interface {name} enabled; run `cursus apply` (or restart the service) to bring it up");
        }
    }
    Ok(())
}

fn self_update(check_only: bool) -> Result<()> {
    let info = update::check();
    if let Some(e) = info.error {
        bail!("update check failed: {e}");
    }
    let latest = info.latest.unwrap_or_default();
    if !info.available {
        println!(
            "cursus {} is up to date (latest release: {latest})",
            info.current
        );
        return Ok(());
    }
    println!("new version available: {} -> {latest}", info.current);
    if check_only {
        return Ok(());
    }
    let exe = update::executable_path()?;
    let v = update::install_latest(&exe)?;
    println!("installed cursus {v} at {}", exe.display());
    println!(
        "restart the service to use it: systemctl restart cursus (or rc-service cursus restart)"
    );
    Ok(())
}

fn cluster_cmd(path: &Path, cmd: ClusterCmd) -> Result<()> {
    let st = State::load(path)?;
    match cmd {
        ClusterCmd::Check => {
            // Used by keepalived: give up the virtual IP when an interface is gone.
            let sys = system::Sys::new(false);
            for n in st.nets.iter().filter(|n| n.enabled) {
                if !system::interface_up(&sys, n.name()) {
                    bail!("interface {} is down", n.name());
                }
            }
            Ok(())
        }
        ClusterCmd::Status => {
            let Some(c) = st.cluster else {
                println!("high availability: off");
                return Ok(());
            };
            let sys = system::Sys::new(false);
            println!("role:        {:?}", c.role);
            println!("other node:  {}", c.peer_url);
            match c.vip {
                Some(v) => println!(
                    "virtual IP:  {v} ({})",
                    if system::holds_vip(&sys, &v) {
                        "held by this node"
                    } else {
                        "on the other node"
                    }
                ),
                None => println!("virtual IP:  none"),
            }
            println!(
                "last sync:   {}",
                if c.last_sync == 0 {
                    "never".to_string()
                } else {
                    format!("{} (unix time)", c.last_sync)
                }
            );
            if let Some(e) = c.last_error {
                println!("last error:  {e}");
            }
            Ok(())
        }
    }
}
