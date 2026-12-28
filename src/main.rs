use dell_multi_fan_controller::audit::AuditLogger;
use dell_multi_fan_controller::auth::AuthManager;
use dell_multi_fan_controller::baseline::BaselineStore;
use dell_multi_fan_controller::calibrate::{
    parse_steps_csv, run_fan_calibration, CalibrationManager, CalibrationOptions, CalibrationState,
    DEFAULT_CALIBRATION_STEPS, DEFAULT_SETTLE_SECONDS, HARD_MIN_DUTY_PCT,
};
use dell_multi_fan_controller::chassis::{
    poll_chassis_health_if_due, ChassisHealthEvent, ChassisHealthSnapshot, ChassisPollState,
};
use dell_multi_fan_controller::config::{
    load_config, load_config_metadata_only, mqtt_config_from_env, BmcVendor, ControllerConfig,
    FanBand, HaRole, MqttConfig, SecretString, ServerConfig, ThermalGroupsConfig,
};
use dell_multi_fan_controller::controller::{
    apply_shutdown_safety_parallel, control_server_coordinated, initial_state, log_line,
    mark_state_for_reinit, timestamp_now, DebugLogger, GroupPrecoolRequest, ServerState,
    ThermalGroupCoordinator,
};
use dell_multi_fan_controller::discovery::scan_subnet;
use dell_multi_fan_controller::external::{spawn_http_sensor_poller, ExternalTempStore};
use dell_multi_fan_controller::ha::{probe_primary_healthz, HaCoordinator, HaTransition};
use dell_multi_fan_controller::ipmi::{apply_bmc_dynamic, IpmitoolRunner};
use dell_multi_fan_controller::mqtt::{spawn_mqtt_client_full, MqttPublisher};
use dell_multi_fan_controller::probe::run_probe;
use dell_multi_fan_controller::redfish::{
    patch_dell_redfish_thermal_profile, CurlRedfishRunner, DellFanSpeedOffset, DellThermalProfile,
};
use dell_multi_fan_controller::schedule::OverrideStore;
use dell_multi_fan_controller::settings::{
    is_config_dir_writable, SecretFileWatchState, SettingsStore,
};
use dell_multi_fan_controller::summary::summarize_log_path;
use dell_multi_fan_controller::syslog::{spawn_syslog_forwarder, SyslogSender};
use dell_multi_fan_controller::telemetry::{TelemetryState, TimelineEvent};
use dell_multi_fan_controller::web::{
    build_demo_audit_logger, build_demo_fixture, spawn_web_server, tick_demo_state_with_overrides,
    WebAuthRuntimeConfig, WebContext,
};
use dell_multi_fan_controller::webhooks::{
    send_test_webhooks, spawn_webhook_dispatcher_live, AlertEvent, WebhookDispatcher,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn now_epoch_seconds() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

fn wait_interruptible(duration: Duration, stop_flag: &AtomicBool, wake: &(Mutex<bool>, Condvar)) {
    let (lock, cvar) = wake;
    let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    if stop_flag.load(Ordering::SeqCst) || *guard {
        return;
    }
    let _ = cvar.wait_timeout_while(guard, duration, |stopped| {
        !*stopped && !stop_flag.load(Ordering::SeqCst)
    });
}

fn parse_env_bool(key: &str) -> Option<bool> {
    let raw = std::env::var(key).ok()?;
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn install_signal_handler(
    stop_requested: &Arc<AtomicBool>,
    wake_pair: &Arc<(Mutex<bool>, Condvar)>,
) {
    let stop_flag = Arc::clone(stop_requested);
    let wake = Arc::clone(wake_pair);
    if let Err(err) = ctrlc::set_handler(move || {
        stop_flag.store(true, Ordering::SeqCst);
        let (lock, cvar) = &*wake;
        if let Ok(mut stopped) = lock.lock() {
            *stopped = true;
            cvar.notify_all();
        }
    }) {
        log_line(&format!(
            "Warning: unable to register signal handler: {err}"
        ));
    }
}

fn print_help() {
    let name = env!("CARGO_PKG_NAME");
    let ver = env!("CARGO_PKG_VERSION");
    println!(
        "{name} {ver}\n\n\
Usage:\n  \
  {name} [--config <path>] [--check-config] [--no-web-ui] [--web-ui-bind <addr>]\n  \
  {name} --healthcheck [--config <path>] [--web-ui-bind <addr>]\n  \
  {name} --test-webhooks [--config <path>]\n  \
  {name} --probe [--config <path>] [--server <name>] [--generate-config]\n  \
  IPMI_PASSWORD='<password>' {name} --probe-host <host> [--probe-user <user>] [--probe-vendor dell|supermicro|generic] [--probe-timeout <sec>] [--generate-config]\n  \
  {name} --calibrate <server_name> [--config <path>] [--steps 15,25,40,60,80] [--settle-seconds 20] [--min-pct 10]\n  \
  {name} --rotate-credentials <server_name> [--config <path>]\n  \
  {name} --discover <cidr> [--insecure-tls] [--json]\n  \
  {name} --summarize-log <path> [--config <path>]\n  \
  {name} --demo-ui [--web-ui-bind <addr>]\n\n\
Options:\n  \
  --config <path>          Path to servers.json (default: $CONFIG_PATH or /app/config/servers.json)\n  \
  --check-config           Validate configuration and exit without contacting iDRAC hosts\n  \
  --healthcheck            Probe local /healthz loop-liveness endpoint for Docker HEALTHCHECK\n  \
  --test-webhooks          Send a test alert to every enabled webhook and exit\n  \
  --no-web-ui              Disable the built-in Web UI (or set WEB_UI_ENABLED=false)\n  \
  --web-ui-bind <addr>     Web UI listen address (default: 0.0.0.0:8080 or $WEB_UI_BIND)\n  \
  --demo-ui                Run the Web UI locally with simulated Dell servers (no iDRAC required)\n  \
  --probe                  Run read-only scrubbed hardware probe for servers in servers.json\n  \
  --server <name>          Limit --probe to one server name from servers.json\n  \
  --probe-host <host>      Run standalone read-only scrubbed probe (reads password from $IPMI_PASSWORD)\n  \
  --probe-user <user>      BMC/iDRAC username for --probe-host (default: root)\n  \
  --probe-vendor <vendor>  BMC vendor for --probe-host: dell (default), supermicro, or generic\n  \
  --probe-timeout <sec>    Per-command IPMI timeout in seconds for --probe-host (default: 20)\n  \
  --generate-config        Emit a starter servers.json server snippet alongside --probe / --probe-host\n  \
  --calibrate <server>     Sweep fan duty steps on one active Dell/Supermicro IPMI server to discover RPM/Watts knee & guards\n  \
  --steps <csv>            Comma-separated duty % steps for --calibrate (default: 15,25,40,60,80)\n  \
  --settle-seconds <sec>   Seconds to settle at each calibration step (default: 20)\n  \
  --min-pct <pct>          Explicit minimum duty % floor for CLI --calibrate (default: 10)\n  \
  --rotate-credentials <s> Rotate dedicated Dell iDRAC IPMI user password with verify-before-swap (optional $IDRAC_ROOT_PASSWORD for USER accounts)\n  \
  --discover <cidr>        Scan a private/RFC 5737 IPv4 subnet (max /24) for IPMI (UDP 623) and Redfish BMCs\n  \
  --insecure-tls           Skip TLS certificate verification during --discover Redfish root probing\n  \
  --json                   Emit machine-readable JSON output for --discover\n  \
  --summarize-log <path>   Summarize JSONL fan history (incl. rotated backups) into scrubbed Markdown\n  \
  -V, --version            Print version and exit\n  \
  -h, --help               Print this help message"
    );
}

fn local_healthcheck_url(bind_addr: &str) -> String {
    let trimmed = bind_addr.trim();
    let target = if let Some(rest) = trimmed.strip_prefix("0.0.0.0:") {
        format!("127.0.0.1:{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("[::]:") {
        format!("[::1]:{rest}")
    } else if let Some(rest) = trimmed.strip_prefix(':') {
        format!("127.0.0.1:{rest}")
    } else {
        trimmed.to_string()
    };
    format!("http://{target}/healthz")
}

fn run_healthcheck(config_path: &Path, cli_bind: Option<String>, cli_no_web_ui: bool) -> ExitCode {
    let meta = load_config_metadata_only(config_path).ok();
    let web_ui_enabled = if cli_no_web_ui {
        false
    } else if let Some(env_enabled) = parse_env_bool("WEB_UI_ENABLED") {
        env_enabled
    } else {
        meta.as_ref().is_none_or(|(c, _)| c.web_ui_enabled)
    };

    if !web_ui_enabled {
        // Headless container: verify ipmitool binary is present on PATH.
        let ok = std::process::Command::new("ipmitool")
            .arg("-V")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok();
        return if ok {
            ExitCode::SUCCESS
        } else {
            eprintln!("Healthcheck failed: headless mode and ipmitool is unavailable");
            ExitCode::FAILURE
        };
    }

    let bind = cli_bind
        .or_else(|| {
            std::env::var("WEB_UI_BIND")
                .ok()
                .filter(|v| !v.trim().is_empty())
        })
        .or_else(|| meta.map(|(c, _)| c.web_ui_bind))
        .unwrap_or_else(|| "127.0.0.1:8080".to_string());

    let url = local_healthcheck_url(&bind);
    match probe_primary_healthz(&url, Duration::from_secs(3)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Healthcheck failed ({url}): {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_test_webhooks(config_path: &Path) -> ExitCode {
    let (ctrl, _servers) = match load_config(config_path) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("Fatal config error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let results = send_test_webhooks(&ctrl.webhooks);
    if results.is_empty() {
        eprintln!(
            "No enabled webhooks configured in '{}'.",
            config_path.display()
        );
        return ExitCode::FAILURE;
    }
    let mut all_ok = true;
    for (name, res) in results {
        match res {
            Ok(code) => println!("[OK] webhook '{name}' delivered (HTTP {code})"),
            Err(err) => {
                eprintln!("[FAIL] webhook '{name}': {err}");
                all_ok = false;
            }
        }
    }
    if all_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn run_demo_ui(cli_bind: Option<String>) -> ExitCode {
    let (ctrl, servers, state) = build_demo_fixture();
    let bind_addr = cli_bind
        .or_else(|| std::env::var("WEB_UI_BIND").ok())
        .unwrap_or_else(|| "127.0.0.1:8080".to_string());

    let demo_mqtt = match mqtt_config_from_env(&|k| std::env::var(k).ok()) {
        Ok(mut cfg) => {
            if let Some(ref mut m) = cfg {
                if std::env::var("MQTT_CLIENT_ID")
                    .ok()
                    .is_none_or(|v| v.trim().is_empty())
                {
                    m.client_id = "dell-multi-fan-controller-demo".to_string();
                }
            }
            cfg
        }
        Err(err) => {
            log_line(&format!("Fatal demo MQTT configuration error: {err}"));
            return ExitCode::FAILURE;
        }
    };

    let stop_requested = Arc::new(AtomicBool::new(false));
    let wake_pair = Arc::new((Mutex::new(false), Condvar::new()));
    install_signal_handler(&stop_requested, &wake_pair);

    let override_store = OverrideStore::new();
    let emergency_thresholds: HashMap<String, i32> = servers
        .iter()
        .map(|s| (s.name.clone(), s.emergency_threshold_c))
        .collect();

    let (mqtt_publisher, mqtt_handle) = if let Some(mqtt_cfg) = demo_mqtt {
        log_line(&format!(
            "Demo MQTT publishing enabled -> {}:{} (prefix '{}', allow_control={})",
            mqtt_cfg.host, mqtt_cfg.port, mqtt_cfg.topic_prefix, mqtt_cfg.allow_control
        ));
        let (pub_handle, thread_handle) = spawn_mqtt_client_full(
            mqtt_cfg,
            servers.clone(),
            Arc::clone(&stop_requested),
            Arc::new(AtomicBool::new(true)),
            None,
            Some(override_store.clone()),
            ctrl.override_ttl_minutes,
        );
        (Some(pub_handle), Some(thread_handle))
    } else {
        (None, None)
    };

    let telemetry = Arc::new(RwLock::new(state));
    let mut ctx = WebContext::read_only(Arc::clone(&telemetry), Arc::new(servers), 20, true);
    ctx.override_store = Some(override_store.clone());
    ctx.audit = Some(build_demo_audit_logger());
    ctx.stop_flag = Some(Arc::clone(&stop_requested));
    let ctx = Arc::new(ctx);

    let (bound_addr, web_handle) =
        match spawn_web_server(&bind_addr, ctx, Arc::clone(&stop_requested)) {
            Ok(res) => res,
            Err(err) => {
                log_line(&format!("Fatal Web UI error: {err}"));
                stop_requested.store(true, Ordering::SeqCst);
                if let Some(h) = mqtt_handle {
                    let _ = h.join();
                }
                return ExitCode::FAILURE;
            }
        };

    log_line(&format!(
        "Demo Web UI running at http://{bound_addr} (simulated Dell servers, no IPMI calls). Press Ctrl+C to stop."
    ));

    // Publish initial demo snapshots immediately if MQTT is enabled.
    if let Some(ref pub_handle) = mqtt_publisher {
        if let Ok(mut guard) = telemetry.write() {
            let snaps = tick_demo_state_with_overrides(&mut guard, 0, Some(&override_store));
            for (srv_name, snap) in snaps {
                let thresh = emergency_thresholds.get(&srv_name).copied().unwrap_or(72);
                pub_handle.publish_tick(&srv_name, &snap, thresh);
            }
        }
    }

    let mut tick = 1u64;
    while !stop_requested.load(Ordering::SeqCst) {
        wait_interruptible(Duration::from_secs(5), &stop_requested, &wake_pair);
        if stop_requested.load(Ordering::SeqCst) {
            break;
        }
        if let Ok(mut guard) = telemetry.write() {
            let snaps = tick_demo_state_with_overrides(&mut guard, tick, Some(&override_store));
            if let Some(ref pub_handle) = mqtt_publisher {
                for (srv_name, snap) in snaps {
                    let thresh = emergency_thresholds.get(&srv_name).copied().unwrap_or(72);
                    pub_handle.publish_tick(&srv_name, &snap, thresh);
                }
            }
        }
        tick += 1;
    }

    let _ = web_handle.join();
    if let Some(h) = mqtt_handle {
        let _ = h.join();
    }
    log_line("Demo Web UI stopped.");
    ExitCode::SUCCESS
}

enum WaitConfigOutcome {
    Ready(Box<ControllerConfig>, Vec<ServerConfig>),
    Shutdown,
    Fatal,
}

#[allow(clippy::too_many_arguments)]
fn wait_for_initial_config(
    config_path: &Path,
    cli_web_ui_bind: Option<&str>,
    auth_manager: &Arc<AuthManager>,
    settings_store: &Arc<SettingsStore>,
    audit_logger: &Arc<AuditLogger>,
    reload_requested: &Arc<AtomicBool>,
    stop_requested: &Arc<AtomicBool>,
    wake_pair: &Arc<(Mutex<bool>, Condvar)>,
) -> WaitConfigOutcome {
    let bind_addr = cli_web_ui_bind
        .map(str::to_string)
        .or_else(|| {
            std::env::var("WEB_UI_BIND")
                .ok()
                .filter(|v| !v.trim().is_empty())
        })
        .unwrap_or_else(|| "0.0.0.0:8080".to_string());

    let mut init_tel = TelemetryState::awaiting_config(config_path, now_epoch_seconds());
    init_tel.settings_writable = settings_store.is_writable();
    init_tel.auth_configured = auth_manager.is_configured();
    init_tel.encryption_at_rest = settings_store.encryption_at_rest();
    let telemetry = Arc::new(RwLock::new(init_tel));
    let setup_web_stop = Arc::new(AtomicBool::new(false));
    let mut ctx = WebContext::read_only(Arc::clone(&telemetry), Arc::new(Vec::new()), 20, false);
    ctx.stop_flag = Some(Arc::clone(&setup_web_stop));
    ctx.auth = Some(Arc::clone(auth_manager));
    ctx.settings = Some(Arc::clone(settings_store));
    ctx.audit = Some(Arc::clone(audit_logger));
    ctx.reload_requested = Some(Arc::clone(reload_requested));
    ctx.reload_wake = Some(Arc::clone(wake_pair));

    let (bound_addr, setup_web_handle) =
        match spawn_web_server(&bind_addr, Arc::new(ctx), Arc::clone(&setup_web_stop)) {
            Ok(res) => res,
            Err(err) => {
                log_line(&format!("Fatal Setup Web UI error: {err}"));
                return WaitConfigOutcome::Fatal;
            }
        };

    log_line(&format!(
        "Config file '{}' not found — starting Web UI in First-Time Setup mode on http://{bound_addr} (writable={}). Complete the Setup Wizard or save servers.json in the mounted config directory; the controller will start automatically.",
        config_path.display(),
        settings_store.is_writable()
    ));

    let mut last_logged_error: Option<String> = None;

    while !stop_requested.load(Ordering::SeqCst) {
        if !reload_requested.swap(false, Ordering::SeqCst) {
            wait_interruptible(Duration::from_secs(5), stop_requested, wake_pair);
            if let Ok(mut guard) = wake_pair.0.lock() {
                if !stop_requested.load(Ordering::SeqCst) {
                    *guard = false;
                }
            }
        }
        if stop_requested.load(Ordering::SeqCst) {
            break;
        }
        if !config_path.exists() {
            if last_logged_error.is_some() {
                last_logged_error = None;
                if let Ok(mut guard) = telemetry.write() {
                    guard.set_awaiting_config_error(None);
                }
            }
            continue;
        }

        match load_config(config_path) {
            Ok((ctrl, servers)) => {
                if servers.iter().any(|s| s.enabled) {
                    log_line(&format!(
                        "Detected valid configuration at '{}' — transitioning from Setup Mode to active fan control.",
                        config_path.display()
                    ));
                    setup_web_stop.store(true, Ordering::SeqCst);
                    let _ = setup_web_handle.join();
                    return WaitConfigOutcome::Ready(Box::new(ctrl), servers);
                }
                let msg =
                    "Configuration loaded, but no servers have \"enabled\": true.".to_string();
                if last_logged_error.as_deref() != Some(msg.as_str()) {
                    log_line(&format!("Setup Mode waiting: {msg}"));
                    last_logged_error = Some(msg.clone());
                }
                if let Ok(mut guard) = telemetry.write() {
                    guard.set_awaiting_config_error(Some(msg));
                }
            }
            Err(err) => {
                if last_logged_error.as_deref() != Some(err.as_str()) {
                    log_line(&format!(
                        "Setup Mode config validation error (will retry automatically): {err}"
                    ));
                    last_logged_error = Some(err.clone());
                }
                if let Ok(mut guard) = telemetry.write() {
                    guard.set_awaiting_config_error(Some(err));
                }
            }
        }
    }

    setup_web_stop.store(true, Ordering::SeqCst);
    let _ = setup_web_handle.join();
    log_line("Shutdown requested while awaiting initial configuration. Exiting cleanly.");
    WaitConfigOutcome::Shutdown
}

fn run_standalone_probe(
    host: String,
    user: String,
    vendor: BmcVendor,
    timeout_seconds: u64,
    generate_config: bool,
) -> ExitCode {
    let password = match std::env::var("IPMI_PASSWORD") {
        Ok(val) if !val.is_empty() => SecretString::new(val),
        _ => {
            eprintln!(
                "Error: IPMI_PASSWORD environment variable must be set and non-empty for --probe-host."
            );
            return ExitCode::FAILURE;
        }
    };

    let server = ServerConfig {
        name: "probe".to_string(),
        bmc_vendor: vendor,
        idrac_host: host.clone(),
        idrac_username: user.clone(),
        idrac_password: password,
        command_timeout_seconds: Some(timeout_seconds),
        auto_damp_hunting: false,
        fan_curve: vec![FanBand {
            temp_gte_c: 0,
            fan_pct: 20,
        }],
        ..ServerConfig::default()
    };

    eprintln!(
        "Running read-only scrubbed hardware probe (vendor={}, timeout={timeout_seconds}s)...",
        vendor.as_str()
    );
    let runner = IpmitoolRunner::default();
    let report = run_probe(&runner, &server, timeout_seconds);

    if !report.has_any_data() {
        eprintln!(
            "Error: all read-only IPMI probe commands failed. Verify iDRAC reachability, IPMI-over-LAN, and credentials."
        );
        return ExitCode::FAILURE;
    }

    if generate_config {
        println!("{}", report.to_starter_config_json("192.0.2.10", &user));
        eprintln!(
            "\nStarter servers.json entry generated (replace '192.0.2.10' with your iDRAC IP and set IDRAC_PW_HOST_01)."
        );
    } else {
        print!("{}", report.to_markdown("Host #1"));
        eprintln!(
            "\nProbe complete. Please review the scrubbed Markdown above before pasting into a GitHub Hardware Compatibility Report."
        );
    }
    ExitCode::SUCCESS
}

fn run_config_probe(
    config_path: &Path,
    server_filter: Option<&str>,
    generate_config: bool,
) -> ExitCode {
    let (controller_config, servers) = match load_config(config_path) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("Fatal config error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let targets: Vec<ServerConfig> = if let Some(filter_name) = server_filter {
        let matched: Vec<_> = servers
            .into_iter()
            .filter(|s| s.name == filter_name)
            .collect();
        if matched.is_empty() {
            eprintln!("Error: server '{filter_name}' not found in configuration.");
            return ExitCode::FAILURE;
        }
        matched
    } else {
        servers.into_iter().filter(|s| s.enabled).collect()
    };

    if targets.is_empty() {
        eprintln!("Error: no enabled servers found to probe.");
        return ExitCode::FAILURE;
    }

    let runner = IpmitoolRunner::default();
    let mut any_succeeded = false;

    for (idx, server) in targets.iter().enumerate() {
        let host_label = format!("Host #{}", idx + 1);
        let timeout = server.effective_timeout(controller_config.command_timeout_seconds);
        eprintln!(
            "Running read-only scrubbed hardware probe for {} (timeout={}s)...",
            host_label, timeout
        );
        let report = run_probe(&runner, server, timeout);
        if report.has_any_data() {
            any_succeeded = true;
        }
        if idx > 0 {
            println!("\n---\n");
        }
        if generate_config {
            println!(
                "{}",
                report.to_starter_config_json("192.0.2.10", &server.idrac_username)
            );
        } else {
            print!("{}", report.to_markdown(&host_label));
        }
    }

    if !any_succeeded {
        eprintln!(
            "Error: all read-only IPMI probe commands failed. Verify iDRAC reachability, IPMI-over-LAN, and credentials."
        );
        return ExitCode::FAILURE;
    }

    if !generate_config {
        eprintln!(
            "\nProbe complete. Please review the scrubbed Markdown above before pasting into a GitHub Hardware Compatibility Report."
        );
    }
    ExitCode::SUCCESS
}

fn run_log_summary(log_path: &Path, config_path: Option<&Path>) -> ExitCode {
    let summary = match summarize_log_path(log_path) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let (ctrl_opt, servers) = match config_path {
        Some(cfg) => match load_config_metadata_only(cfg) {
            Ok((ctrl, servers)) => (Some(ctrl), Some(servers)),
            Err(err) => {
                eprintln!("Warning: unable to load curve profiles from config: {err}");
                (None, None)
            }
        },
        None => (None, None),
    };

    let baseline_drift = BaselineStore::open_sibling_for_log(log_path)
        .or_else(|| {
            ctrl_opt
                .as_ref()
                .map(|c| c.effective_baselines_path())
                .filter(|p| p.is_file())
                .map(|p| BaselineStore::open(Some(p)))
        })
        .map(|bs| bs.evaluate_all(now_epoch_seconds()));

    print!(
        "{}",
        summary.to_markdown_with_drift(servers.as_deref(), baseline_drift.as_ref())
    );
    eprintln!(
        "\nSummary complete ({} host(s), {} events). Please review before sharing publicly.",
        summary.host_count(),
        summary.parsed_events
    );
    ExitCode::SUCCESS
}

fn run_cli_calibrate(
    config_path: &Path,
    server_name: &str,
    steps_csv: Option<&str>,
    settle_seconds: u64,
    min_pct: u8,
) -> ExitCode {
    let (ctrl, servers) = match load_config(config_path) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("Fatal config error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let Some(target) = servers.into_iter().find(|s| s.name == server_name) else {
        eprintln!("Error: server '{server_name}' not found in configuration.");
        return ExitCode::FAILURE;
    };
    let steps = match steps_csv {
        Some(csv) => match parse_steps_csv(csv, min_pct) {
            Ok(v) => v,
            Err(err) => {
                eprintln!("Fatal CLI error: --steps: {err}");
                return ExitCode::FAILURE;
            }
        },
        None => DEFAULT_CALIBRATION_STEPS.to_vec(),
    };
    let opts = match (CalibrationOptions {
        steps,
        settle_seconds,
        min_duty_floor: min_pct,
    })
    .validate()
    {
        Ok(o) => o,
        Err(err) => {
            eprintln!("Fatal CLI error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let stop_requested = Arc::new(AtomicBool::new(false));
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let wake_pair = Arc::new((Mutex::new(false), Condvar::new()));
    install_signal_handler(&stop_requested, &wake_pair);

    let runner = IpmitoolRunner::with_stop_flag(Arc::clone(&stop_requested));
    let timeout = target.effective_timeout(ctrl.command_timeout_seconds);
    eprintln!(
        "Starting fan calibration for '{}' (vendor={}, steps={:?}, settle={}s, abort>={}C)...",
        target.name,
        target.bmc_vendor.as_str(),
        opts.steps,
        opts.settle_seconds,
        target.emergency_threshold_c - 5
    );

    let audit = AuditLogger::new(
        Some(ctrl.effective_audit_log_path()),
        ctrl.audit_log_max_bytes(),
    );
    audit.record_with_role(
        "cli",
        Some("admin"),
        "local",
        "calibrate.start",
        &target.name,
        "ok",
        &format!(
            "CLI fan calibration started (steps={:?}, settle={}s)",
            opts.steps, opts.settle_seconds
        ),
    );

    match run_fan_calibration(
        &runner,
        &target,
        &opts,
        timeout,
        &cancel_flag,
        &stop_requested,
        |st| {
            if let Some(last) = st.samples.last() {
                eprintln!(
                    "  [step {}/{}] {}% -> avg={} RPM (min={}, max={}) CPU={}C watts={}",
                    st.current_step_index,
                    st.total_steps,
                    last.duty_pct,
                    last.avg_rpm,
                    last.min_rpm,
                    last.max_rpm,
                    last.cpu_temp_c,
                    last.power_watts
                        .map_or_else(|| "--".to_string(), |w| format!("{w}W"))
                );
            }
        },
    ) {
        Ok(final_status) => {
            let (act, res_str) = match final_status.state {
                CalibrationState::Completed => ("calibrate.finish", "ok"),
                CalibrationState::Cancelled => ("calibrate.abort", "ok"),
                _ => ("calibrate.abort", "error"),
            };
            audit.record_with_role(
                "cli",
                Some("admin"),
                "local",
                act,
                &target.name,
                res_str,
                final_status
                    .abort_reason
                    .as_deref()
                    .unwrap_or("CLI fan calibration completed"),
            );
            print!("{}", final_status.to_cli_report());
            if final_status.state == CalibrationState::Completed {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            audit.record_with_role(
                "cli",
                Some("admin"),
                "local",
                "calibrate.abort",
                &target.name,
                "error",
                &err,
            );
            eprintln!("Calibration error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_cli_rotate_credentials(config_path: &Path, server_name: &str) -> ExitCode {
    let config_writable = is_config_dir_writable(config_path);
    if !config_writable {
        eprintln!(
            "Error: config directory for '{}' is not writable; cannot persist rotated secret.",
            config_path.display()
        );
        return ExitCode::FAILURE;
    }
    let ctrl_meta = load_config_metadata_only(config_path).ok().map(|(c, _)| c);
    let audit = ctrl_meta
        .as_ref()
        .map(|c| AuditLogger::new(Some(c.effective_audit_log_path()), c.audit_log_max_bytes()));

    let store = SettingsStore::new(config_path.to_path_buf(), true);
    let runner = IpmitoolRunner::default();
    let root_user = std::env::var("IDRAC_ROOT_USERNAME")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "root".to_string());
    let root_pw = std::env::var("IDRAC_ROOT_PASSWORD")
        .ok()
        .filter(|v| !v.is_empty());
    let root_creds = root_pw.as_deref().map(|pw| (root_user.as_str(), pw));

    match store.rotate_server_password(&runner, server_name, root_creds, None) {
        Ok((outcome, _view)) => {
            if let Some(ref a) = audit {
                a.record_with_role(
                    "cli",
                    Some("admin"),
                    "local",
                    "settings.rotate_password",
                    server_name,
                    "ok",
                    &format!(
                        "CLI rotated dedicated IPMI password for '{}' (slot {}, verified={})",
                        outcome.username, outcome.slot, outcome.verified
                    ),
                );
            }
            println!(
                "[OK] Rotated dedicated iDRAC IPMI password for '{}' (user='{}', slot={}, verified={}, rotated_at={})",
                outcome.server,
                outcome.username,
                outcome.slot,
                outcome.verified,
                outcome.secret_rotated_at
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            if let Some(ref a) = audit {
                a.record_with_role(
                    "cli",
                    Some("admin"),
                    "local",
                    "settings.rotate_password",
                    server_name,
                    "error",
                    &err,
                );
            }
            eprintln!("[FAIL] Credential rotation failed for '{server_name}': {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_cli_discover(cidr: &str, insecure_tls: bool, as_json: bool) -> ExitCode {
    let stop_requested = Arc::new(AtomicBool::new(false));
    let wake_pair = Arc::new((Mutex::new(false), Condvar::new()));
    install_signal_handler(&stop_requested, &wake_pair);

    if !as_json {
        eprintln!(
            "Scanning subnet '{cidr}' for IPMI (UDP 623) & Redfish (/redfish/v1) BMCs (insecure_tls={insecure_tls})..."
        );
    }
    match scan_subnet(cidr, insecure_tls, Some(&stop_requested)) {
        Ok(report) => {
            if as_json {
                match serde_json::to_string_pretty(&report) {
                    Ok(txt) => println!("{txt}"),
                    Err(err) => {
                        eprintln!("Failed serializing discovery JSON: {err}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                print!("{}", report.to_markdown());
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Discovery error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut check_only = false;
    let mut healthcheck_only = false;
    let mut test_webhooks_only = false;
    let mut probe_config = false;
    let mut generate_config = false;
    let mut probe_server_filter: Option<String> = None;
    let mut probe_host: Option<String> = None;
    let mut probe_user = "root".to_string();
    let mut probe_vendor = BmcVendor::Dell;
    let mut probe_timeout: u64 = 20;
    let mut calibrate_server: Option<String> = None;
    let mut calibrate_steps: Option<String> = None;
    let mut calibrate_settle: u64 = DEFAULT_SETTLE_SECONDS;
    let mut calibrate_min_pct: u8 = HARD_MIN_DUTY_PCT;
    let mut rotate_server: Option<String> = None;
    let mut discover_cidr: Option<String> = None;
    let mut discover_insecure_tls = false;
    let mut discover_json = false;
    let mut summarize_log: Option<PathBuf> = None;
    let mut cli_config_path: Option<PathBuf> = None;
    let mut cli_no_web_ui = false;
    let mut cli_web_ui_bind: Option<String> = None;
    let mut demo_ui = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-V" | "--version" => {
                println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "-h" | "--help" => {
                print_help();
                return ExitCode::SUCCESS;
            }
            "--check-config" => {
                check_only = true;
            }
            "--healthcheck" => {
                healthcheck_only = true;
            }
            "--test-webhooks" => {
                test_webhooks_only = true;
            }
            "--generate-config" => {
                generate_config = true;
            }
            "--no-web-ui" => {
                cli_no_web_ui = true;
            }
            "--web-ui-bind" => {
                i += 1;
                if let Some(val) = args.get(i) {
                    cli_web_ui_bind = Some(val.clone());
                } else {
                    eprintln!("Fatal CLI error: --web-ui-bind requires host:port");
                    return ExitCode::FAILURE;
                }
            }
            "--demo-ui" => {
                demo_ui = true;
            }
            "--probe" => {
                probe_config = true;
            }
            "--server" => {
                i += 1;
                if let Some(val) = args.get(i) {
                    probe_server_filter = Some(val.clone());
                } else {
                    eprintln!("Fatal CLI error: --server requires a server name");
                    return ExitCode::FAILURE;
                }
            }
            "--probe-host" => {
                i += 1;
                if let Some(val) = args.get(i) {
                    probe_host = Some(val.clone());
                } else {
                    eprintln!("Fatal CLI error: --probe-host requires an iDRAC host or IP");
                    return ExitCode::FAILURE;
                }
            }
            "--probe-user" => {
                i += 1;
                if let Some(val) = args.get(i) {
                    probe_user = val.clone();
                } else {
                    eprintln!("Fatal CLI error: --probe-user requires a username");
                    return ExitCode::FAILURE;
                }
            }
            "--probe-vendor" => {
                i += 1;
                match args.get(i).map(|v| BmcVendor::parse(v)) {
                    Some(Ok(v)) => probe_vendor = v,
                    Some(Err(err)) => {
                        eprintln!("Fatal CLI error: --probe-vendor: {err}");
                        return ExitCode::FAILURE;
                    }
                    None => {
                        eprintln!(
                            "Fatal CLI error: --probe-vendor requires 'dell', 'supermicro', or 'generic'"
                        );
                        return ExitCode::FAILURE;
                    }
                }
            }
            "--probe-timeout" => {
                i += 1;
                match args.get(i).and_then(|v| v.parse::<u64>().ok()) {
                    Some(t) if t >= 1 => probe_timeout = t,
                    _ => {
                        eprintln!(
                            "Fatal CLI error: --probe-timeout requires an integer >= 1 (seconds)"
                        );
                        return ExitCode::FAILURE;
                    }
                }
            }
            "--calibrate" => {
                i += 1;
                if let Some(val) = args.get(i) {
                    calibrate_server = Some(val.clone());
                } else {
                    eprintln!("Fatal CLI error: --calibrate requires a server name");
                    return ExitCode::FAILURE;
                }
            }
            "--steps" => {
                i += 1;
                if let Some(val) = args.get(i) {
                    calibrate_steps = Some(val.clone());
                } else {
                    eprintln!("Fatal CLI error: --steps requires a comma-separated list (e.g. 15,25,40,60,80)");
                    return ExitCode::FAILURE;
                }
            }
            "--settle-seconds" => {
                i += 1;
                match args.get(i).and_then(|v| v.parse::<u64>().ok()) {
                    Some(t) if t <= 300 => calibrate_settle = t,
                    _ => {
                        eprintln!("Fatal CLI error: --settle-seconds requires an integer 0..=300");
                        return ExitCode::FAILURE;
                    }
                }
            }
            "--min-pct" => {
                i += 1;
                match args.get(i).and_then(|v| v.parse::<u8>().ok()) {
                    Some(p) if (1..=100).contains(&p) => calibrate_min_pct = p,
                    _ => {
                        eprintln!("Fatal CLI error: --min-pct requires an integer 1..=100");
                        return ExitCode::FAILURE;
                    }
                }
            }
            "--rotate-credentials" => {
                i += 1;
                if let Some(val) = args.get(i) {
                    rotate_server = Some(val.clone());
                } else {
                    eprintln!("Fatal CLI error: --rotate-credentials requires a server name");
                    return ExitCode::FAILURE;
                }
            }
            "--discover" => {
                i += 1;
                if let Some(val) = args.get(i) {
                    discover_cidr = Some(val.clone());
                } else {
                    eprintln!(
                        "Fatal CLI error: --discover requires an IPv4 CIDR (e.g. 192.0.2.0/24)"
                    );
                    return ExitCode::FAILURE;
                }
            }
            "--insecure-tls" => {
                discover_insecure_tls = true;
            }
            "--json" => {
                discover_json = true;
            }
            "--summarize-log" => {
                i += 1;
                if let Some(val) = args.get(i) {
                    summarize_log = Some(PathBuf::from(val));
                } else {
                    eprintln!("Fatal CLI error: --summarize-log requires a JSONL file path");
                    return ExitCode::FAILURE;
                }
            }
            "--config" => {
                i += 1;
                if let Some(val) = args.get(i) {
                    cli_config_path = Some(PathBuf::from(val));
                } else {
                    eprintln!("Fatal CLI error: --config requires a file path");
                    return ExitCode::FAILURE;
                }
            }
            other => {
                eprintln!("Fatal CLI error: unknown argument '{other}'");
                return ExitCode::FAILURE;
            }
        }
        i += 1;
    }

    if demo_ui {
        return run_demo_ui(cli_web_ui_bind);
    }

    if let Some(cidr) = discover_cidr {
        return run_cli_discover(&cidr, discover_insecure_tls, discover_json);
    }

    if let Some(log_path) = summarize_log {
        return run_log_summary(&log_path, cli_config_path.as_deref());
    }

    if let Some(host) = probe_host {
        return run_standalone_probe(
            host,
            probe_user,
            probe_vendor,
            probe_timeout,
            generate_config,
        );
    }

    let config_path = cli_config_path
        .or_else(|| std::env::var("CONFIG_PATH").ok().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("/app/config/servers.json"));

    if healthcheck_only {
        return run_healthcheck(&config_path, cli_web_ui_bind, cli_no_web_ui);
    }

    if test_webhooks_only {
        return run_test_webhooks(&config_path);
    }

    if probe_config {
        return run_config_probe(
            &config_path,
            probe_server_filter.as_deref(),
            generate_config,
        );
    }

    if let Some(srv_name) = calibrate_server {
        return run_cli_calibrate(
            &config_path,
            &srv_name,
            calibrate_steps.as_deref(),
            calibrate_settle,
            calibrate_min_pct,
        );
    }

    if let Some(srv_name) = rotate_server {
        return run_cli_rotate_credentials(&config_path, &srv_name);
    }

    let stop_requested = Arc::new(AtomicBool::new(false));
    let wake_pair = Arc::new((Mutex::new(false), Condvar::new()));
    if !check_only {
        install_signal_handler(&stop_requested, &wake_pair);
    }

    let config_dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let config_writable = !check_only && is_config_dir_writable(&config_path);
    let auth_manager = Arc::new(AuthManager::new(config_dir, config_writable));
    let settings_store = Arc::new(SettingsStore::new(config_path.clone(), config_writable));
    let reload_requested = Arc::new(AtomicBool::new(false));
    let startup_reverted = if !check_only {
        match settings_store.check_startup_pending_confirm() {
            Ok(Some(pending)) => {
                log_line(&format!(
                    "COMMIT-CONFIRMED CRASH RECOVERY: detected unconfirmed change '{}' on startup — auto-reverted servers.json to snapshot '{}'.",
                    pending.summary, pending.rollback_snapshot_id
                ));
                Some(pending)
            }
            Ok(None) => None,
            Err(err) => {
                log_line(&format!(
                    "Warning: failed checking startup pending Commit-Confirmed state: {err}"
                ));
                None
            }
        }
    } else {
        None
    };

    let early_audit_logger = Arc::new(AuditLogger::in_memory());

    let env_web_ui_disabled = cli_no_web_ui || parse_env_bool("WEB_UI_ENABLED") == Some(false);
    let (mut controller_config, servers) =
        if !check_only && !env_web_ui_disabled && !config_path.exists() {
            match wait_for_initial_config(
                &config_path,
                cli_web_ui_bind.as_deref(),
                &auth_manager,
                &settings_store,
                &early_audit_logger,
                &reload_requested,
                &stop_requested,
                &wake_pair,
            ) {
                WaitConfigOutcome::Ready(ctrl, srvs) => (*ctrl, srvs),
                WaitConfigOutcome::Shutdown => return ExitCode::SUCCESS,
                WaitConfigOutcome::Fatal => return ExitCode::FAILURE,
            }
        } else {
            log_line(&format!("Loading config: {}", config_path.display()));
            match load_config(&config_path) {
                Ok(parsed) => parsed,
                Err(err) => {
                    log_line(&format!("Fatal config error: {err}"));
                    return ExitCode::FAILURE;
                }
            }
        };

    let enabled_servers: Vec<_> = servers.into_iter().filter(|s| s.enabled).collect();
    if enabled_servers.is_empty() {
        log_line("No enabled servers found. Exiting.");
        return ExitCode::FAILURE;
    }

    let web_ui_enabled = if cli_no_web_ui {
        false
    } else if let Some(env_enabled) = parse_env_bool("WEB_UI_ENABLED") {
        env_enabled
    } else {
        controller_config.web_ui_enabled
    };
    let web_ui_bind = cli_web_ui_bind
        .or_else(|| {
            std::env::var("WEB_UI_BIND")
                .ok()
                .filter(|v| !v.trim().is_empty())
        })
        .unwrap_or_else(|| controller_config.web_ui_bind.clone());

    let mqtt_env_override = parse_env_bool("MQTT_ENABLED");
    let mut active_mqtt_config = resolve_active_mqtt_config(&controller_config, mqtt_env_override);

    if check_only {
        let mqtt_desc = match &active_mqtt_config {
            Some(m) => format!("{}:{}", m.host, m.port),
            None => "disabled".to_string(),
        };
        let monitor_count = enabled_servers.iter().filter(|s| s.monitor_only).count();
        log_line(&format!(
            "Configuration OK. enabled_servers={} monitor_only={} loop_interval={}s timeout={}s web_ui={} mqtt={mqtt_desc} ha_role={}",
            enabled_servers.len(),
            monitor_count,
            controller_config.loop_interval_seconds,
            controller_config.command_timeout_seconds,
            if web_ui_enabled {
                web_ui_bind.as_str()
            } else {
                "disabled"
            },
            controller_config.ha.role.as_str()
        ));
        return ExitCode::SUCCESS;
    }

    let states = Arc::new(Mutex::new(
        enabled_servers
            .iter()
            .map(|s| (s.name.clone(), initial_state(s)))
            .collect::<HashMap<String, ServerState>>(),
    ));

    let monitor_count = enabled_servers.iter().filter(|s| s.monitor_only).count();
    log_line(&format!(
        "Controller starting (concurrent per-host workers). servers={} monitor_only={} loop_interval={}s timeout={}s ha_role={}",
        enabled_servers.len(),
        monitor_count,
        controller_config.loop_interval_seconds,
        controller_config.command_timeout_seconds,
        controller_config.ha.role.as_str()
    ));

    if controller_config.max_runtime_minutes > 0 {
        log_line(&format!(
            "Maximum runtime window: {} minutes",
            controller_config.max_runtime_minutes
        ));
    }
    if let Some(ref path) = controller_config.debug_log_path {
        log_line(&format!(
            "Debug log path: {path} (mode={}, max_mb={}, max_files={})",
            controller_config.debug_log_mode.as_str(),
            controller_config.debug_log_max_mb,
            controller_config.debug_log_max_files
        ));
    }

    let mut enabled_servers = Arc::new(enabled_servers);
    let live_server_list = Arc::new(RwLock::new((*enabled_servers).clone()));
    let live_configs: Arc<RwLock<HashMap<String, ServerConfig>>> = Arc::new(RwLock::new(
        enabled_servers
            .iter()
            .map(|s| (s.name.clone(), s.clone()))
            .collect(),
    ));
    let live_loop_interval_secs = Arc::new(AtomicU64::new(controller_config.loop_interval_seconds));
    let live_thermal_groups = Arc::new(RwLock::new(controller_config.thermal_groups.clone()));
    let group_coordinator = ThermalGroupCoordinator::new();
    let baseline_store = BaselineStore::open(Some(controller_config.effective_baselines_path()));
    let calibration_manager = Arc::new(CalibrationManager::new());
    let external_store = ExternalTempStore::new();
    let override_store = OverrideStore::new();
    let live_control_token = Arc::new(RwLock::new(controller_config.web_ui_control_token.clone()));

    let (syslog_sender, syslog_handle) = spawn_syslog_forwarder(
        controller_config.syslog.clone(),
        Arc::clone(&stop_requested),
    );
    if let Some(ref sl) = controller_config.syslog {
        if sl.enabled {
            log_line(&format!(
                "RFC 5424 Syslog forwarding enabled -> {}:{} ({}, facility={}, audit={}, alerts={})",
                sl.host,
                sl.port,
                sl.protocol.as_str(),
                sl.facility,
                sl.include_audit,
                sl.include_alerts
            ));
        }
    }

    let audit_log_path = controller_config.effective_audit_log_path();
    let audit_logger = Arc::new(AuditLogger::new(
        Some(audit_log_path),
        controller_config.audit_log_max_bytes(),
    ));
    audit_logger.set_syslog(Some(syslog_sender.clone()));
    // Replay any setup-mode audit entries into the persistent audit logger.
    let mut setup_entries = early_audit_logger.recent(50);
    setup_entries.reverse();
    for entry in setup_entries {
        audit_logger.record_entry(entry);
    }
    if let Some(ref reverted) = startup_reverted {
        audit_logger.record(
            "system",
            "local",
            "settings.auto_revert",
            &reverted.rollback_snapshot_id,
            "ok",
            &format!(
                "Startup crash/restart auto-revert restored '{}' (unconfirmed change: {})",
                reverted.rollback_snapshot_id, reverted.summary
            ),
        );
    }

    let web_auth_config = Arc::new(RwLock::new(WebAuthRuntimeConfig::from_parts(
        controller_config.web_ui_require_auth,
        controller_config.web_ui_public_metrics_health,
        controller_config.forward_auth.clone(),
    )));

    let (telemetry_store, web_handle) = if web_ui_enabled {
        let mut telemetry_state = TelemetryState::new(
            &controller_config,
            &enabled_servers,
            now_epoch_seconds(),
            false,
        );
        telemetry_state.settings_writable = settings_store.is_writable();
        telemetry_state.auth_configured = auth_manager.is_configured();
        telemetry_state.encryption_at_rest = settings_store.encryption_at_rest();
        TelemetryState::merge_rbac_enterprise_features(
            &mut telemetry_state.active_enterprise_features,
            auth_manager.user_count(),
        );
        if let Some(ref log_path) = controller_config.debug_log_path {
            telemetry_state.seed_from_jsonl_path(Path::new(log_path));
        }
        let store = Arc::new(RwLock::new(telemetry_state));
        let mut web_ctx = WebContext::read_only(
            Arc::clone(&store),
            Arc::clone(&enabled_servers),
            controller_config.command_timeout_seconds,
            false,
        );
        web_ctx.live_server_list = Some(Arc::clone(&live_server_list));
        web_ctx.live_configs = Some(Arc::clone(&live_configs));
        web_ctx.control_token = controller_config.web_ui_control_token.clone();
        web_ctx.live_control_token = Some(Arc::clone(&live_control_token));
        web_ctx.override_store = Some(override_store.clone());
        web_ctx.override_ttl_minutes = controller_config.override_ttl_minutes;
        web_ctx.baseline_store = Some(baseline_store.clone());
        web_ctx.calibration = Arc::clone(&calibration_manager);
        web_ctx.stop_flag = Some(Arc::clone(&stop_requested));
        web_ctx.auth = Some(Arc::clone(&auth_manager));
        web_ctx.web_auth_config = Arc::clone(&web_auth_config);
        web_ctx.settings = Some(Arc::clone(&settings_store));
        web_ctx.audit = Some(Arc::clone(&audit_logger));
        web_ctx.reload_requested = Some(Arc::clone(&reload_requested));
        web_ctx.reload_wake = Some(Arc::clone(&wake_pair));
        let web_ctx = Arc::new(web_ctx);
        match spawn_web_server(&web_ui_bind, web_ctx, Arc::clone(&stop_requested)) {
            Ok((bound_addr, handle)) => {
                log_line(&format!("Web UI listening on http://{bound_addr}"));
                (Some(store), Some(handle))
            }
            Err(err) => {
                log_line(&format!(
                    "Warning: {err}. Continuing fan control without Web UI."
                ));
                (None, None)
            }
        }
    } else {
        log_line("Web UI disabled.");
        (None, None)
    };

    let mut last_config_text = std::fs::read_to_string(&config_path).unwrap_or_default();
    let mut secret_watch = SecretFileWatchState::capture_from_config_text(&last_config_text);
    let mut last_config_check = Instant::now();
    let config_watch_interval = if controller_config.config_watch_seconds > 0 {
        log_line(&format!(
            "Config hot-reload enabled (checking every {}s).",
            controller_config.config_watch_seconds
        ));
        Some(Duration::from_secs(controller_config.config_watch_seconds))
    } else {
        None
    };

    let (webhook_dispatcher, webhook_handle) = {
        let enabled_hooks = controller_config
            .webhooks
            .iter()
            .filter(|w| w.enabled)
            .count();
        if enabled_hooks > 0 {
            log_line(&format!(
                "Alert webhooks enabled ({enabled_hooks} target(s))."
            ));
        }
        let (dispatcher, handle) = spawn_webhook_dispatcher_live(
            controller_config.webhooks.clone(),
            Arc::clone(&stop_requested),
        );
        dispatcher.set_syslog(Some(syslog_sender.clone()));
        (Some(dispatcher), Some(handle))
    };

    let debug_logger = Arc::new(Mutex::new(DebugLogger::with_options(
        controller_config.debug_log_path.clone(),
        controller_config.debug_log_max_bytes(),
        controller_config.debug_log_max_files,
        controller_config.debug_log_mode,
    )));
    let start_instant = Instant::now();
    let max_runtime = if controller_config.max_runtime_minutes > 0 {
        Some(Duration::from_secs(
            controller_config.max_runtime_minutes.saturating_mul(60),
        ))
    } else {
        None
    };

    let mut active_workers: Option<ActiveWorkers> = if controller_config.ha.role == HaRole::Standby
    {
        log_line(&format!(
            "HA hot-standby armed (check_interval={}s failover_after={}s failback_delay={}s). Monitoring primary /healthz with 0 IPMI writes.",
            controller_config.ha.check_interval_seconds,
            controller_config.ha.failover_after_seconds,
            controller_config.ha.failback_delay_seconds
        ));
        None
    } else {
        Some(spawn_active_workers(
            &controller_config,
            &enabled_servers,
            &live_configs,
            &live_loop_interval_secs,
            &live_thermal_groups,
            &group_coordinator,
            &baseline_store,
            &calibration_manager,
            &states,
            &debug_logger,
            &telemetry_store,
            &active_mqtt_config,
            &webhook_dispatcher,
            &external_store,
            &override_store,
        ))
    };

    if controller_config.ha.role == HaRole::Standby {
        let mut ha = HaCoordinator::new(&controller_config.ha);
        let primary_url = controller_config.ha.primary_url.clone().unwrap_or_default();
        let probe_timeout = Duration::from_secs(controller_config.ha.primary_timeout_seconds);
        let check_interval = Duration::from_secs(controller_config.ha.check_interval_seconds);
        let mut last_probe_ok: Option<bool> = None;

        while !stop_requested.load(Ordering::SeqCst) {
            if let Some(limit) = max_runtime {
                if start_instant.elapsed() >= limit {
                    stop_requested.store(true, Ordering::SeqCst);
                    break;
                }
            }

            sync_syslog_and_commit_confirm(
                &settings_store,
                &syslog_sender,
                &audit_logger,
                &telemetry_store,
                &webhook_dispatcher,
                &reload_requested,
            );

            let force_reload = reload_requested.swap(false, Ordering::SeqCst);
            if force_reload
                || config_watch_interval.is_some_and(|d| last_config_check.elapsed() >= d)
            {
                last_config_check = Instant::now();
                if let Some((new_ctrl, new_enabled)) = try_hot_reload_config(
                    &config_path,
                    &mut last_config_text,
                    &mut secret_watch,
                    &live_configs,
                    &live_loop_interval_secs,
                    &live_thermal_groups,
                    &live_control_token,
                    &baseline_store,
                    &telemetry_store,
                    &webhook_dispatcher,
                    &syslog_sender,
                    &audit_logger,
                    &web_auth_config,
                    &auth_manager,
                    &active_mqtt_config,
                    mqtt_env_override,
                    controller_config.command_timeout_seconds,
                ) {
                    apply_live_server_list_reload(
                        new_ctrl,
                        new_enabled,
                        &mut controller_config,
                        &mut enabled_servers,
                        &live_server_list,
                        &live_configs,
                        &live_loop_interval_secs,
                        &live_thermal_groups,
                        &group_coordinator,
                        &baseline_store,
                        &calibration_manager,
                        &states,
                        &debug_logger,
                        &telemetry_store,
                        &mut active_mqtt_config,
                        mqtt_env_override,
                        &webhook_dispatcher,
                        &external_store,
                        &override_store,
                        &mut active_workers,
                    );
                }
            }

            let now = now_epoch_seconds();
            let probe_res = probe_primary_healthz(&primary_url, probe_timeout);
            let probe_ok = probe_res.is_ok();

            if last_probe_ok != Some(probe_ok) {
                match &probe_res {
                    Ok(()) => log_line("HA peer check: primary /healthz is healthy (HTTP 200)"),
                    Err(err) => log_line(&format!(
                        "HA peer check: primary unhealthy ({err}); failover armed after {}s",
                        controller_config.ha.failover_after_seconds
                    )),
                }
                last_probe_ok = Some(probe_ok);
            }

            match ha.observe(now, probe_ok) {
                HaTransition::PromoteToActive => {
                    log_line(&format!(
                        "HA FAILOVER: primary unhealthy for >= {}s — promoting to ACTIVE fan control",
                        controller_config.ha.failover_after_seconds
                    ));
                    audit_logger.record(
                        "system",
                        "local",
                        "ha.failover",
                        "ha-coordinator",
                        "ok",
                        &format!(
                            "Primary unhealthy for >= {}s — standby promoted to ACTIVE fan control",
                            controller_config.ha.failover_after_seconds
                        ),
                    );
                    if let Some(ref wh) = webhook_dispatcher {
                        wh.send(AlertEvent {
                            event_key: "ha-failover".to_string(),
                            level: "warn".to_string(),
                            server: "ha-coordinator".to_string(),
                            title: "Dell Fan Controller: HA Failover Active".to_string(),
                            message: "Primary controller unreachable — standby promoted to ACTIVE fan control.".to_string(),
                            bypass_cooldown: true,
                        });
                    }
                    if let Ok(mut map) = states.lock() {
                        for s in enabled_servers.iter() {
                            map.insert(s.name.clone(), initial_state(s));
                        }
                    }
                    active_workers = Some(spawn_active_workers(
                        &controller_config,
                        &enabled_servers,
                        &live_configs,
                        &live_loop_interval_secs,
                        &live_thermal_groups,
                        &group_coordinator,
                        &baseline_store,
                        &calibration_manager,
                        &states,
                        &debug_logger,
                        &telemetry_store,
                        &active_mqtt_config,
                        &webhook_dispatcher,
                        &external_store,
                        &override_store,
                    ));
                }
                HaTransition::DemoteToStandby => {
                    log_line(&format!(
                        "HA FAILBACK: primary healthy for >= {}s — yielding back to HOT STANDBY",
                        controller_config.ha.failback_delay_seconds
                    ));
                    audit_logger.record(
                        "system",
                        "local",
                        "ha.failback",
                        "ha-coordinator",
                        "ok",
                        &format!(
                            "Primary healthy for >= {}s — yielded back to HOT STANDBY",
                            controller_config.ha.failback_delay_seconds
                        ),
                    );
                    if let Some(ref wh) = webhook_dispatcher {
                        wh.send(AlertEvent {
                            event_key: "ha-failback".to_string(),
                            level: "info".to_string(),
                            server: "ha-coordinator".to_string(),
                            title: "Dell Fan Controller: HA Failback Complete".to_string(),
                            message: "Primary controller recovered — standby yielded cleanly back to HOT STANDBY.".to_string(),
                            bypass_cooldown: true,
                        });
                    }
                    if let Some(workers) = active_workers.take() {
                        workers.stop_and_join(false);
                    }
                }
                HaTransition::None => {}
            }

            if let Some(ref store) = telemetry_store {
                if let Ok(mut guard) = store.write() {
                    guard.update_ha_status(
                        ha.is_active(),
                        ha.primary_healthy(),
                        ha.failover_count(),
                        now,
                    );
                }
            }

            if stop_requested.load(Ordering::SeqCst) {
                break;
            }
            let sleep_dur = match max_runtime {
                Some(limit) => check_interval.min(limit.saturating_sub(start_instant.elapsed())),
                None => check_interval,
            };
            wait_interruptible(sleep_dur, &stop_requested, &wake_pair);
        }
    } else {
        while !stop_requested.load(Ordering::SeqCst) {
            if let Some(limit) = max_runtime {
                if start_instant.elapsed() >= limit {
                    stop_requested.store(true, Ordering::SeqCst);
                    let (lock, cvar) = &*wake_pair;
                    if let Ok(mut stopped) = lock.lock() {
                        *stopped = true;
                        cvar.notify_all();
                    }
                    break;
                }
            }
            sync_syslog_and_commit_confirm(
                &settings_store,
                &syslog_sender,
                &audit_logger,
                &telemetry_store,
                &webhook_dispatcher,
                &reload_requested,
            );

            let force_reload = reload_requested.swap(false, Ordering::SeqCst);
            if force_reload
                || config_watch_interval.is_some_and(|d| last_config_check.elapsed() >= d)
            {
                last_config_check = Instant::now();
                if let Some((new_ctrl, new_enabled)) = try_hot_reload_config(
                    &config_path,
                    &mut last_config_text,
                    &mut secret_watch,
                    &live_configs,
                    &live_loop_interval_secs,
                    &live_thermal_groups,
                    &live_control_token,
                    &baseline_store,
                    &telemetry_store,
                    &webhook_dispatcher,
                    &syslog_sender,
                    &audit_logger,
                    &web_auth_config,
                    &auth_manager,
                    &active_mqtt_config,
                    mqtt_env_override,
                    controller_config.command_timeout_seconds,
                ) {
                    apply_live_server_list_reload(
                        new_ctrl,
                        new_enabled,
                        &mut controller_config,
                        &mut enabled_servers,
                        &live_server_list,
                        &live_configs,
                        &live_loop_interval_secs,
                        &live_thermal_groups,
                        &group_coordinator,
                        &baseline_store,
                        &calibration_manager,
                        &states,
                        &debug_logger,
                        &telemetry_store,
                        &mut active_mqtt_config,
                        mqtt_env_override,
                        &webhook_dispatcher,
                        &external_store,
                        &override_store,
                        &mut active_workers,
                    );
                }
            }
            let sleep_dur = match max_runtime {
                Some(limit) => limit
                    .saturating_sub(start_instant.elapsed())
                    .min(Duration::from_secs(1)),
                None => Duration::from_secs(2),
            };
            wait_interruptible(sleep_dur, &stop_requested, &wake_pair);
            if let Ok(mut guard) = wake_pair.0.lock() {
                if !stop_requested.load(Ordering::SeqCst) {
                    *guard = false;
                }
            }
        }
    }

    let was_actively_controlling = active_workers.is_some();
    if let Some(workers) = active_workers.take() {
        workers.stop_and_join(true);
    }
    baseline_store.flush_now(now_epoch_seconds());

    if was_actively_controlling {
        let final_states = states.lock().map(|g| g.clone()).unwrap_or_default();
        let current_servers: Vec<ServerConfig> = live_configs
            .read()
            .map(|map| {
                enabled_servers
                    .iter()
                    .map(|s| map.get(&s.name).cloned().unwrap_or_else(|| s.clone()))
                    .collect()
            })
            .unwrap_or_else(|_| (*enabled_servers).clone());
        let shutdown_runner = IpmitoolRunner::default();
        apply_shutdown_safety_parallel(
            &shutdown_runner,
            &current_servers,
            &final_states,
            controller_config.command_timeout_seconds,
        );
    } else {
        log_line("Hot standby exiting cleanly (0 IPMI shutdown writes needed).");
    }

    if let Some(handle) = web_handle {
        let _ = handle.join();
    }
    if let Some(handle) = webhook_handle {
        let _ = handle.join();
    }
    let _ = syslog_handle.join();
    ExitCode::SUCCESS
}

fn sync_syslog_and_commit_confirm(
    settings_store: &SettingsStore,
    syslog_sender: &SyslogSender,
    audit_logger: &AuditLogger,
    telemetry_store: &Option<Arc<RwLock<TelemetryState>>>,
    webhook_dispatcher: &Option<WebhookDispatcher>,
    reload_requested: &Arc<AtomicBool>,
) {
    let now = now_epoch_seconds();
    let syslog_warn = syslog_sender.health().dashboard_warning();
    let host_health = if let Some(ref store) = telemetry_store {
        if let Ok(mut guard) = store.write() {
            guard.syslog_warning = syslog_warn;
            guard.pending_confirm = settings_store.pending_confirm_view(now);
            guard.host_confirm_health()
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    if let Some(reason) = settings_store.check_pending_confirm_triggers(now, &host_health) {
        match settings_store.revert_pending() {
            Ok((pending, view)) => {
                log_line(&format!(
                    "COMMIT-CONFIRMED AUTO-REVERT: restored snapshot '{}' (reason={reason}, unconfirmed change='{}').",
                    pending.rollback_snapshot_id, pending.summary
                ));
                audit_logger.record(
                    "system",
                    "local",
                    "settings.auto_revert",
                    &pending.rollback_snapshot_id,
                    "ok",
                    &format!("Auto-reverted '{}' (reason={reason})", pending.summary),
                );
                if let Some(ref store) = telemetry_store {
                    if let Ok(mut guard) = store.write() {
                        guard.pending_confirm = None;
                        guard.ui_profile = view.ui_profile;
                        guard.ui_profile_from_env = view.ui_profile_from_env;
                        guard.active_enterprise_features = view.active_enterprise_features;
                        guard.push_event(TimelineEvent {
                            ts: timestamp_now(),
                            epoch: now,
                            server_index: 0,
                            server: "commit-confirmed".to_string(),
                            level: "warn".to_string(),
                            mode: "reload".to_string(),
                            reason: "commit-confirmed-auto-revert".to_string(),
                            detail: format!(
                                "Auto-reverted unconfirmed config '{}' ({reason})",
                                pending.summary
                            ),
                        });
                    }
                }
                if let Some(ref wh) = webhook_dispatcher {
                    wh.send(AlertEvent {
                        event_key: "config-auto-revert".to_string(),
                        level: "warn".to_string(),
                        server: "controller".to_string(),
                        title: "Dell Fan Controller: Config Auto-Reverted".to_string(),
                        message: format!(
                            "Unconfirmed config change '{}' was automatically reverted (reason: {reason}).",
                            pending.summary
                        ),
                        bypass_cooldown: true,
                    });
                }
                reload_requested.store(true, Ordering::SeqCst);
            }
            Err(err) => {
                log_line(&format!(
                    "Warning: Commit-Confirmed auto-revert failed (reason={reason}): {err}"
                ));
            }
        }
    }
}

fn resolve_active_mqtt_config(
    ctrl: &ControllerConfig,
    mqtt_env_override: Option<bool>,
) -> Option<MqttConfig> {
    ctrl.mqtt.clone().filter(|cfg| {
        if let Some(enabled_override) = mqtt_env_override {
            enabled_override
        } else {
            cfg.enabled
        }
    })
}

/// Apply in-place curve/tuning hot-reload, or return `Some((ctrl, enabled_servers))` when
/// servers, external sensors, or MQTT configuration changed so worker threads respawn live.
#[allow(clippy::too_many_arguments)]
fn try_hot_reload_config(
    config_path: &Path,
    last_config_text: &mut String,
    secret_watch: &mut SecretFileWatchState,
    live_configs: &Arc<RwLock<HashMap<String, ServerConfig>>>,
    live_loop_interval_secs: &Arc<AtomicU64>,
    live_thermal_groups: &Arc<RwLock<ThermalGroupsConfig>>,
    live_control_token: &Arc<RwLock<Option<SecretString>>>,
    baseline_store: &BaselineStore,
    telemetry_store: &Option<Arc<RwLock<TelemetryState>>>,
    webhook_dispatcher: &Option<WebhookDispatcher>,
    syslog_sender: &SyslogSender,
    audit_logger: &AuditLogger,
    web_auth_config: &Arc<RwLock<WebAuthRuntimeConfig>>,
    auth_manager: &AuthManager,
    current_mqtt_config: &Option<MqttConfig>,
    mqtt_env_override: Option<bool>,
    default_timeout_seconds: u64,
) -> Option<(ControllerConfig, Vec<ServerConfig>)> {
    let Ok(new_text) = std::fs::read_to_string(config_path) else {
        return None;
    };
    let config_text_changed = new_text != *last_config_text;
    let changed_secret_files = secret_watch.detect_changes(&new_text);
    if !config_text_changed && changed_secret_files.is_empty() {
        return None;
    }
    if config_text_changed {
        *last_config_text = new_text;
    }

    match load_config(config_path) {
        Ok((new_ctrl, new_servers)) => {
            let new_enabled: Vec<ServerConfig> =
                new_servers.into_iter().filter(|s| s.enabled).collect();
            if new_enabled.is_empty() {
                log_line("Warning: config hot-reload rejected (no enabled servers).");
                return None;
            }

            live_loop_interval_secs.store(new_ctrl.loop_interval_seconds, Ordering::SeqCst);
            if let Ok(mut tg) = live_thermal_groups.write() {
                *tg = new_ctrl.thermal_groups.clone();
            }
            if let Ok(mut tok) = live_control_token.write() {
                *tok = new_ctrl.web_ui_control_token.clone();
            }
            baseline_store.update_path(Some(new_ctrl.effective_baselines_path()));
            if let Some(ref wh) = webhook_dispatcher {
                wh.update_targets(new_ctrl.webhooks.clone());
            }
            syslog_sender.update_config(new_ctrl.syslog.clone());
            audit_logger.update_config(
                Some(new_ctrl.effective_audit_log_path()),
                new_ctrl.audit_log_max_bytes(),
            );
            if let Ok(mut wa) = web_auth_config.write() {
                *wa = WebAuthRuntimeConfig::from_parts(
                    new_ctrl.web_ui_require_auth,
                    new_ctrl.web_ui_public_metrics_health,
                    new_ctrl.forward_auth.clone(),
                );
            }

            if !changed_secret_files.is_empty() {
                let count = changed_secret_files.len();
                log_line(&format!(
                    "External secret file hot-reload detected ({count} watched *_file secret(s) updated; reloading credentials live without touching servers.json or .history/)."
                ));
                audit_logger.record(
                    "system",
                    "local",
                    "secrets.hot_reload",
                    "secret_files",
                    "ok",
                    &format!("Hot-reloaded {count} updated *_file secret(s) in-place"),
                );
            }

            let new_mqtt_config = resolve_active_mqtt_config(&new_ctrl, mqtt_env_override);
            let mut updated_list = Vec::new();
            let mut handed_back_to_monitor: Vec<ServerConfig> = Vec::new();
            let mut topology_changed = new_mqtt_config != *current_mqtt_config;

            if let Ok(mut map) = live_configs.write() {
                if map.len() != new_enabled.len() {
                    topology_changed = true;
                }
                for srv in &new_enabled {
                    if let Some(prev) = map.get(&srv.name) {
                        if !prev.monitor_only && srv.monitor_only && !prev.force_static_mode {
                            handed_back_to_monitor.push(prev.clone());
                        }
                        if prev.idrac_host != srv.idrac_host
                            || prev.ipmi_interface != srv.ipmi_interface
                            || prev.ipmi_port != srv.ipmi_port
                            || prev.bmc_vendor != srv.bmc_vendor
                            || prev.external_sensors != srv.external_sensors
                            || prev.poll_chassis_health != srv.poll_chassis_health
                        {
                            topology_changed = true;
                        }
                        map.insert(srv.name.clone(), srv.clone());
                        updated_list.push(srv.clone());
                    } else {
                        topology_changed = true;
                    }
                }
            }

            // If an active server was switched to `monitor_only: true`, restore automatic control
            // cleanly so fans are not left frozen at the last manual static duty or Redfish profile.
            if !handed_back_to_monitor.is_empty() {
                let runner = IpmitoolRunner::default();
                for srv in handed_back_to_monitor {
                    let timeout = srv.effective_timeout(default_timeout_seconds);
                    if srv.is_dell_redfish_profile_control() {
                        match patch_dell_redfish_thermal_profile(
                            &CurlRedfishRunner,
                            &srv,
                            DellThermalProfile::Default,
                            Some(DellFanSpeedOffset::Off),
                            timeout,
                        ) {
                            Ok(()) => log_line(&format!(
                                "[{}] switched to monitor_only via hot-reload; restored Dell Redfish Default thermal profile",
                                srv.name
                            )),
                            Err(err) => log_line(&format!(
                                "Warning: [{}] switched to monitor_only but failed to restore Dell Redfish Default profile ({err})",
                                srv.name
                            )),
                        }
                    } else {
                        match apply_bmc_dynamic(&runner, &srv, None, timeout) {
                            Ok(()) => log_line(&format!(
                                "[{}] switched to monitor_only via hot-reload; restored automatic BMC fan control",
                                srv.name
                            )),
                            Err(err) => log_line(&format!(
                                "Warning: [{}] switched to monitor_only but failed to restore automatic BMC fan control ({err})",
                                srv.name
                            )),
                        }
                    }
                }
            }

            if topology_changed {
                return Some((new_ctrl, new_enabled));
            }

            if !updated_list.is_empty() {
                log_line(&format!(
                    "Config hot-reload applied in-place for {} server(s) (loop_interval={}s, zero downtime).",
                    updated_list.len(),
                    new_ctrl.loop_interval_seconds
                ));
                if let Some(ref store) = telemetry_store {
                    if let Ok(mut guard) = store.write() {
                        guard.sync_controller_metadata(&new_ctrl);
                        TelemetryState::merge_rbac_enterprise_features(
                            &mut guard.active_enterprise_features,
                            auth_manager.user_count(),
                        );
                        guard.apply_hot_reload_configs(&updated_list, now_epoch_seconds());
                    }
                }
            }
            None
        }
        Err(err) => {
            log_line(&format!(
                "Warning: config hot-reload rejected (keeping active config): {err}"
            ));
            None
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_live_server_list_reload(
    new_ctrl: ControllerConfig,
    new_enabled: Vec<ServerConfig>,
    controller_config: &mut ControllerConfig,
    enabled_servers: &mut Arc<Vec<ServerConfig>>,
    live_server_list: &Arc<RwLock<Vec<ServerConfig>>>,
    live_configs: &Arc<RwLock<HashMap<String, ServerConfig>>>,
    live_loop_interval_secs: &Arc<AtomicU64>,
    live_thermal_groups: &Arc<RwLock<ThermalGroupsConfig>>,
    group_coordinator: &ThermalGroupCoordinator,
    baseline_store: &BaselineStore,
    calibration_manager: &Arc<CalibrationManager>,
    states: &Arc<Mutex<HashMap<String, ServerState>>>,
    debug_logger: &Arc<Mutex<DebugLogger>>,
    telemetry_store: &Option<Arc<RwLock<TelemetryState>>>,
    active_mqtt_config: &mut Option<MqttConfig>,
    mqtt_env_override: Option<bool>,
    webhook_dispatcher: &Option<WebhookDispatcher>,
    external_store: &ExternalTempStore,
    override_store: &OverrideStore,
    active_workers: &mut Option<ActiveWorkers>,
) {
    log_line(&format!(
        "Live server-list reload: updating worker pool to {} enabled server(s) (no container restart required).",
        new_enabled.len()
    ));

    let was_running = active_workers.is_some();
    if let Some(workers) = active_workers.take() {
        workers.stop_and_join(false);
    }

    *active_mqtt_config = resolve_active_mqtt_config(&new_ctrl, mqtt_env_override);
    *controller_config = new_ctrl;
    *enabled_servers = Arc::new(new_enabled);

    if let Ok(mut list) = live_server_list.write() {
        *list = (**enabled_servers).clone();
    }
    if let Ok(mut map) = live_configs.write() {
        map.clear();
        for srv in enabled_servers.iter() {
            map.insert(srv.name.clone(), srv.clone());
        }
    }
    if let Ok(mut st_map) = states.lock() {
        let mut next = HashMap::with_capacity(enabled_servers.len());
        for srv in enabled_servers.iter() {
            let st = st_map
                .remove(&srv.name)
                .unwrap_or_else(|| initial_state(srv));
            next.insert(srv.name.clone(), st);
        }
        *st_map = next;
    }
    if let Some(ref store) = telemetry_store {
        if let Ok(mut guard) = store.write() {
            guard.replace_servers(controller_config, enabled_servers, now_epoch_seconds());
        }
    }

    if was_running {
        *active_workers = Some(spawn_active_workers(
            controller_config,
            enabled_servers,
            live_configs,
            live_loop_interval_secs,
            live_thermal_groups,
            group_coordinator,
            baseline_store,
            calibration_manager,
            states,
            debug_logger,
            telemetry_store,
            active_mqtt_config,
            webhook_dispatcher,
            external_store,
            override_store,
        ));
    }
}

struct ActiveWorkers {
    stop_flag: Arc<AtomicBool>,
    wake_pair: Arc<(Mutex<bool>, Condvar)>,
    worker_handles: Vec<std::thread::JoinHandle<()>>,
    chassis_handle: Option<std::thread::JoinHandle<()>>,
    mqtt_publish_offline: Arc<AtomicBool>,
    mqtt_handle: Option<std::thread::JoinHandle<()>>,
    ext_http_handle: Option<std::thread::JoinHandle<()>>,
}

impl ActiveWorkers {
    fn stop_and_join(self, publish_mqtt_offline: bool) {
        self.mqtt_publish_offline
            .store(publish_mqtt_offline, Ordering::SeqCst);
        self.stop_flag.store(true, Ordering::SeqCst);
        let (lock, cvar) = &*self.wake_pair;
        if let Ok(mut stopped) = lock.lock() {
            *stopped = true;
            cvar.notify_all();
        }
        for handle in self.worker_handles {
            let _ = handle.join();
        }
        if let Some(handle) = self.chassis_handle {
            let _ = handle.join();
        }
        if let Some(handle) = self.mqtt_handle {
            let _ = handle.join();
        }
        if let Some(handle) = self.ext_http_handle {
            let _ = handle.join();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_active_workers(
    controller_config: &ControllerConfig,
    enabled_servers: &Arc<Vec<ServerConfig>>,
    live_configs: &Arc<RwLock<HashMap<String, ServerConfig>>>,
    live_loop_interval_secs: &Arc<AtomicU64>,
    live_thermal_groups: &Arc<RwLock<ThermalGroupsConfig>>,
    group_coordinator: &ThermalGroupCoordinator,
    baseline_store: &BaselineStore,
    calibration_manager: &Arc<CalibrationManager>,
    states: &Arc<Mutex<HashMap<String, ServerState>>>,
    debug_logger: &Arc<Mutex<DebugLogger>>,
    telemetry_store: &Option<Arc<RwLock<TelemetryState>>>,
    active_mqtt_config: &Option<MqttConfig>,
    webhook_dispatcher: &Option<WebhookDispatcher>,
    external_store: &ExternalTempStore,
    override_store: &OverrideStore,
) -> ActiveWorkers {
    let cycle_stop = Arc::new(AtomicBool::new(false));
    let cycle_wake = Arc::new((Mutex::new(false), Condvar::new()));
    let mqtt_publish_offline = Arc::new(AtomicBool::new(true));

    let (mqtt_publisher, mqtt_handle): (
        Option<MqttPublisher>,
        Option<std::thread::JoinHandle<()>>,
    ) = if let Some(mqtt_cfg) = active_mqtt_config.clone() {
        let (publisher, handle) = spawn_mqtt_client_full(
            mqtt_cfg,
            (**enabled_servers).clone(),
            Arc::clone(&cycle_stop),
            Arc::clone(&mqtt_publish_offline),
            Some(external_store.clone()),
            Some(override_store.clone()),
            controller_config.override_ttl_minutes,
        );
        (Some(publisher), Some(handle))
    } else {
        (None, None)
    };

    let http_ext_targets: Vec<_> = enabled_servers
        .iter()
        .flat_map(|s| {
            s.external_sensors
                .iter()
                .cloned()
                .map(|ext| (s.name.clone(), ext))
        })
        .collect();
    let ext_http_handle = spawn_http_sensor_poller(
        http_ext_targets,
        external_store.clone(),
        controller_config.loop_interval_seconds,
        Arc::clone(&cycle_stop),
    );

    let loop_runner = Arc::new(IpmitoolRunner::with_stop_flag(Arc::clone(&cycle_stop)));
    let chassis_cache: Arc<RwLock<HashMap<String, ChassisHealthSnapshot>>> =
        Arc::new(RwLock::new(HashMap::new()));
    let default_timeout = controller_config.command_timeout_seconds;

    // Decoupled slow-cadence Chassis Health & SEL poller thread so slow `sel elist` or Redfish
    // log queries NEVER block or delay the 15-30s thermal fan control workers.
    let chassis_handle = {
        let stop = Arc::clone(&cycle_stop);
        let wake = Arc::clone(&cycle_wake);
        let runner = Arc::clone(&loop_runner);
        let shared_configs = Arc::clone(live_configs);
        let cache = Arc::clone(&chassis_cache);
        let telemetry = telemetry_store.clone();
        let webhooks = webhook_dispatcher.clone();
        let initial_list = (**enabled_servers).clone();
        Some(std::thread::spawn(move || {
            let mut poll_states: HashMap<String, ChassisPollState> = HashMap::new();
            let rf_runner = CurlRedfishRunner;
            // Small initial delay so thermal startup sweeps complete first.
            wait_interruptible(Duration::from_secs(2), &stop, &wake);
            while !stop.load(Ordering::SeqCst) {
                let servers_now: Vec<ServerConfig> = shared_configs
                    .read()
                    .map(|m| m.values().cloned().collect())
                    .unwrap_or_else(|_| initial_list.clone());
                for srv in servers_now {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    if !srv.poll_chassis_health && !srv.poll_sel_events {
                        poll_states.remove(&srv.name);
                        if let Ok(mut c) = cache.write() {
                            c.remove(&srv.name);
                        }
                        continue;
                    }
                    let state = poll_states.entry(srv.name.clone()).or_default();
                    let host_timeout = srv.effective_timeout(default_timeout);
                    let now = now_epoch_seconds();
                    if let Some((snap, events)) = poll_chassis_health_if_due(
                        runner.as_ref(),
                        &rf_runner,
                        &srv,
                        state,
                        host_timeout,
                        now,
                    ) {
                        if let Ok(mut c) = cache.write() {
                            c.insert(srv.name.clone(), snap.clone());
                        }
                        if let Some(ref store) = telemetry {
                            if let Ok(mut guard) = store.write() {
                                guard.record_chassis_health(&srv.name, snap, &events, now);
                            }
                        }
                        if let Some(ref wh) = webhooks {
                            for ev in events {
                                match ev {
                                    ChassisHealthEvent::PsuFault { detail } => {
                                        log_line(&format!(
                                            "[{}] chassis-health psu_fault: {detail}",
                                            srv.name
                                        ));
                                        wh.send(AlertEvent {
                                            event_key: "psu_fault".to_string(),
                                            level: "crit".to_string(),
                                            server: srv.name.clone(),
                                            title: format!(
                                                "[{}] PSU Redundancy / Power Supply Fault",
                                                srv.name
                                            ),
                                            message: detail,
                                            bypass_cooldown: false,
                                        });
                                    }
                                    ChassisHealthEvent::PsuRecovered { detail } => {
                                        log_line(&format!(
                                            "[{}] chassis-health psu_recovered: {detail}",
                                            srv.name
                                        ));
                                        wh.send(AlertEvent {
                                            event_key: "psu_fault".to_string(),
                                            level: "info".to_string(),
                                            server: srv.name.clone(),
                                            title: format!(
                                                "[{}] PSU Redundancy Restored",
                                                srv.name
                                            ),
                                            message: detail,
                                            bypass_cooldown: true,
                                        });
                                    }
                                    ChassisHealthEvent::SelCritical(alert) => {
                                        log_line(&format!(
                                            "[{}] chassis-health sel_critical [{}]: {}",
                                            srv.name, alert.category, alert.message
                                        ));
                                        wh.send(AlertEvent {
                                            event_key: "sel_critical".to_string(),
                                            level: alert.severity,
                                            server: srv.name.clone(),
                                            title: format!(
                                                "[{}] Hardware SEL Alert ({})",
                                                srv.name, alert.category
                                            ),
                                            message: alert.message,
                                            bypass_cooldown: false,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                wait_interruptible(Duration::from_secs(5), &stop, &wake);
            }
        }))
    };

    let server_count = enabled_servers.len();
    let stagger_step_secs = if server_count > 1 {
        (controller_config.loop_interval_seconds / server_count as u64).clamp(1, 3)
    } else {
        0
    };

    let mut worker_handles = Vec::with_capacity(server_count);
    for (idx, initial_server) in enabled_servers.iter().cloned().enumerate() {
        let stop = Arc::clone(&cycle_stop);
        let wake = Arc::clone(&cycle_wake);
        let runner = Arc::clone(&loop_runner);
        let logger = Arc::clone(debug_logger);
        let shared_configs = Arc::clone(live_configs);
        let shared_loop_secs = Arc::clone(live_loop_interval_secs);
        let shared_tg_cfg = Arc::clone(live_thermal_groups);
        let grp_coord = group_coordinator.clone();
        let bl_store = baseline_store.clone();
        let cal_mgr = Arc::clone(calibration_manager);
        let shared_states = Arc::clone(states);
        let telemetry = telemetry_store.clone();
        let mqtt_pub = mqtt_publisher.clone();
        let webhooks = webhook_dispatcher.clone();
        let ext_store = external_store.clone();
        let ov_store = override_store.clone();
        let ch_cache = Arc::clone(&chassis_cache);
        let startup_micro_stagger = Duration::from_millis((idx as u64).saturating_mul(250));
        let steady_phase_offset =
            Duration::from_secs((idx as u64).saturating_mul(stagger_step_secs));

        worker_handles.push(std::thread::spawn(move || {
            let server_name = initial_server.name.clone();
            let mut local_state = initial_state(&initial_server);
            let mut consecutive_errors: u32 = 0;
            let mut in_emergency = false;
            let mut in_failed_fan = false;
            let mut active_drift_codes: std::collections::HashSet<String> =
                std::collections::HashSet::new();
            let mut stale_ext_since: HashMap<String, Instant> = HashMap::new();
            let mut stale_ext_alerted: std::collections::HashSet<String> =
                std::collections::HashSet::new();
            let mut ticks_completed: u64 = 0;
            let mut first_cycle = true;

            if !startup_micro_stagger.is_zero() {
                wait_interruptible(startup_micro_stagger, &stop, &wake);
            }

            while !stop.load(Ordering::SeqCst) {
                // Pause normal control ticks & BaselineStore writes ONLY for a host currently
                // undergoing fan calibration, while all other hosts continue uninterrupted.
                let Some(_tick_guard) = cal_mgr.try_begin_normal_tick(&server_name) else {
                    mark_state_for_reinit(&mut local_state);
                    wait_interruptible(Duration::from_millis(500), &stop, &wake);
                    continue;
                };

                let server = shared_configs
                    .read()
                    .ok()
                    .and_then(|map| map.get(&server_name).cloned())
                    .unwrap_or_else(|| initial_server.clone());
                let host_timeout = server.effective_timeout(default_timeout);

                let peer_precool: Option<GroupPrecoolRequest> =
                    if let Some(group_name) = server.effective_thermal_group() {
                        let boost_pct = shared_tg_cfg
                            .read()
                            .map(|tg| tg.boost_pct_for_group(group_name))
                            .unwrap_or(0);
                        if boost_pct > 0 {
                            grp_coord.peer_in_emergency(group_name, &server_name).map(
                                |(grp, peer_host)| GroupPrecoolRequest {
                                    group: grp,
                                    peer_host,
                                    boost_pct,
                                },
                            )
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                let now = now_epoch_seconds();
                let mut tmp_logger = DebugLogger::buffered();
                let cycle_res = control_server_coordinated(
                    runner.as_ref(),
                    &server,
                    &local_state,
                    host_timeout,
                    &mut tmp_logger,
                    now,
                    Some(&ext_store),
                    Some(&ov_store),
                    None,
                    peer_precool.as_ref(),
                );

                if stop.load(Ordering::SeqCst) {
                    break;
                }

                match cycle_res {
                    Ok((next_state, snapshot)) => {
                        if consecutive_errors > 0 {
                            log_line(&format!(
                                "[{server_name}] recovered after {consecutive_errors} consecutive IPMI error(s)"
                            ));
                            if consecutive_errors >= 3 {
                                if let Some(ref wh) = webhooks {
                                    wh.send(AlertEvent {
                                        event_key: "ipmi-outage".to_string(),
                                        level: "info".to_string(),
                                        server: server_name.clone(),
                                        title: format!("[{server_name}] iDRAC Recovered"),
                                        message: format!("IPMI communication recovered after {consecutive_errors} failed polls."),
                                        bypass_cooldown: true,
                                    });
                                }
                            }
                            consecutive_errors = 0;
                        }

                        // Webhook alerts for failed/stalled fans
                        let now_failed_fan = !snapshot.failed_fans.is_empty();
                        if now_failed_fan && !in_failed_fan {
                            in_failed_fan = true;
                            if let Some(ref wh) = webhooks {
                                wh.send(AlertEvent {
                                    event_key: "failed-fan".to_string(),
                                    level: "crit".to_string(),
                                    server: server_name.clone(),
                                    title: format!("[{server_name}] Chassis Fan Failure Detected"),
                                    message: format!(
                                        "Failed/stalled fan(s): {}. Remaining fans boosted for thermal protection.",
                                        snapshot.failed_fans.join(", ")
                                    ),
                                    bypass_cooldown: false,
                                });
                            }
                        } else if !now_failed_fan && in_failed_fan {
                            in_failed_fan = false;
                            if let Some(ref wh) = webhooks {
                                wh.send(AlertEvent {
                                    event_key: "failed-fan".to_string(),
                                    level: "info".to_string(),
                                    server: server_name.clone(),
                                    title: format!("[{server_name}] Chassis Fans Recovered"),
                                    message: "All reported chassis fans are operating normally.".to_string(),
                                    bypass_cooldown: true,
                                });
                            }
                        }

                        // Webhook alerts for emergency enter/exit and RPM-guard reasserts
                        let now_emerg = dell_multi_fan_controller::telemetry::is_thermal_emergency_state(
                            &snapshot.mode,
                            &snapshot.reason,
                            snapshot.cpu_temp_c,
                            server.emergency_threshold_c,
                        );
                        if let Some(group_name) = server.effective_thermal_group() {
                            grp_coord.report_emergency(group_name, &server_name, now_emerg);
                        } else {
                            grp_coord.clear_server(&server_name);
                        }
                        if now_emerg && !in_emergency {
                            in_emergency = true;
                            if let Some(ref wh) = webhooks {
                                wh.send(AlertEvent {
                                    event_key: "thermal-emergency".to_string(),
                                    level: "crit".to_string(),
                                    server: server_name.clone(),
                                    title: format!("[{server_name}] Thermal Emergency"),
                                    message: format!(
                                        "CPU reached {}C (threshold {}C); mode={} reason={}",
                                        snapshot.cpu_temp_c.unwrap_or(0),
                                        server.emergency_threshold_c,
                                        snapshot.mode,
                                        snapshot.reason
                                    ),
                                    bypass_cooldown: false,
                                });
                            }
                        } else if !now_emerg && in_emergency {
                            in_emergency = false;
                            if let Some(ref wh) = webhooks {
                                let clear_msg = if snapshot.mode == "monitor-only" {
                                    format!(
                                        "CPU cooled to {}C (monitor-only).",
                                        snapshot.cpu_temp_c.unwrap_or(0)
                                    )
                                } else {
                                    format!(
                                        "CPU cooled to {}C; returned to static {}%.",
                                        snapshot.cpu_temp_c.unwrap_or(0),
                                        snapshot.fan_pct
                                    )
                                };
                                wh.send(AlertEvent {
                                    event_key: "thermal-emergency".to_string(),
                                    level: "info".to_string(),
                                    server: server_name.clone(),
                                    title: format!("[{server_name}] Thermal Emergency Cleared"),
                                    message: clear_msg,
                                    bypass_cooldown: true,
                                });
                            }
                        }
                        if snapshot.reason.contains("rpm-guard-reassert") {
                            if let Some(ref wh) = webhooks {
                                wh.send(AlertEvent {
                                    event_key: "rpm-guard".to_string(),
                                    level: "warn".to_string(),
                                    server: server_name.clone(),
                                    title: format!("[{server_name}] RPM Guard Reasserted"),
                                    message: format!(
                                        "Chassis fan RPM ({}) exceeded guard ({}); static {}% reasserted.",
                                        snapshot.max_fan_rpm.unwrap_or(0),
                                        server.max_fan_rpm_guard.unwrap_or(0),
                                        snapshot.fan_pct
                                    ),
                                    bypass_cooldown: false,
                                });
                            }
                        }

                        // Webhook alerts for prolonged stale external thermal sensors (>= 5m stale)
                        for ext in &snapshot.external_sensors {
                            if ext.stale {
                                let since = *stale_ext_since
                                    .entry(ext.name.clone())
                                    .or_insert_with(Instant::now);
                                if since.elapsed() >= Duration::from_secs(300)
                                    && stale_ext_alerted.insert(ext.name.clone())
                                {
                                    if let Some(ref wh) = webhooks {
                                        wh.send(AlertEvent {
                                            event_key: "external-sensor-stale".to_string(),
                                            level: "warn".to_string(),
                                            server: server_name.clone(),
                                            title: format!(
                                                "[{server_name}] External Sensor '{}' Stale",
                                                ext.name
                                            ),
                                            message: format!(
                                                "External sensor '{}' has been stale for >= 5m; applying fallback floor ({}%).",
                                                ext.name, ext.required_fan_pct
                                            ),
                                            bypass_cooldown: false,
                                        });
                                    }
                                }
                            } else {
                                stale_ext_since.remove(&ext.name);
                                if stale_ext_alerted.remove(&ext.name) {
                                    if let Some(ref wh) = webhooks {
                                        wh.send(AlertEvent {
                                            event_key: "external-sensor-stale".to_string(),
                                            level: "info".to_string(),
                                            server: server_name.clone(),
                                            title: format!(
                                                "[{server_name}] External Sensor '{}' Recovered",
                                                ext.name
                                            ),
                                            message: format!(
                                                "External sensor '{}' is reporting live readings again ({}C).",
                                                ext.name,
                                                ext.temp_c.unwrap_or(0)
                                            ),
                                            bypass_cooldown: true,
                                        });
                                    }
                                }
                            }
                        }

                        local_state = next_state.clone();
                        if let Ok(mut map) = shared_states.lock() {
                            map.insert(server_name.clone(), next_state);
                        }
                        let buffered = tmp_logger.take_buffered();
                        let log_writable = if let Ok(mut log_guard) = logger.lock() {
                            for payload in buffered {
                                log_guard.write_event(payload);
                            }
                            log_guard.is_writable()
                        } else {
                            true
                        };
                        if let Some(ref pub_handle) = mqtt_pub {
                            let mut mqtt_snap = snapshot.clone();
                            if mqtt_snap.chassis_health.is_none() {
                                mqtt_snap.chassis_health =
                                    ch_cache.read().ok().and_then(|c| c.get(&server_name).cloned());
                            }
                            pub_handle.publish_tick(
                                &server_name,
                                &mqtt_snap,
                                server.emergency_threshold_c,
                            );
                        }
                        let drift_hints = if snapshot.mode != "skip" && snapshot.mode != "error" {
                            let static_pct = if snapshot.mode == "static" {
                                Some(snapshot.fan_pct)
                            } else {
                                None
                            };
                            bl_store.record_sample(
                                &server_name,
                                now,
                                static_pct,
                                &snapshot.fans,
                                snapshot.cpu_temp_c,
                                snapshot.inlet_temp_c,
                                snapshot.power_watts,
                            )
                        } else {
                            bl_store.evaluate_host(&server_name, now)
                        };
                        let next_drift_codes: std::collections::HashSet<String> =
                            drift_hints.iter().map(|h| h.code.clone()).collect();
                        let newly_drifting: Vec<_> = drift_hints
                            .iter()
                            .filter(|h| !active_drift_codes.contains(&h.code))
                            .collect();
                        if !newly_drifting.is_empty() {
                            if let Some(ref wh) = webhooks {
                                let titles: Vec<&str> =
                                    newly_drifting.iter().map(|h| h.title.as_str()).collect();
                                let msgs: Vec<&str> =
                                    newly_drifting.iter().map(|h| h.message.as_str()).collect();
                                wh.send(AlertEvent {
                                    event_key: "baseline_drift".to_string(),
                                    level: "warn".to_string(),
                                    server: server_name.clone(),
                                    title: format!(
                                        "[{server_name}] Hardware Baseline Drift: {}",
                                        titles.join("; ")
                                    ),
                                    message: msgs.join(" "),
                                    bypass_cooldown: false,
                                });
                            }
                        } else if !active_drift_codes.is_empty() && next_drift_codes.is_empty() {
                            if let Some(ref wh) = webhooks {
                                wh.send(AlertEvent {
                                    event_key: "baseline_drift".to_string(),
                                    level: "info".to_string(),
                                    server: server_name.clone(),
                                    title: format!("[{server_name}] Baseline Drift Cleared"),
                                    message: "30-day rolling baseline drift hint cleared or baseline reset.".to_string(),
                                    bypass_cooldown: true,
                                });
                            }
                        }
                        active_drift_codes = next_drift_codes;

                        ticks_completed = ticks_completed.saturating_add(1);
                        if let Some(ref store) = telemetry {
                            if let Ok(mut guard) = store.write() {
                                guard.debug_log_writable = log_writable;
                                guard.record_tick(&server_name, snapshot, now);
                                guard.set_baseline_drift_hints(&server_name, drift_hints);
                                if ticks_completed == 1 || ticks_completed % 10 == 0 {
                                    guard.refresh_curve_advice(&server);
                                }
                            }
                        }
                    }
                    Err(err) => {
                        grp_coord.clear_server(&server_name);
                        consecutive_errors = consecutive_errors.saturating_add(1);
                        mark_state_for_reinit(&mut local_state);
                        if consecutive_errors == 3 {
                            if let Some(ref wh) = webhooks {
                                wh.send(AlertEvent {
                                    event_key: "ipmi-outage".to_string(),
                                    level: "crit".to_string(),
                                    server: server_name.clone(),
                                    title: format!("[{server_name}] iDRAC Unreachable"),
                                    message: "3 consecutive IPMI poll failures; retrying in background.".to_string(),
                                    bypass_cooldown: false,
                                });
                            }
                        }
                        if consecutive_errors <= 3 || consecutive_errors % 10 == 0 {
                            let note = if consecutive_errors >= 3 {
                                format!(
                                    " (consecutive={consecutive_errors}; throttling repeat logs)"
                                )
                            } else {
                                String::new()
                            };
                            log_line(&format!("[{server_name}] error={err}{note}"));
                        }
                        let log_writable = if let Ok(mut log_guard) = logger.lock() {
                            log_guard.write_error_event(&server_name, &err);
                            log_guard.is_writable()
                        } else {
                            true
                        };
                        if let Some(ref pub_handle) = mqtt_pub {
                            pub_handle.publish_error(&server_name);
                        }
                        if let Some(ref store) = telemetry {
                            if let Ok(mut guard) = store.write() {
                                guard.debug_log_writable = log_writable;
                                guard.record_error(&server_name, &err, now);
                            }
                        }
                    }
                }

                if stop.load(Ordering::SeqCst) {
                    break;
                }
                let loop_interval =
                    Duration::from_secs(shared_loop_secs.load(Ordering::SeqCst).max(1));
                let next_sleep = if first_cycle {
                    first_cycle = false;
                    loop_interval.saturating_add(steady_phase_offset)
                } else {
                    loop_interval
                };
                wait_interruptible(next_sleep, &stop, &wake);
            }
        }));
    }

    ActiveWorkers {
        stop_flag: cycle_stop,
        wake_pair: cycle_wake,
        worker_handles,
        chassis_handle,
        mqtt_publish_offline,
        mqtt_handle,
        ext_http_handle,
    }
}
