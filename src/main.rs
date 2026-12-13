use dell_multi_fan_controller::config::{
    load_config, load_config_metadata_only, ControlStrategy, ControllerConfig, FanBand, HaRole,
    MqttConfig, SecretString, ServerConfig,
};
use dell_multi_fan_controller::controller::{
    apply_shutdown_safety_parallel, control_server_with_snapshot, initial_state, log_line,
    mark_state_for_reinit, DebugLogger, ServerState,
};
use dell_multi_fan_controller::ha::{probe_primary_healthz, HaCoordinator, HaTransition};
use dell_multi_fan_controller::ipmi::IpmitoolRunner;
use dell_multi_fan_controller::mqtt::{spawn_mqtt_publisher_with_offline_flag, MqttPublisher};
use dell_multi_fan_controller::probe::run_probe;
use dell_multi_fan_controller::summary::summarize_log_path;
use dell_multi_fan_controller::telemetry::TelemetryState;
use dell_multi_fan_controller::web::{
    build_demo_fixture, spawn_web_server, tick_demo_state, WebContext,
};
use dell_multi_fan_controller::webhooks::{
    spawn_webhook_dispatcher, AlertEvent, WebhookDispatcher,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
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
  {name} --probe [--config <path>] [--server <name>]\n  \
  IPMI_PASSWORD='<password>' {name} --probe-host <host> [--probe-user <user>] [--probe-timeout <sec>]\n  \
  {name} --summarize-log <path> [--config <path>]\n  \
  {name} --demo-ui [--web-ui-bind <addr>]\n\n\
Options:\n  \
  --config <path>          Path to servers.json (default: $CONFIG_PATH or /app/config/servers.json)\n  \
  --check-config           Validate configuration and exit without contacting iDRAC hosts\n  \
  --no-web-ui              Disable the built-in Web UI (or set WEB_UI_ENABLED=false)\n  \
  --web-ui-bind <addr>     Web UI listen address (default: 0.0.0.0:8080 or $WEB_UI_BIND)\n  \
  --demo-ui                Run the Web UI locally with simulated Dell servers (no iDRAC required)\n  \
  --probe                  Run read-only scrubbed hardware probe for servers in servers.json\n  \
  --server <name>          Limit --probe to one server name from servers.json\n  \
  --probe-host <host>      Run standalone read-only scrubbed probe (reads password from $IPMI_PASSWORD)\n  \
  --probe-user <user>      iDRAC username for --probe-host (default: root)\n  \
  --probe-timeout <sec>    Per-command IPMI timeout in seconds for --probe-host (default: 20)\n  \
  --summarize-log <path>   Summarize JSONL fan history (incl. rotated backups) into scrubbed Markdown\n  \
  -V, --version            Print version and exit\n  \
  -h, --help               Print this help message"
    );
}

fn run_demo_ui(cli_bind: Option<String>) -> ExitCode {
    let (_ctrl, servers, state) = build_demo_fixture();
    let bind_addr = cli_bind
        .or_else(|| std::env::var("WEB_UI_BIND").ok())
        .unwrap_or_else(|| "127.0.0.1:8080".to_string());

    let stop_requested = Arc::new(AtomicBool::new(false));
    let wake_pair = Arc::new((Mutex::new(false), Condvar::new()));
    install_signal_handler(&stop_requested, &wake_pair);

    let telemetry = Arc::new(RwLock::new(state));
    let ctx = Arc::new(WebContext {
        telemetry: Arc::clone(&telemetry),
        servers: Arc::new(servers),
        default_timeout_seconds: 20,
        demo_mode: true,
    });

    let (bound_addr, web_handle) =
        match spawn_web_server(&bind_addr, ctx, Arc::clone(&stop_requested)) {
            Ok(res) => res,
            Err(err) => {
                log_line(&format!("Fatal Web UI error: {err}"));
                return ExitCode::FAILURE;
            }
        };

    log_line(&format!(
        "Demo Web UI running at http://{bound_addr} (simulated Dell servers, no IPMI calls). Press Ctrl+C to stop."
    ));

    let mut tick = 1u64;
    while !stop_requested.load(Ordering::SeqCst) {
        wait_interruptible(Duration::from_secs(5), &stop_requested, &wake_pair);
        if stop_requested.load(Ordering::SeqCst) {
            break;
        }
        if let Ok(mut guard) = telemetry.write() {
            tick_demo_state(&mut guard, tick);
        }
        tick += 1;
    }

    let _ = web_handle.join();
    log_line("Demo Web UI stopped.");
    ExitCode::SUCCESS
}

fn run_standalone_probe(host: String, user: String, timeout_seconds: u64) -> ExitCode {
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
        enabled: true,
        monitor_only: false,
        idrac_host: host,
        idrac_username: user,
        idrac_password: password,
        hysteresis_down_c: 2,
        min_step_hold_seconds: 180,
        emergency_threshold_c: 72,
        emergency_release_delta_c: 4,
        reassert_static_every_loops: 10,
        pre_static_raw_commands: Vec::new(),
        pre_static_raw_required: false,
        force_static_mode: false,
        shutdown_fan_pct: None,
        max_fan_rpm_guard: None,
        command_timeout_seconds: Some(timeout_seconds),
        max_step_down_bands: None,
        auto_damp_hunting: false,
        predictive_lead_seconds: 0,
        inlet_temp_boost_threshold_c: None,
        inlet_fan_offset_pct: 5,
        control_strategy: ControlStrategy::Curve,
        pid: None,
        fan_curve: vec![FanBand {
            temp_gte_c: 0,
            fan_pct: 20,
        }],
    };

    eprintln!("Running read-only scrubbed hardware probe (timeout={timeout_seconds}s)...");
    let runner = IpmitoolRunner::default();
    let report = run_probe(&runner, &server, timeout_seconds);

    if !report.has_any_data() {
        eprintln!(
            "Error: all read-only IPMI probe commands failed. Verify iDRAC reachability, IPMI-over-LAN, and credentials."
        );
        return ExitCode::FAILURE;
    }

    print!("{}", report.to_markdown("Host #1"));
    eprintln!(
        "\nProbe complete. Please review the scrubbed Markdown above before pasting into a GitHub Hardware Compatibility Report."
    );
    ExitCode::SUCCESS
}

fn run_config_probe(config_path: &Path, server_filter: Option<&str>) -> ExitCode {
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
        print!("{}", report.to_markdown(&host_label));
    }

    if !any_succeeded {
        eprintln!(
            "Error: all read-only IPMI probe commands failed. Verify iDRAC reachability, IPMI-over-LAN, and credentials."
        );
        return ExitCode::FAILURE;
    }

    eprintln!(
        "\nProbe complete. Please review the scrubbed Markdown above before pasting into a GitHub Hardware Compatibility Report."
    );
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

    let servers = match config_path {
        Some(cfg) => match load_config_metadata_only(cfg) {
            Ok((_ctrl, servers)) => Some(servers),
            Err(err) => {
                eprintln!("Warning: unable to load curve profiles from config: {err}");
                None
            }
        },
        None => None,
    };

    print!("{}", summary.to_markdown(servers.as_deref()));
    eprintln!(
        "\nSummary complete ({} host(s), {} events). Please review before sharing publicly.",
        summary.host_count(),
        summary.parsed_events
    );
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut check_only = false;
    let mut probe_config = false;
    let mut probe_server_filter: Option<String> = None;
    let mut probe_host: Option<String> = None;
    let mut probe_user = "root".to_string();
    let mut probe_timeout: u64 = 20;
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

    if let Some(log_path) = summarize_log {
        return run_log_summary(&log_path, cli_config_path.as_deref());
    }

    if let Some(host) = probe_host {
        return run_standalone_probe(host, probe_user, probe_timeout);
    }

    let config_path = cli_config_path
        .or_else(|| std::env::var("CONFIG_PATH").ok().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("/app/config/servers.json"));

    if probe_config {
        return run_config_probe(&config_path, probe_server_filter.as_deref());
    }

    log_line(&format!("Loading config: {}", config_path.display()));

    let (controller_config, servers) = match load_config(&config_path) {
        Ok(parsed) => parsed,
        Err(err) => {
            log_line(&format!("Fatal config error: {err}"));
            return ExitCode::FAILURE;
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
    let active_mqtt_config = controller_config.mqtt.clone().filter(|cfg| {
        if let Some(enabled_override) = mqtt_env_override {
            enabled_override
        } else {
            cfg.enabled
        }
    });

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

    let stop_requested = Arc::new(AtomicBool::new(false));
    let wake_pair = Arc::new((Mutex::new(false), Condvar::new()));
    install_signal_handler(&stop_requested, &wake_pair);

    let enabled_servers = Arc::new(enabled_servers);
    let (telemetry_store, web_handle) = if web_ui_enabled {
        let mut telemetry_state = TelemetryState::new(
            &controller_config,
            &enabled_servers,
            now_epoch_seconds(),
            false,
        );
        if let Some(ref log_path) = controller_config.debug_log_path {
            telemetry_state.seed_from_jsonl_path(Path::new(log_path));
        }
        let store = Arc::new(RwLock::new(telemetry_state));
        let web_ctx = Arc::new(WebContext {
            telemetry: Arc::clone(&store),
            servers: Arc::clone(&enabled_servers),
            default_timeout_seconds: controller_config.command_timeout_seconds,
            demo_mode: false,
        });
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

    let live_configs: Arc<RwLock<HashMap<String, ServerConfig>>> = Arc::new(RwLock::new(
        enabled_servers
            .iter()
            .map(|s| (s.name.clone(), s.clone()))
            .collect(),
    ));
    let mut last_config_text = std::fs::read_to_string(&config_path).unwrap_or_default();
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

    let (webhook_dispatcher, webhook_handle) = match spawn_webhook_dispatcher(
        controller_config.webhooks.clone(),
        Arc::clone(&stop_requested),
    ) {
        Some((dispatcher, handle)) => {
            let enabled_hooks = controller_config
                .webhooks
                .iter()
                .filter(|w| w.enabled)
                .count();
            log_line(&format!(
                "Alert webhooks enabled ({enabled_hooks} target(s))."
            ));
            (Some(dispatcher), Some(handle))
        }
        None => (None, None),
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
            &states,
            &debug_logger,
            &telemetry_store,
            &active_mqtt_config,
            &webhook_dispatcher,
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

            if let Some(watch_dur) = config_watch_interval {
                if last_config_check.elapsed() >= watch_dur {
                    last_config_check = Instant::now();
                    try_hot_reload_config(
                        &config_path,
                        &mut last_config_text,
                        &live_configs,
                        &telemetry_store,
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
                        &states,
                        &debug_logger,
                        &telemetry_store,
                        &active_mqtt_config,
                        &webhook_dispatcher,
                    ));
                }
                HaTransition::DemoteToStandby => {
                    log_line(&format!(
                        "HA FAILBACK: primary healthy for >= {}s — yielding back to HOT STANDBY",
                        controller_config.ha.failback_delay_seconds
                    ));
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
                        // Do NOT publish MQTT offline or run IPMI shutdown-safety on failback:
                        // Primary is already healthy and actively managing iDRACs.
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
        // Standalone / Primary coordinator loop: handles zero-downtime config hot-reload and runtime limit.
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
            if let Some(watch_dur) = config_watch_interval {
                if last_config_check.elapsed() >= watch_dur {
                    last_config_check = Instant::now();
                    try_hot_reload_config(
                        &config_path,
                        &mut last_config_text,
                        &live_configs,
                        &telemetry_store,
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
        }
    }

    let was_actively_controlling = active_workers.is_some();
    if let Some(workers) = active_workers.take() {
        workers.stop_and_join(true);
    }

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
    ExitCode::SUCCESS
}

fn try_hot_reload_config(
    config_path: &Path,
    last_config_text: &mut String,
    live_configs: &Arc<RwLock<HashMap<String, ServerConfig>>>,
    telemetry_store: &Option<Arc<RwLock<TelemetryState>>>,
) {
    let Ok(new_text) = std::fs::read_to_string(config_path) else {
        return;
    };
    if new_text == *last_config_text {
        return;
    }
    *last_config_text = new_text;

    match load_config(config_path) {
        Ok((_new_ctrl, new_servers)) => {
            let mut updated_list = Vec::new();
            if let Ok(mut map) = live_configs.write() {
                for srv in new_servers {
                    if srv.enabled && map.contains_key(&srv.name) {
                        map.insert(srv.name.clone(), srv.clone());
                        updated_list.push(srv);
                    }
                }
            }
            if !updated_list.is_empty() {
                log_line(&format!(
                    "Config hot-reload applied in-place for {} server(s) (zero downtime).",
                    updated_list.len()
                ));
                if let Some(ref store) = telemetry_store {
                    if let Ok(mut guard) = store.write() {
                        guard.apply_hot_reload_configs(&updated_list, now_epoch_seconds());
                    }
                }
            }
        }
        Err(err) => {
            log_line(&format!(
                "Warning: config hot-reload rejected (keeping active config): {err}"
            ));
        }
    }
}

struct ActiveWorkers {
    stop_flag: Arc<AtomicBool>,
    wake_pair: Arc<(Mutex<bool>, Condvar)>,
    worker_handles: Vec<std::thread::JoinHandle<()>>,
    mqtt_publish_offline: Arc<AtomicBool>,
    mqtt_handle: Option<std::thread::JoinHandle<()>>,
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
        if let Some(handle) = self.mqtt_handle {
            let _ = handle.join();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_active_workers(
    controller_config: &ControllerConfig,
    enabled_servers: &Arc<Vec<ServerConfig>>,
    live_configs: &Arc<RwLock<HashMap<String, ServerConfig>>>,
    states: &Arc<Mutex<HashMap<String, ServerState>>>,
    debug_logger: &Arc<Mutex<DebugLogger>>,
    telemetry_store: &Option<Arc<RwLock<TelemetryState>>>,
    active_mqtt_config: &Option<MqttConfig>,
    webhook_dispatcher: &Option<WebhookDispatcher>,
) -> ActiveWorkers {
    let cycle_stop = Arc::new(AtomicBool::new(false));
    let cycle_wake = Arc::new((Mutex::new(false), Condvar::new()));
    let mqtt_publish_offline = Arc::new(AtomicBool::new(true));

    let (mqtt_publisher, mqtt_handle): (
        Option<MqttPublisher>,
        Option<std::thread::JoinHandle<()>>,
    ) = if let Some(mqtt_cfg) = active_mqtt_config.clone() {
        let (publisher, handle) = spawn_mqtt_publisher_with_offline_flag(
            mqtt_cfg,
            (**enabled_servers).clone(),
            Arc::clone(&cycle_stop),
            Arc::clone(&mqtt_publish_offline),
        );
        (Some(publisher), Some(handle))
    } else {
        (None, None)
    };

    let loop_runner = Arc::new(IpmitoolRunner::with_stop_flag(Arc::clone(&cycle_stop)));
    let loop_interval = Duration::from_secs(controller_config.loop_interval_seconds);
    let default_timeout = controller_config.command_timeout_seconds;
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
        let shared_states = Arc::clone(states);
        let telemetry = telemetry_store.clone();
        let mqtt_pub = mqtt_publisher.clone();
        let webhooks = webhook_dispatcher.clone();
        let startup_micro_stagger = Duration::from_millis((idx as u64).saturating_mul(250));
        let steady_phase_offset =
            Duration::from_secs((idx as u64).saturating_mul(stagger_step_secs));

        worker_handles.push(std::thread::spawn(move || {
            let server_name = initial_server.name.clone();
            let mut local_state = initial_state(&initial_server);
            let mut consecutive_errors: u32 = 0;
            let mut in_emergency = false;
            let mut ticks_completed: u64 = 0;
            let mut first_cycle = true;

            if !startup_micro_stagger.is_zero() {
                wait_interruptible(startup_micro_stagger, &stop, &wake);
            }

            while !stop.load(Ordering::SeqCst) {
                let server = shared_configs
                    .read()
                    .ok()
                    .and_then(|map| map.get(&server_name).cloned())
                    .unwrap_or_else(|| initial_server.clone());
                let host_timeout = server.effective_timeout(default_timeout);

                let now = now_epoch_seconds();
                let mut tmp_logger = DebugLogger::buffered();
                let cycle_res = control_server_with_snapshot(
                    runner.as_ref(),
                    &server,
                    &local_state,
                    host_timeout,
                    &mut tmp_logger,
                    now,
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

                        // Webhook alerts for emergency enter/exit and RPM-guard reasserts
                        let now_emerg = snapshot.mode == "dell-dynamic"
                            || snapshot.reason.contains("emergency");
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
                            pub_handle.publish_tick(
                                &server_name,
                                &snapshot,
                                server.emergency_threshold_c,
                            );
                        }
                        ticks_completed = ticks_completed.saturating_add(1);
                        if let Some(ref store) = telemetry {
                            if let Ok(mut guard) = store.write() {
                                guard.debug_log_writable = log_writable;
                                guard.record_tick(&server_name, snapshot, now);
                                if ticks_completed == 1 || ticks_completed % 10 == 0 {
                                    guard.refresh_curve_advice(&server);
                                }
                            }
                        }
                    }
                    Err(err) => {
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
        mqtt_publish_offline,
        mqtt_handle,
    }
}
