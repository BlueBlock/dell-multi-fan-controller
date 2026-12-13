use dell_multi_fan_controller::config::load_config;
use dell_multi_fan_controller::controller::{
    apply_shutdown_safety, control_server, initial_state, log_line, DebugLogger, ServerState,
};
use dell_multi_fan_controller::ipmi::IpmitoolRunner;
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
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

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut check_only = false;
    let mut cli_config_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-V" | "--version" => {
                println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "-h" | "--help" => {
                println!(
                    "{} {}\n\nUsage: {} [--check-config] [--config <path>] [--version]\n\nOptions:\n  --config <path>  Path to servers.json (default: $CONFIG_PATH or /app/config/servers.json)\n  --check-config   Validate configuration and exit without contacting iDRAC hosts\n  -V, --version    Print version and exit\n  -h, --help       Print this help message",
                    env!("CARGO_PKG_NAME"),
                    env!("CARGO_PKG_VERSION"),
                    env!("CARGO_PKG_NAME")
                );
                return ExitCode::SUCCESS;
            }
            "--check-config" => {
                check_only = true;
            }
            "--config" => {
                i += 1;
                if let Some(val) = args.get(i) {
                    cli_config_path = Some(PathBuf::from(val));
                } else {
                    log_line("Fatal CLI error: --config requires a file path");
                    return ExitCode::FAILURE;
                }
            }
            other => {
                log_line(&format!("Fatal CLI error: unknown argument '{other}'"));
                return ExitCode::FAILURE;
            }
        }
        i += 1;
    }

    let config_path = cli_config_path
        .or_else(|| std::env::var("CONFIG_PATH").ok().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("/app/config/servers.json"));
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

    if check_only {
        log_line(&format!(
            "Configuration OK. enabled_servers={} loop_interval={}s timeout={}s",
            enabled_servers.len(),
            controller_config.loop_interval_seconds,
            controller_config.command_timeout_seconds
        ));
        return ExitCode::SUCCESS;
    }

    let mut states: HashMap<String, ServerState> = enabled_servers
        .iter()
        .map(|s| (s.name.clone(), initial_state(s)))
        .collect();

    log_line(&format!(
        "Controller starting. servers={} loop_interval={}s timeout={}s",
        enabled_servers.len(),
        controller_config.loop_interval_seconds,
        controller_config.command_timeout_seconds
    ));

    if controller_config.max_runtime_minutes > 0 {
        log_line(&format!(
            "Maximum runtime window: {} minutes",
            controller_config.max_runtime_minutes
        ));
    }
    if let Some(ref path) = controller_config.debug_log_path {
        log_line(&format!("Debug log path: {path}"));
    }

    let stop_requested = Arc::new(AtomicBool::new(false));
    let wake_pair = Arc::new((Mutex::new(false), Condvar::new()));

    {
        let stop_flag = Arc::clone(&stop_requested);
        let wake = Arc::clone(&wake_pair);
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

    let runner = IpmitoolRunner;
    let mut debug_logger = DebugLogger::new(controller_config.debug_log_path.clone());
    let start_instant = Instant::now();
    let max_runtime = if controller_config.max_runtime_minutes > 0 {
        Some(Duration::from_secs(
            controller_config.max_runtime_minutes.saturating_mul(60),
        ))
    } else {
        None
    };
    let loop_interval = Duration::from_secs(controller_config.loop_interval_seconds);

    while !stop_requested.load(Ordering::SeqCst) {
        for server in &enabled_servers {
            if stop_requested.load(Ordering::SeqCst) {
                break;
            }
            let current_state = &states[&server.name];
            let host_timeout = server.effective_timeout(controller_config.command_timeout_seconds);
            match control_server(
                &runner,
                server,
                current_state,
                host_timeout,
                &mut debug_logger,
                now_epoch_seconds(),
            ) {
                Ok(next_state) => {
                    states.insert(server.name.clone(), next_state);
                }
                Err(err) => {
                    log_line(&format!("[{}] error={err}", server.name));
                }
            }
        }

        if stop_requested.load(Ordering::SeqCst) {
            break;
        }

        if let Some(limit) = max_runtime {
            if start_instant.elapsed() >= limit {
                stop_requested.store(true, Ordering::SeqCst);
                break;
            }
            let remaining = limit.saturating_sub(start_instant.elapsed());
            wait_interruptible(loop_interval.min(remaining), &stop_requested, &wake_pair);
            if start_instant.elapsed() >= limit {
                stop_requested.store(true, Ordering::SeqCst);
                break;
            }
        } else {
            wait_interruptible(loop_interval, &stop_requested, &wake_pair);
        }
    }

    apply_shutdown_safety(
        &runner,
        &enabled_servers,
        controller_config.command_timeout_seconds,
    );
    ExitCode::SUCCESS
}
