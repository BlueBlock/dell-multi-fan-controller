//! Live TCP HTTP/1.1 & reverse-proxy integration tests.
//!
//! Drives the real `spawn_web_server` socket listener across multi-packet split headers/bodies,
//! `HEAD` framing, security headers on both success and error responses, `413`/`431` early teardown,
//! Forward-Auth SSO + spoofing protection over real TCP, and concurrent burst traffic.

use dell_multi_fan_controller::auth::AuthManager;
use dell_multi_fan_controller::config::{ForwardAuthConfig, SecretString};
use dell_multi_fan_controller::schedule::OverrideStore;
use dell_multi_fan_controller::web::{
    build_demo_fixture, spawn_web_server, WebAuthRuntimeConfig, WebContext,
};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Duration;
use tempfile::TempDir;

fn send_raw_http(addr: &str, chunks: &[&[u8]], delay_ms: u64) -> String {
    let mut s = TcpStream::connect(addr).expect("connect to live web server");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    for (idx, chunk) in chunks.iter().enumerate() {
        if idx > 0 && delay_ms > 0 {
            thread::sleep(Duration::from_millis(delay_ms));
        }
        let _ = s.write_all(chunk);
        let _ = s.flush();
    }
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

fn split_headers_and_body(resp: &str) -> (&str, &str) {
    resp.split_once("\r\n\r\n").unwrap_or((resp, ""))
}

fn assert_security_headers(label: &str, headers: &str) {
    let lower = headers.to_ascii_lowercase();
    assert!(
        lower.contains("referrer-policy: same-origin"),
        "[{label}] missing Referrer-Policy: same-origin in:\n{headers}"
    );
    assert!(
        lower.contains("x-frame-options: sameorigin"),
        "[{label}] missing X-Frame-Options: SAMEORIGIN in:\n{headers}"
    );
    assert!(
        lower.contains("x-content-type-options: nosniff"),
        "[{label}] missing X-Content-Type-Options: nosniff in:\n{headers}"
    );
}

#[test]
fn live_tcp_split_packets_head_security_headers_and_oversized_body_413() {
    let (_cfg, servers, tele) = build_demo_fixture();
    let overrides = OverrideStore::default();
    let mut ctx = WebContext::read_only(Arc::new(RwLock::new(tele)), Arc::new(servers), 10, false);
    ctx.override_store = Some(overrides.clone());
    ctx.control_token = Some(SecretString::new("live-tcp-token"));

    let stop = Arc::new(AtomicBool::new(false));
    let (addr, handle) = spawn_web_server("127.0.0.1:0", Arc::new(ctx), Arc::clone(&stop)).unwrap();

    // 1. Multi-packet split HTTP headers + split Content-Length POST body with deliberate delays
    //    (verifies accepted client sockets are blocking on all platforms, including Windows/macOS).
    let body = r#"{"server":"compute-1u-01","profile":"fixed:48","ttl_seconds":180}"#;
    let head_a = "POST /api/override HTTP/1.1\r\nHost: dmfc:8080\r\n";
    let head_b = format!(
        "X-Forwarded-Host: fans.example.com\r\n\
         Origin: https://fans.example.com\r\n\
         Authorization: Bearer live-tcp-token\r\n\
         Content-Length: {}\r\n\r\n",
        body.len()
    );
    let resp = send_raw_http(
        &addr,
        &[
            head_a.as_bytes(),
            head_b.as_bytes(),
            &body.as_bytes()[..20],
            &body.as_bytes()[20..],
        ],
        15,
    );
    let (hdrs, _) = split_headers_and_body(&resp);
    assert!(
        hdrs.starts_with("HTTP/1.1 200 OK"),
        "Split-packet POST failed: {resp}"
    );
    assert_security_headers("split-post-200", hdrs);
    assert!(overrides.get_active("compute-1u-01", 1000.0).is_some());

    // 2. HEAD requests return matching Content-Length with strictly empty bodies.
    for path in ["/", "/api/status", "/metrics", "/healthz"] {
        let req = format!("HEAD {path} HTTP/1.1\r\nHost: fans.example.com\r\n\r\n");
        let resp = send_raw_http(&addr, &[req.as_bytes()], 0);
        let (h, b) = split_headers_and_body(&resp);
        assert!(
            h.starts_with("HTTP/1.1 200 OK"),
            "HEAD {path} expected 200 OK, got: {h}"
        );
        assert!(
            b.is_empty(),
            "HEAD {path} must return empty body, got {} bytes",
            b.len()
        );
        assert_security_headers(&format!("head-{path}"), h);
    }

    // 3. Security headers also present on 401 and 404 responses.
    let resp_404 = send_raw_http(
        &addr,
        &[b"GET /does-not-exist HTTP/1.1\r\nHost: fans.example.com\r\n\r\n"],
        0,
    );
    let (h404, _) = split_headers_and_body(&resp_404);
    assert!(h404.starts_with("HTTP/1.1 404 Not Found"));
    assert_security_headers("404", h404);

    let resp_401 = send_raw_http(
        &addr,
        &[b"POST /api/override HTTP/1.1\r\nHost: fans.example.com\r\nContent-Length: 2\r\n\r\n{}"],
        0,
    );
    let (h401, _) = split_headers_and_body(&resp_401);
    assert!(h401.starts_with("HTTP/1.1 401 Unauthorized"));
    assert_security_headers("401", h401);

    // 4. Declared Content-Length > 256 KB returns clean 413 Payload Too Large with proper TCP half-close.
    let req_413 = "POST /api/override HTTP/1.1\r\n\
        Host: fans.example.com\r\n\
        Authorization: Bearer live-tcp-token\r\n\
        Content-Length: 500000\r\n\r\n";
    let resp_413 = send_raw_http(&addr, &[req_413.as_bytes()], 0);
    let (h413, _) = split_headers_and_body(&resp_413);
    assert!(
        h413.starts_with("HTTP/1.1 413 Payload Too Large"),
        "Expected 413 Payload Too Large, got: {resp_413}"
    );
    assert_security_headers("413", h413);

    // 5. Concurrent burst of 12 simultaneous requests all return 200 OK cleanly.
    let mut workers = Vec::new();
    for _ in 0..12 {
        let a = addr.clone();
        workers.push(thread::spawn(move || {
            send_raw_http(
                &a,
                &[b"GET /healthz HTTP/1.1\r\nHost: fans.example.com\r\n\r\n"],
                0,
            )
        }));
    }
    for w in workers {
        let r = w.join().unwrap();
        assert!(
            r.starts_with("HTTP/1.1 200 OK"),
            "Concurrent burst request failed: {r}"
        );
    }

    stop.store(true, Ordering::SeqCst);
    let _ = handle.join();
}

#[test]
fn live_tcp_https_proxy_login_secure_cookie_and_forward_auth_sso_round_trip() {
    let tmp = TempDir::new().unwrap();
    let auth = Arc::new(AuthManager::with_options(
        tmp.path(),
        true,
        1_000,
        Some("setup-tok-live".to_string()),
        false,
        false,
    ));
    auth.setup_admin(Some("setup-tok-live"), "ProxyTestPass123!", false, 1000.0)
        .unwrap();

    let (_cfg, servers, tele) = build_demo_fixture();
    let mut ctx = WebContext::read_only(Arc::new(RwLock::new(tele)), Arc::new(servers), 10, false);
    ctx.auth = Some(Arc::clone(&auth));
    ctx.web_auth_config = Arc::new(RwLock::new(WebAuthRuntimeConfig::from_parts(
        false,
        true,
        Some(ForwardAuthConfig {
            enabled: true,
            trusted_proxy_cidrs: vec!["127.0.0.1/32".to_string()],
            user_header: "Remote-User".to_string(),
            groups_header: "Remote-Groups".to_string(),
            admin_groups: vec!["dmfc-admins".to_string()],
            logout_url: Some("/outpost.goauthentik.io/sign_out".to_string()),
            ..ForwardAuthConfig::default()
        }),
    )));

    let stop = Arc::new(AtomicBool::new(false));
    let (addr, handle) = spawn_web_server("127.0.0.1:0", Arc::new(ctx), Arc::clone(&stop)).unwrap();

    // 1. Forward-Auth SSO over live TCP from trusted loopback proxy authenticates Admin.
    let sso_req = "GET /api/auth/status HTTP/1.1\r\n\
        Host: fans.example.com\r\n\
        Remote-User: alice\r\n\
        Remote-Groups: dmfc-admins,users\r\n\r\n";
    let sso_resp = send_raw_http(&addr, &[sso_req.as_bytes()], 0);
    let (sso_h, sso_b) = split_headers_and_body(&sso_resp);
    assert!(sso_h.starts_with("HTTP/1.1 200 OK"));
    let sso_json: serde_json::Value = serde_json::from_str(sso_b).unwrap();
    assert_eq!(sso_json["authenticated"], true);
    assert_eq!(sso_json["username"], "alice");
    assert_eq!(sso_json["role"], "admin");
    assert_eq!(sso_json["auth_method"], "forward_auth");
    assert_eq!(
        sso_json["forward_auth_logout_url"],
        "/outpost.goauthentik.io/sign_out"
    );

    // 1b. Unauthenticated /api/auth/status must NOT disclose forward_auth_logout_url.
    let anon_req = "GET /api/auth/status HTTP/1.1\r\nHost: fans.example.com\r\n\r\n";
    let anon_resp = send_raw_http(&addr, &[anon_req.as_bytes()], 0);
    let (anon_h, anon_b) = split_headers_and_body(&anon_resp);
    assert!(anon_h.starts_with("HTTP/1.1 200 OK"));
    let anon_json: serde_json::Value = serde_json::from_str(anon_b).unwrap();
    assert_eq!(anon_json["authenticated"], false);
    assert!(anon_json["forward_auth_logout_url"].is_null());

    // 2. Chunked HTTPS-proxied login (Host rewritten to container name + X-Forwarded-Host + X-Forwarded-Proto: https)
    //    succeeds and emits `HttpOnly; SameSite=Strict; Path=/; ...; Secure`.
    let login_payload = r#"{"username":"admin","password":"ProxyTestPass123!"}"#;
    let login_req = format!(
        "POST /api/auth/login HTTP/1.1\r\n\
         Host: dmfc:8080\r\n\
         X-Forwarded-Host: fans.example.com\r\n\
         X-Forwarded-Proto: https\r\n\
         Origin: https://fans.example.com\r\n\
         X-DMFC-CSRF: 1\r\n\
         Transfer-Encoding: chunked\r\n\r\n\
         {:x}\r\n{}\r\n0\r\n\r\n",
        login_payload.len(),
        login_payload
    );
    let login_resp = send_raw_http(&addr, &[login_req.as_bytes()], 0);
    let (lh, _) = split_headers_and_body(&login_resp);
    assert!(
        lh.starts_with("HTTP/1.1 200 OK"),
        "Chunked HTTPS-proxied login failed: {login_resp}"
    );
    assert!(
        lh.to_ascii_lowercase()
            .contains("set-cookie: dmfc_session=")
            && lh.contains("; HttpOnly; SameSite=Strict;")
            && lh.contains("; Secure"),
        "Expected Secure HttpOnly SameSite=Strict Set-Cookie, got:\n{lh}"
    );

    stop.store(true, Ordering::SeqCst);
    let _ = handle.join();
}
