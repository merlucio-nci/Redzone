#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use redzone_monitor::Snapshot;
use thiserror::Error;

const CONTENT_SECURITY_POLICY: &str = "default-src 'none'; script-src 'unsafe-inline'; \
     style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'";

#[derive(Clone)]
struct AppState {
    snapshot: Arc<RwLock<Snapshot>>,
    require_loopback_host: bool,
}

pub const INDEX_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>redzone</title>
<style>
:root { color-scheme: dark; --bg:#111318; --panel:#1b1f27; --line:#2c3340; --text:#e7e9ee; --muted:#98a2b3; --accent:#7dd3fc; }
* { box-sizing: border-box; }
body { margin:0; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; background:var(--bg); color:var(--text); }
header { padding:1.2rem 1.5rem; border-bottom:1px solid var(--line); background:var(--panel); }
h1 { margin:0 0 .35rem; font-size:1.35rem; color:var(--accent); }
h2 { font-size:1rem; margin:1.5rem 0 .6rem; color:var(--accent); }
main { max-width:1100px; margin:0 auto; padding:1rem 1.5rem 3rem; }
.cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(130px,1fr)); gap:.6rem; margin-top:1rem; }
.card { background:var(--panel); border:1px solid var(--line); border-radius:6px; padding:.7rem .8rem; }
.label { color:var(--muted); font-size:.72rem; text-transform:uppercase; letter-spacing:.06em; }
.value { font-size:1.3rem; margin-top:.25rem; }
details { background:var(--panel); border:1px solid var(--line); border-radius:6px; padding:.6rem .8rem; margin:.55rem 0; }
summary { cursor:pointer; }
pre { overflow:auto; background:#0d1015; border:1px solid var(--line); padding:.6rem; border-radius:4px; font-size:.78rem; }
ul { padding-left:1.2rem; }
li { margin:.3rem 0; color:var(--muted); }
footer { border-top:1px solid var(--line); padding:1rem 1.5rem; color:var(--muted); font-size:.8rem; }
</style>
</head>
<body>
<header>
  <h1>redzone</h1>
  <div id="campaign">Loading local snapshot...</div>
  <div id="hardening" style="color:var(--muted);font-size:.8rem;margin-top:.35rem;">Hardening: loading...</div>
</header>
<main>
  <section class="cards" id="cards"></section>
  <section><h2>Bugs</h2><div id="groups"></div></section>
  <section><h2>Unkeyed and notices</h2><ul id="notices"></ul></section>
</main>
<footer>Local-only console. No external resources. Reads one immutable Snapshot from the monitor.</footer>
<script>
const $ = (id) => document.getElementById(id);
function node(tag, value, className) {
  const element = document.createElement(tag);
  if (value !== undefined) element.textContent = String(value);
  if (className) element.className = className;
  return element;
}
function card(label, value) {
  const element = node('div', undefined, 'card');
  element.append(node('div', label, 'label'), node('div', value, 'value'));
  return element;
}
function hexdump(bytes) {
  const lines = [];
  for (let offset = 0; offset < bytes.length; offset += 16) {
    const chunk = bytes.slice(offset, offset + 16);
    const hex = Array.from(chunk).map((b) => b.toString(16).padStart(2, '0')).join(' ');
    const ascii = Array.from(chunk).map((b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : '.')).join('');
    lines.push(offset.toString(16).padStart(8, '0') + '  ' + hex.padEnd(47, ' ') + '  ' + ascii);
  }
  return lines.join('\n');
}
function render(snapshot) {
  document.title = 'redzone campaign ' + snapshot.campaign.id;
  $('campaign').textContent = 'Campaign ' + snapshot.campaign.id + ' · ' + snapshot.campaign.target +
    ' · ' + snapshot.campaign.status + ' · ' + snapshot.campaign.provenance;
  $('hardening').textContent = snapshot.hardening
    ? 'Hardening: ' + snapshot.hardening.summary
    : 'Hardening: unavailable (target binary not inspectable)';
  $('cards').replaceChildren(
    card('Crashes', snapshot.totals.crashes),
    card('Groups', snapshot.totals.groups),
    card('Unkeyed', snapshot.totals.unkeyed),
    card('Execs', snapshot.totals.execs_done),
    card('Edges', snapshot.stats ? snapshot.stats.edges_found : (snapshot.totals.latest_edges ?? 0)),
    card('Saved crashes', snapshot.totals.saved_crashes),
    card('Exploitable', snapshot.totals.exploitable),
    card('Info leak', snapshot.totals.info_leak),
    card('Not exploitable', snapshot.totals.not_exploitable)
  );
  const groups = $('groups');
  const openGroups = new Set(
    Array.from(groups.querySelectorAll('details[open]')).map((element) => element.dataset.groupKey)
  );
  groups.replaceChildren();
  if (snapshot.groups.length === 0) groups.append(node('p', 'No keyed bug groups.'));
  for (const [index, group] of snapshot.groups.entries()) {
    const details = document.createElement('details');
    details.dataset.groupKey = group.stack_hash || String(index);
    details.open = openGroups.has(details.dataset.groupKey);
    const summary = node('summary', '[' + group.classification.severity + ' | ' +
      (group.primitive || 'unknown') + '] ' + group.summary +
      ' (' + group.crash_count + ' crash' + (group.crash_count === 1 ? '' : 'es') + ')');
    details.append(summary);
    details.append(node('p', 'Decided by ' + group.classification.decided_by +
      ' · security relevant: ' + (group.security_relevant ? 'yes' : 'no') +
      ' · input ' + group.input_size + ' bytes'));
    if (group.heap_summary) {
      details.append(node('p', 'Heap: ' + group.heap_summary));
    }
    details.append(node('pre', hexdump(group.poc_preview)));
    const frames = group.frames.map((frame, index) => '#' + index + ' ' + frame.function + ' ' +
      (frame.file ?? '<unknown>') + ':' + (frame.line ?? 0)).join('\n');
    details.append(node('pre', frames));
    groups.append(details);
  }
  const notices = $('notices');
  notices.replaceChildren();
  if (snapshot.notices.length === 0) notices.append(node('li', 'No notices.'));
  for (const notice of snapshot.notices) notices.append(node('li', notice.code + ': ' + notice.message));
  notices.append(node('li', 'Unkeyed crashes: ' + snapshot.unkeyed.length));
}
async function refresh() {
  try {
    const response = await fetch('/api/snapshot', { cache: 'no-store' });
    if (!response.ok) return;
    render(await response.json());
  } catch (error) {
    console.error(error);
  }
}
refresh();
setInterval(refresh, 1000);
</script>
</body>
</html>
"#;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DashboardError {
    #[error("dashboard I/O error: {source}. Check the bind address and permissions.")]
    Io {
        #[from]
        source: std::io::Error,
    },

    #[error("dashboard JSON error: {source}. This is a bug in redzone-dashboard.")]
    Json {
        #[from]
        source: serde_json::Error,
    },
}

#[must_use]
pub fn exposure_warning(bind: SocketAddr) -> Option<String> {
    if bind.ip().is_loopback() {
        None
    } else {
        Some(format!(
            "WARNING: redzone dashboard is bound to {bind}, not loopback. The dashboard has no \
             authentication; expose it only on a trusted network."
        ))
    }
}

pub fn snapshot_json(snapshot: &Snapshot) -> Result<String, DashboardError> {
    Ok(serde_json::to_string_pretty(snapshot)?)
}

pub fn router(snapshot: Arc<RwLock<Snapshot>>) -> Router {
    router_with_host_guard(snapshot, true)
}

pub fn router_with_host_guard(
    snapshot: Arc<RwLock<Snapshot>>,
    require_loopback_host: bool,
) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/api/snapshot", get(api_snapshot))
        .with_state(AppState {
            snapshot,
            require_loopback_host,
        })
}

fn secure(response: Response) -> Response {
    let mut response = response;
    let headers = response.headers_mut();
    headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(CONTENT_SECURITY_POLICY),
    );
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        HeaderName::from_static("cache-control"),
        HeaderValue::from_static("no-store"),
    );
    response
}

fn host_is_loopback(host: &str) -> bool {
    let host = host.trim();
    if let Some(rest) = host.strip_prefix('[') {
        let Some((address, suffix)) = rest.split_once(']') else {
            return false;
        };
        if address != "::1" {
            return false;
        }
        return suffix.is_empty() || valid_port_suffix(suffix);
    }
    let (name, port) = match host.rsplit_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (host, None),
    };
    if let Some(port) = port
        && !valid_port(port)
    {
        return false;
    }
    name.eq_ignore_ascii_case("localhost") || name == "127.0.0.1"
}

fn valid_port_suffix(suffix: &str) -> bool {
    suffix
        .strip_prefix(':')
        .is_some_and(|port| !port.is_empty() && valid_port(port))
}

fn valid_port(port: &str) -> bool {
    !port.is_empty() && port.chars().all(|character| character.is_ascii_digit())
}

fn host_header_is_allowed(headers: &HeaderMap, require_loopback: bool) -> bool {
    if !require_loopback {
        return true;
    }
    let Some(value) = headers.get(HeaderName::from_static("host")) else {
        return true;
    };
    value.to_str().is_ok_and(host_is_loopback)
}

async fn index(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !host_header_is_allowed(&headers, state.require_loopback_host) {
        return StatusCode::FORBIDDEN.into_response();
    }
    secure(Html(INDEX_HTML).into_response())
}

async fn api_snapshot(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !host_header_is_allowed(&headers, state.require_loopback_host) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(snapshot) = state.snapshot.read() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    secure(Json(snapshot.clone()).into_response())
}

pub async fn serve(
    snapshot: Arc<RwLock<Snapshot>>,
    bind: SocketAddr,
) -> Result<(), DashboardError> {
    if let Some(warning) = exposure_warning(bind) {
        eprintln!("{warning}");
    }
    let listener = tokio::net::TcpListener::bind(bind).await?;
    axum::serve(
        listener,
        router_with_host_guard(snapshot, bind.ip().is_loopback()),
    )
    .await?;
    Ok(())
}

pub fn serve_blocking(
    snapshot: Arc<RwLock<Snapshot>>,
    bind: SocketAddr,
) -> Result<(), DashboardError> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(serve(snapshot, bind))
}

#[cfg(test)]
mod tests {
    use super::*;
    use redzone_monitor::{
        CampaignStatus, CampaignView, CoverageView, HardeningView, Provenance, Snapshot, Totals,
    };
    use std::path::PathBuf;

    fn sample_snapshot() -> Snapshot {
        Snapshot {
            campaign: CampaignView {
                id: 7,
                target: "libpng".to_owned(),
                status: CampaignStatus::Running,
                provenance: Provenance::Field,
                created_at: "2026-10-31T00:00:00Z".to_owned(),
            },
            findings: PathBuf::from("/tmp/findings"),
            stats: None,
            coverage: CoverageView {
                instance: None,
                points: Vec::new(),
                latest_edges: None,
                notice: None,
            },
            groups: Vec::new(),
            unkeyed: Vec::new(),
            notices: Vec::new(),
            totals: Totals::default(),
            hardening: Some(HardeningView {
                binary_path: "/tmp/target".to_owned(),
                summary: "PIE=enabled NX=enabled".to_owned(),
                pie: "enabled".to_owned(),
                nx: "enabled".to_owned(),
                stack_canary: "disabled".to_owned(),
                relro: "full".to_owned(),
                fortify: "enabled".to_owned(),
                cet_ibt: "enabled".to_owned(),
                cet_shstk: "disabled".to_owned(),
                asan_instrumented: false,
                host_aslr_level: Some(2),
            }),
        }
    }

    #[test]
    fn html_is_offline_and_uses_only_the_local_api() {
        assert!(INDEX_HTML.contains("fetch('/api/snapshot'"));
        for (index, line) in INDEX_HTML.lines().enumerate() {
            if line.contains("http://") || line.contains("https://") {
                assert_eq!(
                    line.trim(),
                    "http://www.w3.org/2000/svg",
                    "external URL on line {}",
                    index + 1
                );
            }
        }
    }

    #[test]
    fn html_prefers_afl_stats_and_preserves_expanded_groups() {
        assert!(INDEX_HTML.contains("snapshot.stats ? snapshot.stats.edges_found"));
        assert!(INDEX_HTML.contains("details.open = openGroups.has(details.dataset.groupKey)"));
        assert!(INDEX_HTML.contains("details.dataset.groupKey = group.stack_hash"));
    }

    #[test]
    fn non_loopback_bind_emits_a_warning() {
        assert!(exposure_warning("127.0.0.1:8080".parse().unwrap()).is_none());
        assert!(exposure_warning("[::1]:8080".parse().unwrap()).is_none());
        assert!(exposure_warning("0.0.0.0:8080".parse().unwrap()).is_some());
        assert!(exposure_warning("[::]:8080".parse().unwrap()).is_some());
    }

    #[test]
    fn snapshot_json_contains_the_monitor_totals() {
        let json = snapshot_json(&sample_snapshot()).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["campaign"]["id"], 7);
        assert_eq!(value["totals"]["crashes"], 0);
        assert_eq!(value["totals"]["groups"], 0);
        assert_eq!(value["hardening"]["pie"], "enabled");
    }

    #[test]
    fn router_builds() {
        let snapshot = Arc::new(RwLock::new(sample_snapshot()));
        let _ = router(snapshot);
    }

    #[test]
    fn security_headers_are_present_on_responses() {
        let response = secure(StatusCode::OK.into_response());
        let headers = response.headers();
        assert_eq!(
            headers
                .get("content-security-policy")
                .and_then(|value| value.to_str().ok()),
            Some(CONTENT_SECURITY_POLICY)
        );
        assert_eq!(
            headers
                .get("x-content-type-options")
                .and_then(|value| value.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            headers
                .get("x-frame-options")
                .and_then(|value| value.to_str().ok()),
            Some("DENY")
        );
        assert_eq!(
            headers
                .get("referrer-policy")
                .and_then(|value| value.to_str().ok()),
            Some("no-referrer")
        );
        assert_eq!(
            headers
                .get("cache-control")
                .and_then(|value| value.to_str().ok()),
            Some("no-store")
        );
    }

    #[test]
    fn loopback_host_guard_blocks_dns_rebinding_names() {
        assert!(host_is_loopback("127.0.0.1"));
        assert!(host_is_loopback("127.0.0.1:8080"));
        assert!(host_is_loopback("localhost:8080"));
        assert!(host_is_loopback("LOCALHOST"));
        assert!(host_is_loopback("[::1]:8080"));
        assert!(!host_is_loopback("attacker.example"));
        assert!(!host_is_loopback("127.0.0.1.attacker.example"));
        assert!(!host_is_loopback("localhost.attacker.example"));
        assert!(!host_is_loopback("[::2]:8080"));
        assert!(!host_is_loopback("localhost:not-a-port"));

        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("attacker.example"));
        assert!(!host_header_is_allowed(&headers, true));
        assert!(host_header_is_allowed(&headers, false));
        headers.insert("host", HeaderValue::from_static("localhost:8080"));
        assert!(host_header_is_allowed(&headers, true));
    }

    #[tokio::test]
    async fn handlers_reject_non_loopback_hosts_and_set_headers() {
        let state = AppState {
            snapshot: Arc::new(RwLock::new(sample_snapshot())),
            require_loopback_host: true,
        };
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("attacker.example"));
        let rejected = index(State(state.clone()), headers.clone()).await;
        assert_eq!(rejected.status(), StatusCode::FORBIDDEN);
        let rejected_api = api_snapshot(State(state.clone()), headers).await;
        assert_eq!(rejected_api.status(), StatusCode::FORBIDDEN);

        let mut allowed = HeaderMap::new();
        allowed.insert("host", HeaderValue::from_static("127.0.0.1:8080"));
        let response = index(State(state.clone()), allowed.clone()).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get("x-frame-options")
                .and_then(|value| value.to_str().ok()),
            Some("DENY")
        );
        let api = api_snapshot(State(state), allowed).await;
        assert_eq!(api.status(), StatusCode::OK);
        assert_eq!(
            api.headers()
                .get("content-security-policy")
                .and_then(|value| value.to_str().ok()),
            Some(CONTENT_SECURITY_POLICY)
        );
    }
}
