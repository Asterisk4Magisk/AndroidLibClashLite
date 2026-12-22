// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: LGPL-3.0

//! Binding-owned configuration and routes around the unchanged meow router.
use crate::autoswitch::{Service, Settings};
use crate::proxy_ip_probe::{self, ReloadGuard, RuntimeState};
use anyhow::{Context, Result};
use axum::{
    body::{to_bytes, Body},
    extract::{ConnectInfo, MatchedPath, Request, State},
    http::{Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use meow_api::routes::AppState;
use std::{path::PathBuf, sync::Arc};
use subtle::ConstantTimeEq;
use tokio::sync::watch;

#[derive(Clone)]
struct Extension {
    app: Arc<AppState>,
    autoswitch: Arc<Service>,
    startup: Arc<meow_config::raw::RawConfig>,
    controller_unix: Option<String>,
    probe_runtime: watch::Sender<RuntimeState>,
    probe_home: PathBuf,
}

pub fn router(
    app: Arc<AppState>,
    autoswitch: Arc<Service>,
    controller_unix: Option<String>,
    probe_runtime: watch::Sender<RuntimeState>,
    probe_home: PathBuf,
) -> Router {
    let startup = Arc::new(app.raw_config.read().clone());
    meow_api::routes::create_router(app.clone()).layer(middleware::from_fn_with_state(
        Extension {
            app,
            autoswitch,
            startup,
            controller_unix,
            probe_runtime,
            probe_home,
        },
        extend,
    ))
}

fn error(status: StatusCode, message: impl ToString) -> Response {
    (
        status,
        Json(serde_json::json!({"message": message.to_string()})),
    )
        .into_response()
}
fn authorized(request: &Request, app: &AppState) -> bool {
    let Some(secret) = app.secret.as_deref().filter(|s| !s.is_empty()) else {
        return true;
    };
    request
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|token| bool::from(token.as_bytes().ct_eq(secret.as_bytes())))
}

fn restart_fields(
    startup: &meow_config::raw::RawConfig,
    candidate: &meow_config::raw::RawConfig,
) -> Result<Vec<&'static str>> {
    // Compare configured ports, not assigned ephemeral ports in AppState.listeners.
    // Compare the resolved structs directly. Serialization skips client_acl.
    let listeners = |raw| -> Result<Vec<meow_config::NamedListener>> {
        let mut named = meow_config::resolve_named_listeners(raw)?;
        named.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(named)
    };
    let mut fields = Vec::new();
    if listeners(startup)? != listeners(candidate)? {
        fields.push("listeners");
    }
    let old = serde_json::to_value(startup)?;
    let new = serde_json::to_value(candidate)?;
    for field in [
        "external-controller",
        "external-controller-cors",
        "secret",
        "external-ui",
        "external-ui-name",
        "authentication",
        "skip-auth-prefixes",
        "sniffer",
        "tcp-keepalive",
        "tcp-keepalive-idle",
        "tcp-keepalive-interval",
        "tcp-keepalive-probes",
    ] {
        if old[field] != new[field] {
            fields.push(field);
        }
    }
    Ok(fields)
}

fn restart_required(fields: Vec<&str>) -> Response {
    (StatusCode::CONFLICT, Json(serde_json::json!({
        "code":"RESTART_REQUIRED", "message":"Restart the core to apply startup-only configuration changes", "fields":fields
    }))).into_response()
}

async fn extend(State(extension): State<Extension>, mut request: Request, next: Next) -> Response {
    let path = request.uri().path().to_owned();
    // The embedded TCP server bypasses Meow's peer-gated listener. Keep only
    // the public dashboard accessible to remote clients without a secret.
    if !extension.app.has_secret()
        && request
            .extensions()
            .get::<ConnectInfo<std::net::SocketAddr>>()
            .is_some_and(|peer| !peer.0.ip().to_canonical().is_loopback())
        && path != "/ui"
        && !path.starts_with("/ui/")
    {
        return error(
            StatusCode::UNAUTHORIZED,
            "Controller requires a secret for non-loopback clients",
        );
    }
    let method = request.method().clone();
    let custom = path == "/asterisk/auto-switch";
    let capabilities = path == "/asterisk/capabilities";
    let probe = path == "/asterisk/proxy-ip-probe";
    let dns_events = path == crate::dns_events::PATH;
    let reload = path == "/configs" && method == Method::PUT;
    let memory =
        path == "/memory" && method == Method::GET && !request.headers().contains_key("upgrade");
    if (custom || capabilities || probe || dns_events || reload || memory)
        && !authorized(&request, &extension.app)
    {
        return error(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    if dns_events {
        return crate::dns_events::handle(request, &extension.probe_home).await;
    }
    if probe {
        return proxy_ip_probe::handle(
            request,
            &extension.app,
            &extension.probe_home,
            extension.probe_runtime.subscribe(),
        )
        .await;
    }
    if memory {
        // Upstream's process-global feed can outlive this binding's disposable
        // runtime. Tie HTTP sampling to the response and use the bridge's RSS metric.
        let stream = futures::stream::unfold(
            tokio::time::interval(std::time::Duration::from_secs(1)),
            |mut interval| async move {
                interval.tick().await;
                let sample =
                    serde_json::json!({"inuse": crate::compat::resident_memory(), "oslimit": 0});
                Some((
                    Ok::<_, std::convert::Infallible>(format!("{sample}\n")),
                    interval,
                ))
            },
        );
        return Response::builder()
            .header("content-type", "application/json")
            .body(Body::from_stream(stream))
            .expect("valid memory stream response");
    }
    // Provider refresh uses the same synchronization as background refresh.
    // Other API mutations remain coordinated with automatic selection.
    let provider_refresh = method == Method::PUT
        && matches!(
            request
                .extensions()
                .get::<MatchedPath>()
                .map(MatchedPath::as_str),
            Some("/providers/proxies/{name}" | "/providers/rules/{name}")
        );
    let _mutation = if !provider_refresh
        && method != Method::GET
        && method != Method::HEAD
        && method != Method::OPTIONS
    {
        Some(extension.autoswitch.mutations.lock().await)
    } else {
        None
    };
    if capabilities {
        return if method == Method::GET {
            (
                [("content-type", "application/json")],
                crate::engine::capabilities(),
            )
                .into_response()
        } else {
            error(StatusCode::METHOD_NOT_ALLOWED, "Use GET")
        };
    }
    if custom {
        return match method {
            Method::GET => Json(extension.autoswitch.snapshot()).into_response(),
            Method::PATCH => {
                let result = async {
                    let bytes = to_bytes(request.into_body(), 32 * 1024 * 1024).await?;
                    let settings: Settings = serde_json::from_slice(&bytes)?;
                    extension.autoswitch.patch(settings).await
                }
                .await;
                match result {
                    Ok(()) => StatusCode::NO_CONTENT.into_response(),
                    Err(e) => error(StatusCode::BAD_REQUEST, e),
                }
            }
            _ => error(StatusCode::METHOD_NOT_ALLOWED, "Use GET or PATCH"),
        };
    }
    let mut configured = None;
    let mut disk_reload = None;
    if reload {
        let (parts, body) = request.into_parts();
        let result = async {
            let bytes = to_bytes(body, 32 * 1024 * 1024).await?;
            let body: serde_json::Value = serde_json::from_slice(&bytes)?;
            let source = body.get("path").and_then(|p| p.as_str());
            let bytes = if let Some(path) = source {
                tokio::fs::read(path).await?
            } else {
                STANDARD.decode(
                    body.get("payload")
                        .and_then(|p| p.as_str())
                        .context("path or payload required")?,
                )?
            };
            let (mut value, controller_unix) = crate::profile::decode_core(&bytes)?;
            // JNI starts prepared profiles without a config path. Keep its
            // disabled TCP controller disabled when reloading the app's source file.
            // CLI/ROOT sessions supply a path and retain controller restart checks.
            if extension.app.config_path.is_none()
                && extension.startup.external_controller.is_none()
            {
                value["external-controller"] = serde_yaml::Value::Null;
                value["external-controller-tls"] = serde_yaml::Value::Null;
            }
            let normalized = serde_yaml::to_string(&value)?;
            let (raw, settings, _) = crate::engine::parse(normalized.as_bytes())?;
            let mut restart = restart_fields(&extension.startup, &raw)?;
            if extension.controller_unix != controller_unix {
                restart.push("external-controller-unix");
            }
            // Forwarding a normalized payload hides a same-file reload from Meow.
            // Track the original bytes only if this reload commits successfully.
            if let (Some(path), Some(backing)) = (source, extension.app.config_path.as_deref()) {
                let same_file = path == backing
                    || tokio::try_join!(
                        tokio::fs::canonicalize(path),
                        tokio::fs::canonicalize(backing)
                    )
                    .is_ok_and(|(source, current)| source == current);
                if same_file {
                    disk_reload = Some((Box::new(raw), meow_config::sha256_bytes(&bytes)));
                }
            }
            // Pass the exact bytes checked here; a file can change during reload.
            let payload = serde_json::json!({"payload": STANDARD.encode(normalized)}).to_string();
            Ok::<_, anyhow::Error>((payload, settings, restart))
        }
        .await;
        match result {
            Ok((payload, settings, restart)) => {
                if !restart.is_empty() {
                    return restart_required(restart);
                }
                configured = Some(settings);
                request = Request::from_parts(parts, Body::from(payload));
                request.headers_mut().remove("content-length");
                request
                    .headers_mut()
                    .insert("content-type", "application/json".parse().unwrap());
            }
            Err(e) => return error(StatusCode::BAD_REQUEST, e),
        }
    }
    let _probe_reload = configured
        .as_ref()
        .map(|_| ReloadGuard::new(&extension.probe_runtime));
    let response = next.run(request).await;
    if response.status().is_success() {
        if path == "/connections" && method == Method::DELETE {
            extension.app.tunnel.close_all_udp_sessions();
        }
        if let Some(settings) = configured {
            if let Some((raw, hash)) = disk_reload {
                extension.app.disk_baseline.reset_from_disk(*raw, hash);
            }
            extension.autoswitch.apply(settings).await;
        }
    }
    response
}
