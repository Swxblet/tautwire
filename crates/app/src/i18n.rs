//! All human prose lives here (SPEC item 7): diagnostics messages,
//! help, status lines and TUI labels, rendered per locale. The engine
//! emits typed DiagnosticKinds only; the locale comes from --lang or
//! LC_ALL/LANG autodetection with an `en` fallback.

use tautwire_core::ir::{DiagnosticKind, ProxyFailure, RefFailure, RelatedRole, TlsPathKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Locale {
    En,
    Es,
}

impl Locale {
    pub fn from_env() -> Self {
        for key in ["LC_ALL", "LANG"] {
            if let Ok(value) = std::env::var(key) {
                let lower = value.to_ascii_lowercase();
                if lower.starts_with("es") {
                    return Self::Es;
                }
                if !lower.is_empty() {
                    return Self::En;
                }
            }
        }
        Self::En
    }
}

pub fn message(locale: Locale, kind: &DiagnosticKind) -> String {
    match locale {
        Locale::En | Locale::Es => message_en(kind),
    }
}

pub fn help(locale: Locale, kind: &DiagnosticKind) -> Option<String> {
    match locale {
        Locale::En | Locale::Es => help_en(kind),
    }
}

pub fn related_label(locale: Locale, role: RelatedRole) -> String {
    match locale {
        Locale::En | Locale::Es => match role {
            RelatedRole::SuspectRecord => "zone record written without a trailing dot".to_owned(),
        },
    }
}

fn message_en(kind: &DiagnosticKind) -> String {
    match kind {
        DiagnosticKind::Syntax { parser, message } => {
            format!(
                "syntax error reported by the {} parser: {message}",
                parser.as_str()
            )
        }
        DiagnosticKind::MissingRef {
            kind: ref_kind,
            pattern,
            reason,
        } => match reason {
            RefFailure::Missing => format!(
                "`{}` directive points to a missing target under --root: `{pattern}`",
                ref_kind.as_str()
            ),
            RefFailure::EscapesRoot => format!(
                "`{}` directive tries to escape the analysis root: `{pattern}`",
                ref_kind.as_str()
            ),
            RefFailure::Cycle => format!(
                "`{}` directive closes an include cycle: `{pattern}`",
                ref_kind.as_str()
            ),
        },
        DiagnosticKind::ServerNameWithoutRecord { server_name, .. } => {
            format!("server_name `{server_name}` has no matching A, AAAA or CNAME record")
        }
        DiagnosticKind::UnreachableProxyTarget { target, reason } => match reason {
            ProxyFailure::UnknownUpstream => {
                format!("proxy_pass `{target}` points to an undefined upstream")
            }
            ProxyFailure::NoListenerOnPort { port } => {
                format!("proxy_pass `{target}` has no compatible listener on port {port}")
            }
            ProxyFailure::ServiceWithoutPublishedPort { service } => format!(
                "proxy_pass `{target}` points to Docker service `{service}` from the host, but it publishes no accessible port"
            ),
        },
        DiagnosticKind::PortExposedOnAllInterfaces { service, host_port } => {
            format!("service `{service}` publishes port {host_port} on all interfaces")
        }
        DiagnosticKind::MissingTlsAsset { path, kind } => format!(
            "referenced TLS {} does not exist under --root: `{path}`",
            tls_name(*kind)
        ),
        DiagnosticKind::UndefinedEnvReference {
            var,
            service,
            error_modifier,
        } => {
            let base = format!(
                "service `{service}` references variable `{var}`, which is not defined in any .env"
            );
            if *error_modifier {
                format!("{base} and uses the required form ${{{var}:?}}")
            } else {
                base
            }
        }
    }
}

fn help_en(kind: &DiagnosticKind) -> Option<String> {
    let help = match kind {
        DiagnosticKind::Syntax { .. } => return None,
        DiagnosticKind::MissingRef { reason, .. } => match reason {
            RefFailure::Missing => {
                "create the missing file under --root or fix the reference".to_owned()
            }
            RefFailure::EscapesRoot => "keep every referenced file inside --root".to_owned(),
            RefFailure::Cycle => {
                "break the cycle: an include chain must never revisit a file".to_owned()
            }
        },
        DiagnosticKind::ServerNameWithoutRecord { suspect, .. } => match suspect {
            Some(record) => format!(
                "the zone writes `{raw}` without a trailing dot, so BIND9 appends the \
                 $ORIGIN and resolves it as `{fqdn}`. Write the absolute name \
                 `{raw}.` instead (or drop the zone suffix).",
                raw = record.raw_name,
                fqdn = record.resolved_fqdn,
            ),
            None => "add an A, AAAA or CNAME record for this name in the matching zone".to_owned(),
        },
        DiagnosticKind::UnreachableProxyTarget { reason, .. } => match reason {
            ProxyFailure::UnknownUpstream => {
                "declare the upstream block or fix the proxy_pass host".to_owned()
            }
            ProxyFailure::NoListenerOnPort { .. } => {
                "publish the target port on the host or point proxy_pass at a live listener"
                    .to_owned()
            }
            ProxyFailure::ServiceWithoutPublishedPort { .. } => {
                "publish the service port bound to the host, or move nginx into the Docker network"
                    .to_owned()
            }
        },
        DiagnosticKind::PortExposedOnAllInterfaces { host_port, .. } => format!(
            "bind the port to a specific interface (e.g. \"127.0.0.1:{host_port}:{host_port}\") \
             unless public exposure is intended"
        ),
        DiagnosticKind::MissingTlsAsset { kind, .. } => format!(
            "place the {} under --root or fix the directive path",
            tls_name(*kind)
        ),
        DiagnosticKind::UndefinedEnvReference {
            var,
            error_modifier,
            ..
        } => {
            if *error_modifier {
                format!("define `{var}` in the project .env before applying this file")
            } else {
                format!(
                    "define `{var}` in the project .env or give the reference a default \
                     (${{{var}:-...}})"
                )
            }
        }
    };
    Some(help)
}

fn tls_name(kind: TlsPathKind) -> &'static str {
    match kind {
        TlsPathKind::Cert => "certificate",
        TlsPathKind::Key => "private key",
    }
}
