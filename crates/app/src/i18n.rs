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
        Locale::En => message_en(kind),
        Locale::Es => message_es(kind),
    }
}

pub fn help(locale: Locale, kind: &DiagnosticKind) -> Option<String> {
    match locale {
        Locale::En => help_en(kind),
        Locale::Es => help_es(kind),
    }
}

pub fn related_label(locale: Locale, role: RelatedRole) -> String {
    match locale {
        Locale::En => match role {
            RelatedRole::SuspectRecord => "zone record written without a trailing dot".to_owned(),
        },
        Locale::Es => match role {
            RelatedRole::SuspectRecord => "registro de zona escrito sin punto final".to_owned(),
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
            tls_name_en(*kind)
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
            tls_name_en(*kind)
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

fn tls_name_en(kind: TlsPathKind) -> &'static str {
    match kind {
        TlsPathKind::Cert => "certificate",
        TlsPathKind::Key => "private key",
    }
}


fn message_es(kind: &DiagnosticKind) -> String {
    match kind {
        DiagnosticKind::Syntax { parser, message } => {
            format!(
                "error de sintaxis del parser {}: {message}",
                parser_es(parser)
            )
        }
        DiagnosticKind::MissingRef {
            kind: ref_kind,
            pattern,
            reason,
        } => match reason {
            RefFailure::Missing => format!(
                "la directiva `{}` apunta a un destino inexistente bajo --root: `{pattern}`",
                ref_kind.as_str()
            ),
            RefFailure::EscapesRoot => format!(
                "la directiva `{}` intenta salir de la raíz de análisis: `{pattern}`",
                ref_kind.as_str()
            ),
            RefFailure::Cycle => format!(
                "la directiva `{}` cierra un ciclo de inclusión: `{pattern}`",
                ref_kind.as_str()
            ),
        },
        DiagnosticKind::ServerNameWithoutRecord { server_name, .. } => {
            format!("el server_name `{server_name}` no tiene registro A, AAAA o CNAME coincidente")
        }
        DiagnosticKind::UnreachableProxyTarget { target, reason } => match reason {
            ProxyFailure::UnknownUpstream => {
                format!("el proxy_pass `{target}` apunta a un upstream inexistente")
            }
            ProxyFailure::NoListenerOnPort { port } => {
                format!("el proxy_pass `{target}` no tiene listener compatible en el puerto {port}")
            }
            ProxyFailure::ServiceWithoutPublishedPort { service } => format!(
                "el proxy_pass `{target}` apunta al servicio Docker `{service}` desde el host, \
                 pero no publica ningún puerto accesible"
            ),
        },
        DiagnosticKind::PortExposedOnAllInterfaces { service, host_port } => {
            format!("el servicio `{service}` publica el puerto {host_port} en todas las interfaces")
        }
        DiagnosticKind::MissingTlsAsset { path, kind } => format!(
            "el {} TLS referenciado no existe bajo --root: `{path}`",
            tls_name_es(*kind)
        ),
        DiagnosticKind::UndefinedEnvReference {
            var,
            service,
            error_modifier,
        } => {
            let base = format!(
                "el servicio `{service}` referencia la variable `{var}`, que no está definida en ningún .env"
            );
            if *error_modifier {
                format!("{base} y usa la forma obligatoria ${{{var}:?}}")
            } else {
                base
            }
        }
    }
}

fn help_es(kind: &DiagnosticKind) -> Option<String> {
    let help = match kind {
        DiagnosticKind::Syntax { .. } => return None,
        DiagnosticKind::MissingRef { reason, .. } => match reason {
            RefFailure::Missing => {
                "crea el fichero que falta bajo --root o corrige la referencia".to_owned()
            }
            RefFailure::EscapesRoot => {
                "mantén todos los ficheros referenciados dentro de --root".to_owned()
            }
            RefFailure::Cycle => {
                "rompe el ciclo: una cadena de include nunca debe volver a un fichero".to_owned()
            }
        },
        DiagnosticKind::ServerNameWithoutRecord { suspect, .. } => match suspect {
            Some(record) => format!(
                "la zona escribe `{raw}` sin punto final, así que BIND9 le añade el \
                 $ORIGIN y lo resuelve como `{fqdn}`. Escribe el nombre absoluto \
                 `{raw}.` (o quita el sufijo de la zona).",
                raw = record.raw_name,
                fqdn = record.resolved_fqdn,
            ),
            None => "añade un registro A, AAAA o CNAME para este nombre en la zona correspondiente"
                .to_owned(),
        },
        DiagnosticKind::UnreachableProxyTarget { reason, .. } => match reason {
            ProxyFailure::UnknownUpstream => {
                "declara el bloque upstream o corrige el host del proxy_pass".to_owned()
            }
            ProxyFailure::NoListenerOnPort { .. } => {
                "publica el puerto de destino en el host o apunta el proxy_pass a un listener vivo"
                    .to_owned()
            }
            ProxyFailure::ServiceWithoutPublishedPort { .. } => {
                "publica el puerto del servicio anclado al host, o mueve nginx a la red de Docker"
                    .to_owned()
            }
        },
        DiagnosticKind::PortExposedOnAllInterfaces { host_port, .. } => format!(
            "ancla el puerto a una interfaz concreta (p. ej. \"127.0.0.1:{host_port}:{host_port}\") \
             salvo que quieras exposición pública"
        ),
        DiagnosticKind::MissingTlsAsset { kind, .. } => format!(
            "coloca el {} bajo --root o corrige la ruta de la directiva",
            tls_name_es(*kind)
        ),
        DiagnosticKind::UndefinedEnvReference {
            var,
            error_modifier,
            ..
        } => {
            if *error_modifier {
                format!("define `{var}` en el .env del proyecto antes de aplicar este fichero")
            } else {
                format!(
                    "define `{var}` en el .env del proyecto o dale un default a la referencia \
                     (${{{var}:-...}})"
                )
            }
        }
    };
    Some(help)
}

fn tls_name_es(kind: TlsPathKind) -> &'static str {
    match kind {
        TlsPathKind::Cert => "certificado",
        TlsPathKind::Key => "clave privada",
    }
}

fn parser_es(parser: &tautwire_core::ir::ParserKind) -> &'static str {
    match parser {
        tautwire_core::ir::ParserKind::Nginx => "nginx",
        tautwire_core::ir::ParserKind::BindConf => "named.conf",
        tautwire_core::ir::ParserKind::BindZone => "de zona",
        tautwire_core::ir::ParserKind::Compose => "compose",
        tautwire_core::ir::ParserKind::Env => ".env",
    }
}


pub fn summary_line(locale: Locale, files: usize, errors: usize, warnings: usize) -> String {
    match locale {
        Locale::En => format!("checked {files} files: {errors} errors, {warnings} warnings"),
        Locale::Es => format!("{files} ficheros comprobados: {errors} errores, {warnings} avisos"),
    }
}

pub fn status_plan_created(locale: Locale, plan_id: &str, applicable: bool) -> String {
    let status = if applicable { "APPLICABLE" } else { "BLOCKED" };
    match locale {
        Locale::En => format!("plan `{plan_id}` created: {status}"),
        Locale::Es => format!("plan `{plan_id}` creado: {status}"),
    }
}

pub fn status_saved_pending(locale: Locale, plan_id: &str) -> String {
    match locale {
        Locale::En => format!("saved as pending plan `{plan_id}`"),
        Locale::Es => format!("guardado como plan pendiente `{plan_id}`"),
    }
}

pub fn status_applied(locale: Locale, plan_id: &str, files: usize) -> String {
    match locale {
        Locale::En => format!("applied plan `{plan_id}` ({files} file(s) changed)"),
        Locale::Es => format!("plan `{plan_id}` aplicado ({files} fichero(s) modificados)"),
    }
}

pub fn status_rolled_back(locale: Locale, plan_id: &str, files: usize) -> String {
    match locale {
        Locale::En => {
            format!("rolled back plan `{plan_id}` ({files} file(s) restored byte-for-byte)")
        }
        Locale::Es => {
            format!("plan `{plan_id}` revertido ({files} fichero(s) restaurados byte a byte)")
        }
    }
}

pub fn status_aborted(locale: Locale) -> String {
    match locale {
        Locale::En => "aborted".to_owned(),
        Locale::Es => "abortado".to_owned(),
    }
}

pub fn status_cancelled(locale: Locale) -> String {
    match locale {
        Locale::En => "cancelled".to_owned(),
        Locale::Es => "cancelado".to_owned(),
    }
}

pub fn status_discarded(locale: Locale, plan_id: &str) -> String {
    match locale {
        Locale::En => format!("discarded plan `{plan_id}`"),
        Locale::Es => format!("plan `{plan_id}` descartado"),
    }
}

pub fn status_no_pending(locale: Locale, plan_id: &str) -> String {
    match locale {
        Locale::En => format!("no pending plan `{plan_id}`"),
        Locale::Es => format!("no hay plan pendiente `{plan_id}`"),
    }
}

pub fn status_no_pending_plans(locale: Locale) -> String {
    match locale {
        Locale::En => "no pending plans".to_owned(),
        Locale::Es => "no hay planes pendientes".to_owned(),
    }
}


#[derive(Debug, Clone)]
pub struct TuiLabels {
    pub tab_topology: &'static str,
    pub tab_diagnostics: &'static str,
    pub tab_create: &'static str,
    pub tab_plans: &'static str,
    pub connections: &'static str,
    pub no_selection: &'static str,
    pub filter_all: &'static str,
    pub filter_errors: &'static str,
    pub filter_warnings: &'static str,
    pub form_hint: &'static str,
    pub pending_plans: &'static str,
    pub applied_plans: &'static str,
    pub confirm_apply: &'static str,
    pub confirm_rollback: &'static str,
    pub confirm_discard: &'static str,
    pub confirm_prompt: &'static str,
    pub help_line: &'static str,
    pub errors_word: &'static str,
    pub warnings_word: &'static str,
}

pub fn tui_labels_en() -> TuiLabels {
    TuiLabels {
        tab_topology: "Topology",
        tab_diagnostics: "Diagnostics",
        tab_create: "Create plan",
        tab_plans: "Plans",
        connections: "connections",
        no_selection: "nothing selected",
        filter_all: "all",
        filter_errors: "errors",
        filter_warnings: "warnings",
        form_hint: "type to edit - arrows move - Enter submits the plan",
        pending_plans: "pending",
        applied_plans: "applied",
        confirm_apply: "Apply this plan?",
        confirm_rollback: "Roll back this plan?",
        confirm_discard: "Discard this plan?",
        confirm_prompt: "[y] confirm   [any other key] cancel",
        help_line: "1-4/Tab tabs | j/k move | f filter | a apply | d discard | u rollback | r reload | q quit",
        errors_word: "errors",
        warnings_word: "warnings",
    }
}

pub fn tui_labels_es() -> TuiLabels {
    TuiLabels {
        tab_topology: "Topología",
        tab_diagnostics: "Diagnósticos",
        tab_create: "Crear plan",
        tab_plans: "Planes",
        connections: "conexiones",
        no_selection: "nada seleccionado",
        filter_all: "todos",
        filter_errors: "errores",
        filter_warnings: "avisos",
        form_hint: "escribe para editar - flechas mueven - Enter crea el plan",
        pending_plans: "pendientes",
        applied_plans: "aplicados",
        confirm_apply: "¿Aplicar este plan?",
        confirm_rollback: "¿Revertir este plan?",
        confirm_discard: "¿Descartar este plan?",
        confirm_prompt: "[y] confirmar   [otra tecla] cancelar",
        help_line: "1-4/Tab pestañas | j/k mover | f filtrar | a aplicar | d descartar | u revertir | r recargar | q salir",
        errors_word: "errores",
        warnings_word: "avisos",
    }
}

pub fn tui_labels(locale: Locale) -> TuiLabels {
    match locale {
        Locale::En => tui_labels_en(),
        Locale::Es => tui_labels_es(),
    }
}
