//! Pure TUI state model: keys translate into Actions; data arrives
//! pre-projected from crate::viewmodel; effects run in mod.rs.

use std::path::PathBuf;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use tautwire_core::ir::DnsRecordType;
use tautwire_core::plan::ChangeOp;

use crate::i18n::Locale;
use crate::viewmodel::ViewData;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Topology,
    Diagnostics,
    CreatePlan,
    Plans,
}

impl Tab {
    pub const ALL: [Tab; 4] = [Tab::Topology, Tab::Diagnostics, Tab::CreatePlan, Tab::Plans];

    pub fn index(self) -> usize {
        Self::ALL.iter().position(|tab| *tab == self).unwrap_or(0)
    }

    pub fn next(self) -> Self {
        Self::ALL[(self.index() + 1) % Self::ALL.len()]
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    Reload,
    Propose(ChangeOp),
    Apply(String),
    Discard(String),
    Rollback(String),
    Quit,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Modal {
    pub kind: ModalKind,
    pub plan_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModalKind {
    Apply,
    Rollback,
    Discard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagFilter {
    All,
    Errors,
    Warnings,
}

impl DiagFilter {
    pub fn next(self) -> Self {
        match self {
            Self::All => Self::Errors,
            Self::Errors => Self::Warnings,
            Self::Warnings => Self::All,
        }
    }

    pub fn accepts(self, severity: &str) -> bool {
        match self {
            Self::All => true,
            Self::Errors => severity == "error",
            Self::Warnings => severity == "warning",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct FormState {
    pub fields: Vec<&'static str>,
    pub values: Vec<String>,
    pub focus: usize,
}

impl FormState {
    pub fn new(fields: Vec<&'static str>, values: Vec<String>) -> Self {
        Self {
            fields,
            values,
            focus: 0,
        }
    }

    pub fn focus_next(&mut self) {
        self.focus = (self.focus + 1) % self.fields.len();
    }

    pub fn focus_prev(&mut self) {
        self.focus = (self.focus + self.fields.len() - 1) % self.fields.len();
    }

    pub fn type_char(&mut self, text: &str) {
        if let Some(value) = self.values.get_mut(self.focus) {
            value.push_str(text);
        }
    }

    pub fn backspace(&mut self) {
        if let Some(value) = self.values.get_mut(self.focus) {
            value.pop();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormKind {
    ImageTag,
    DnsRecord,
    ProxyRoute,
}

#[derive(Debug, Clone)]
pub struct App {
    pub locale: Locale,
    pub root_display: String,
    pub tab: Tab,
    pub data: Option<ViewData>,
    pub status: String,
    pub quit: bool,
    pub topology_cursor: usize,
    pub diag_cursor: usize,
    pub diag_filter: DiagFilter,
    pub plan_cursor: usize,
    pub form_kind: FormKind,
    pub image_tag_form: FormState,
    pub dns_form: FormState,
    pub proxy_form: FormState,
    pub dns_type: DnsRecordType,
    pub modal: Option<Modal>,
}

impl App {
    pub fn new(locale: Locale, root_display: &str) -> Self {
        Self {
            locale,
            root_display: root_display.to_owned(),
            tab: Tab::Topology,
            data: None,
            status: String::new(),
            quit: false,
            topology_cursor: 0,
            diag_cursor: 0,
            diag_filter: DiagFilter::All,
            plan_cursor: 0,
            form_kind: FormKind::ImageTag,
            image_tag_form: FormState::new(
                vec!["compose file", "service", "new tag"],
                vec!["compose.yaml".to_owned(), String::new(), String::new()],
            ),
            dns_form: FormState::new(
                vec!["zone", "name", "type", "value", "ttl"],
                vec![
                    "lab.local.".to_owned(),
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                ],
            ),
            proxy_form: FormState::new(
                vec!["server_name", "path", "target", "tls cert"],
                vec![
                    "api.lab.local.".to_owned(),
                    String::new(),
                    String::new(),
                    String::new(),
                ],
            ),
            dns_type: DnsRecordType::A,
            modal: None,
        }
    }

    pub fn set_data(&mut self, data: ViewData) {
        self.root_display = data.root_display.clone();
        self.status = crate::i18n::summary_line(
            self.locale,
            data.checked_files,
            data.error_count,
            data.warning_count,
        );
        self.data = Some(data);
        self.clamp_cursors();
    }

    pub fn set_status(&mut self, status: impl Into<String>) {
        self.status = status.into();
    }

    fn clamp_cursors(&mut self) {
        let Some(data) = &self.data else { return };
        self.topology_cursor = self
            .topology_cursor
            .min(data.topology.len().saturating_sub(1));
        let visible = self.visible_diagnostics().len();
        self.diag_cursor = self.diag_cursor.min(visible.saturating_sub(1));
        let plans = data.pending.len() + data.applied.len();
        self.plan_cursor = self.plan_cursor.min(plans.saturating_sub(1));
    }

    pub fn visible_diagnostics(&self) -> Vec<usize> {
        let Some(data) = &self.data else {
            return Vec::new();
        };
        data.diagnostics
            .iter()
            .enumerate()
            .filter(|(_, row)| self.diag_filter.accepts(&row.severity))
            .map(|(index, _)| index)
            .collect()
    }

    pub fn selected_diagnostic(&self) -> Option<usize> {
        let visible = self.visible_diagnostics();
        visible.get(self.diag_cursor).copied()
    }

    pub fn selected_plan(&self) -> Option<(&crate::viewmodel::PlanRow, bool)> {
        let data = self.data.as_ref()?;
        let cursor = self.plan_cursor;
        if cursor < data.pending.len() {
            Some((&data.pending[cursor], true))
        } else {
            data.applied
                .get(cursor - data.pending.len())
                .map(|row| (row, false))
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> Option<Action> {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.quit = true;
            return Some(Action::Quit);
        }

        if self.modal.is_some() {
            return self.handle_modal_key(key);
        }

        if self.tab == Tab::CreatePlan {
            return match key.code {
                KeyCode::Tab => self.switch_tab(self.tab.next()),
                KeyCode::Esc => None,
                other => self.handle_create_key(other),
            };
        }

        match key.code {
            KeyCode::Char('q') => {
                self.quit = true;
                Some(Action::Quit)
            }
            KeyCode::Char('r') => Some(Action::Reload),
            KeyCode::Char('1') => self.switch_tab(Tab::Topology),
            KeyCode::Char('2') => self.switch_tab(Tab::Diagnostics),
            KeyCode::Char('3') => self.switch_tab(Tab::CreatePlan),
            KeyCode::Char('4') => self.switch_tab(Tab::Plans),
            KeyCode::Tab => self.switch_tab(self.tab.next()),
            KeyCode::Esc => None,
            other => match self.tab {
                Tab::Topology => self.handle_topology_key(other),
                Tab::Diagnostics => self.handle_diagnostics_key(other),
                Tab::CreatePlan => self.handle_create_key(other),
                Tab::Plans => self.handle_plans_key(other),
            },
        }
    }

    fn switch_tab(&mut self, tab: Tab) -> Option<Action> {
        self.tab = tab;
        self.clamp_cursors();
        None
    }

    fn handle_topology_key(&mut self, key: KeyCode) -> Option<Action> {
        let len = self
            .data
            .as_ref()
            .map(|data| data.topology.len())
            .unwrap_or(0);
        match key {
            KeyCode::Char('j') | KeyCode::Down => {
                if len > 0 {
                    self.topology_cursor = (self.topology_cursor + 1).min(len - 1);
                }
            }
            KeyCode::Char('k') | KeyCode::Up => {
                self.topology_cursor = self.topology_cursor.saturating_sub(1);
            }
            _ => {}
        }
        None
    }

    fn handle_diagnostics_key(&mut self, key: KeyCode) -> Option<Action> {
        let len = self.visible_diagnostics().len();
        match key {
            KeyCode::Char('j') | KeyCode::Down => {
                if len > 0 {
                    self.diag_cursor = (self.diag_cursor + 1).min(len - 1);
                }
            }
            KeyCode::Char('k') | KeyCode::Up => {
                self.diag_cursor = self.diag_cursor.saturating_sub(1);
            }
            KeyCode::Char('f') => {
                self.diag_filter = self.diag_filter.next();
                self.clamp_cursors();
            }
            _ => {}
        }
        None
    }

    fn handle_create_key(&mut self, key: KeyCode) -> Option<Action> {
        match key {
            KeyCode::Left => {
                self.form_kind = match self.form_kind {
                    FormKind::ImageTag => FormKind::ProxyRoute,
                    FormKind::DnsRecord => FormKind::ImageTag,
                    FormKind::ProxyRoute => FormKind::DnsRecord,
                };
                return None;
            }
            KeyCode::Right => {
                self.form_kind = match self.form_kind {
                    FormKind::ImageTag => FormKind::DnsRecord,
                    FormKind::DnsRecord => FormKind::ProxyRoute,
                    FormKind::ProxyRoute => FormKind::ImageTag,
                };
                return None;
            }
            _ => {}
        }

        let is_dns_type_field = self.form_kind == FormKind::DnsRecord
            && self.dns_form.fields[self.dns_form.focus] == "type";
        let form = self.active_form_mut();
        match key {
            KeyCode::Down => form.focus_next(),
            KeyCode::Up => form.focus_prev(),
            KeyCode::Backspace => form.backspace(),
            KeyCode::Enter => return self.submit_form(),
            KeyCode::Char(ch) => {
                let text = ch.to_string();
                if is_dns_type_field {
                    self.dns_type = match self.dns_type {
                        DnsRecordType::A => DnsRecordType::Aaaa,
                        DnsRecordType::Aaaa => DnsRecordType::Cname,
                        DnsRecordType::Cname => DnsRecordType::Txt,
                        _ => DnsRecordType::A,
                    };
                } else {
                    form.type_char(&text);
                }
            }
            _ => {}
        }
        None
    }

    fn active_form_mut(&mut self) -> &mut FormState {
        match self.form_kind {
            FormKind::ImageTag => &mut self.image_tag_form,
            FormKind::DnsRecord => &mut self.dns_form,
            FormKind::ProxyRoute => &mut self.proxy_form,
        }
    }

    fn submit_form(&mut self) -> Option<Action> {
        let op = match self.form_kind {
            FormKind::ImageTag => {
                let values = &self.image_tag_form.values;
                ChangeOp::SetServiceImageTag {
                    compose_file: PathBuf::from(values[0].trim()),
                    service: values[1].trim().to_owned(),
                    new_tag: values[2].trim().to_owned(),
                }
            }
            FormKind::DnsRecord => {
                let values = &self.dns_form.values;
                ChangeOp::UpsertDnsRecord {
                    zone: values[0].trim().to_owned(),
                    name: values[1].trim().to_owned(),
                    record_type: self.dns_type.clone(),
                    value: values[3].trim().to_owned(),
                    ttl: values[4].trim().parse::<u32>().ok(),
                }
            }
            FormKind::ProxyRoute => {
                let values = &self.proxy_form.values;
                ChangeOp::UpsertProxyRoute {
                    server_name: values[0].trim().to_owned(),
                    path: values[1].trim().to_owned(),
                    target: values[2].trim().to_owned(),
                    tls_cert: (!values[3].trim().is_empty()).then(|| values[3].trim().to_owned()),
                }
            }
        };
        Some(Action::Propose(op))
    }

    fn handle_plans_key(&mut self, key: KeyCode) -> Option<Action> {
        let Some(data) = &self.data else {
            return None;
        };
        let total = data.pending.len() + data.applied.len();
        match key {
            KeyCode::Char('j') | KeyCode::Down => {
                if total > 0 {
                    self.plan_cursor = (self.plan_cursor + 1).min(total - 1);
                }
            }
            KeyCode::Char('k') | KeyCode::Up => {
                self.plan_cursor = self.plan_cursor.saturating_sub(1);
            }
            KeyCode::Char('a') => {
                if let Some((row, pending)) = self.selected_plan()
                    && pending
                {
                    self.modal = Some(Modal {
                        kind: ModalKind::Apply,
                        plan_id: row.plan_id.clone(),
                    });
                }
            }
            KeyCode::Char('d') => {
                if let Some((row, pending)) = self.selected_plan()
                    && pending
                {
                    self.modal = Some(Modal {
                        kind: ModalKind::Discard,
                        plan_id: row.plan_id.clone(),
                    });
                }
            }
            KeyCode::Char('u') => {
                if let Some((row, pending)) = self.selected_plan()
                    && !pending
                {
                    self.modal = Some(Modal {
                        kind: ModalKind::Rollback,
                        plan_id: row.plan_id.clone(),
                    });
                }
            }
            _ => {}
        }
        None
    }

    fn handle_modal_key(&mut self, key: KeyEvent) -> Option<Action> {
        let modal = self.modal.clone()?;
        match key.code {
            KeyCode::Char('y') | KeyCode::Char('Y') => {
                self.modal = None;
                match modal.kind {
                    ModalKind::Apply => Some(Action::Apply(modal.plan_id)),
                    ModalKind::Rollback => Some(Action::Rollback(modal.plan_id)),
                    ModalKind::Discard => Some(Action::Discard(modal.plan_id)),
                }
            }
            _ => {
                self.modal = None;
                self.status = crate::i18n::status_cancelled(self.locale);
                None
            }
        }
    }
}

#[cfg(test)]
pub(super) mod tests_support {
    use super::*;
    use crate::i18n::Locale;
    use crate::viewmodel::{ConnectionRow, DiagnosticRow, PlanRow, TopologyEntry, ViewData};

    pub fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    pub fn app_with_data() -> App {
        let mut app = App::new(Locale::En, "/tmp/lab");
        let data = ViewData {
            root_display: "/tmp/lab".to_owned(),
            checked_files: 6,
            error_count: 2,
            warning_count: 1,
            topology: vec![
                TopologyEntry {
                    section: "dns",
                    label: "zone lab.local.".to_owned(),
                    badge: None,
                    file: "bind/named.conf".to_owned(),
                    line: 1,
                },
                TopologyEntry {
                    section: "nginx",
                    label: "server api.lab.local.".to_owned(),
                    badge: Some("host".to_owned()),
                    file: "nginx/sites-enabled/api.conf".to_owned(),
                    line: 8,
                },
                TopologyEntry {
                    section: "compose",
                    label: "service backend".to_owned(),
                    badge: None,
                    file: "compose.yaml".to_owned(),
                    line: 6,
                },
            ],
            connections: vec![
                ConnectionRow {
                    from: 1,
                    to: 0,
                    edge: "resolves_to".to_owned(),
                },
                ConnectionRow {
                    from: 1,
                    to: 2,
                    edge: "proxies_to".to_owned(),
                },
            ],
            diagnostics: vec![
                DiagnosticRow {
                    code: "DNS-001".to_owned(),
                    severity: "error".to_owned(),
                    file: "nginx/sites-enabled/api.conf".to_owned(),
                    line: 8,
                    message: "server_name has no record".to_owned(),
                    help: Some("add the record".to_owned()),
                    snippet: vec!["   8 | server_name api.lab.local;".to_owned()],
                },
                DiagnosticRow {
                    code: "ENV-001".to_owned(),
                    severity: "warning".to_owned(),
                    file: "compose.yaml".to_owned(),
                    line: 17,
                    message: "variable not defined".to_owned(),
                    help: None,
                    snippet: vec!["  17 | - DB_PASS=${DB_PASS}".to_owned()],
                },
            ],
            pending: vec![PlanRow {
                plan_id: "plan-test-1".to_owned(),
                status: "applicable".to_owned(),
                ops: "image-tag backend -> 0.9.0".to_owned(),
                errors_before: 0,
                errors_after: 0,
                warnings_before: 0,
                warnings_after: 0,
                diff: "--- a/compose.yaml\n+++ b/compose.yaml\n@@\n+    image: lab/backend:0.9.0\n"
                    .to_owned(),
                blocked_reason: None,
            }],
            applied: vec![PlanRow {
                plan_id: "plan-applied-1".to_owned(),
                status: "applicable".to_owned(),
                ops: "image-tag backend -> 0.5.0".to_owned(),
                errors_before: 0,
                errors_after: 0,
                warnings_before: 0,
                warnings_after: 0,
                diff: String::new(),
                blocked_reason: None,
            }],
        };
        app.set_data(data);
        app
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tests_support::{app_with_data, key};

    #[test]
    fn tab_transitions_by_number_and_cycling() {
        let mut app = App::new(Locale::En, "root");
        assert_eq!(app.tab, Tab::Topology);
        assert_eq!(app.handle_key(key(KeyCode::Char('2'))), None);
        assert_eq!(app.tab, Tab::Diagnostics);
        assert_eq!(app.handle_key(key(KeyCode::Char('4'))), None);
        assert_eq!(app.tab, Tab::Plans);
        assert_eq!(app.handle_key(key(KeyCode::Tab)), None);
        assert_eq!(app.tab, Tab::Topology);
        assert_eq!(app.handle_key(key(KeyCode::Tab)), None);
        assert_eq!(app.tab, Tab::Diagnostics);
        let mut app = app_with_data();
        assert_eq!(app.handle_key(key(KeyCode::Char('3'))), None);
        assert_eq!(app.tab, Tab::CreatePlan);
    }

    #[test]
    fn quit_key_emits_action_and_flag() {
        let mut app = App::new(Locale::En, "root");
        assert!(app.handle_key(key(KeyCode::Char('q'))).is_some());
        assert!(app.quit);
    }

    #[test]
    fn reload_key_emits_action() {
        let mut app = App::new(Locale::En, "root");
        assert_eq!(
            app.handle_key(key(KeyCode::Char('r'))),
            Some(Action::Reload)
        );
    }

    #[test]
    fn topology_cursor_moves_and_clamps() {
        let mut app = app_with_data();
        app.handle_key(key(KeyCode::Char('j')));
        assert_eq!(app.topology_cursor, 1);
        app.handle_key(key(KeyCode::Down));
        assert_eq!(app.topology_cursor, 2);
        app.handle_key(key(KeyCode::Char('j')));
        assert_eq!(app.topology_cursor, 2);
        app.handle_key(key(KeyCode::Char('k')));
        assert_eq!(app.topology_cursor, 1);
        app.handle_key(key(KeyCode::Up));
        assert_eq!(app.topology_cursor, 0);
    }

    #[test]
    fn diagnostics_filter_cycles_and_filters() {
        let mut app = app_with_data();
        app.handle_key(key(KeyCode::Char('2')));
        app.handle_key(key(KeyCode::Char('f')));
        assert_eq!(app.diag_filter, DiagFilter::Errors);
        assert_eq!(app.visible_diagnostics().len(), 1);
        app.handle_key(key(KeyCode::Char('f')));
        assert_eq!(app.diag_filter, DiagFilter::Warnings);
        assert_eq!(app.visible_diagnostics().len(), 1);
        app.handle_key(key(KeyCode::Char('f')));
        assert_eq!(app.diag_filter, DiagFilter::All);
        assert_eq!(app.visible_diagnostics().len(), 2);
        app.handle_key(key(KeyCode::Char('f')));
        assert_eq!(app.selected_diagnostic(), Some(0));
    }

    #[test]
    fn create_form_edits_and_builds_image_tag_op() {
        let mut app = App::new(Locale::En, "root");
        app.handle_key(key(KeyCode::Char('3')));
        app.handle_key(key(KeyCode::Down));
        for ch in "backend".chars() {
            app.handle_key(key(KeyCode::Char(ch)));
        }
        app.handle_key(key(KeyCode::Down));
        for ch in "0.9.0".chars() {
            app.handle_key(key(KeyCode::Char(ch)));
        }
        app.handle_key(key(KeyCode::Backspace));
        for ch in "1".chars() {
            app.handle_key(key(KeyCode::Char(ch)));
        }
        assert_eq!(app.image_tag_form.values[1], "backend");
        assert_eq!(app.image_tag_form.values[2], "0.9.1");
        let action = app.handle_key(key(KeyCode::Enter));
        assert!(matches!(
            action,
            Some(Action::Propose(ChangeOp::SetServiceImageTag {
                ref service,
                ref new_tag,
                ..
            })) if service == "backend" && new_tag == "0.9.1"
        ));
    }

    #[test]
    fn create_form_cycles_dns_type_instead_of_typing() {
        let mut app = App::new(Locale::En, "root");
        app.handle_key(key(KeyCode::Char('3')));
        app.handle_key(key(KeyCode::Right));
        assert_eq!(app.form_kind, FormKind::DnsRecord);
        app.handle_key(key(KeyCode::Down));
        app.handle_key(key(KeyCode::Down));
        app.handle_key(key(KeyCode::Char('x')));
        assert_eq!(app.dns_type, DnsRecordType::Aaaa);
        assert!(app.dns_form.values[2].is_empty());
    }

    #[test]
    fn create_form_builds_dns_op_with_cycled_type() {
        let mut app = App::new(Locale::En, "root");
        app.handle_key(key(KeyCode::Char('3')));
        app.handle_key(key(KeyCode::Right));
        app.handle_key(key(KeyCode::Down));
        for ch in "www".chars() {
            app.handle_key(key(KeyCode::Char(ch)));
        }
        app.handle_key(key(KeyCode::Down));
        app.handle_key(key(KeyCode::Char('t')));
        app.handle_key(key(KeyCode::Char('t')));
        app.handle_key(key(KeyCode::Down));
        for ch in "api.lab.local.".chars() {
            app.handle_key(key(KeyCode::Char(ch)));
        }
        let action = app.handle_key(key(KeyCode::Enter));
        assert!(matches!(
            action,
            Some(Action::Propose(ChangeOp::UpsertDnsRecord {
                ref name,
                ref record_type,
                ref value,
                ..
            })) if name == "www" && *record_type == DnsRecordType::Cname && value == "api.lab.local."
        ));
    }

    #[test]
    fn create_form_builds_proxy_route_op() {
        let mut app = App::new(Locale::En, "root");
        app.handle_key(key(KeyCode::Char('3')));
        app.handle_key(key(KeyCode::Right));
        app.handle_key(key(KeyCode::Right));
        assert_eq!(app.form_kind, FormKind::ProxyRoute);
        app.handle_key(key(KeyCode::Down));
        for ch in "/api".chars() {
            app.handle_key(key(KeyCode::Char(ch)));
        }
        app.handle_key(key(KeyCode::Down));
        for ch in "http://backend:3000".chars() {
            app.handle_key(key(KeyCode::Char(ch)));
        }
        let action = app.handle_key(key(KeyCode::Enter));
        assert!(matches!(
            action,
            Some(Action::Propose(ChangeOp::UpsertProxyRoute {
                ref path,
                ref target,
                ref tls_cert,
                ..
            })) if path == "/api" && target == "http://backend:3000" && tls_cert.is_none()
        ));
    }

    #[test]
    fn plans_apply_opens_modal_and_confirms() {
        let mut app = app_with_data();
        app.handle_key(key(KeyCode::Char('4')));
        assert_eq!(app.plan_cursor, 0);
        app.handle_key(key(KeyCode::Char('a')));
        assert!(app.modal.is_some());
        app.handle_key(key(KeyCode::Char('n')));
        assert!(app.modal.is_none());
        assert_eq!(app.status, "cancelled");
        app.handle_key(key(KeyCode::Char('a')));
        assert_eq!(
            app.handle_key(key(KeyCode::Char('y'))),
            Some(Action::Apply("plan-test-1".to_owned()))
        );
        assert!(app.modal.is_none());
    }

    #[test]
    fn plans_rollback_targets_applied_section() {
        let mut app = app_with_data();
        app.handle_key(key(KeyCode::Char('4')));
        app.handle_key(key(KeyCode::Char('j')));
        assert_eq!(app.plan_cursor, 1);
        app.handle_key(key(KeyCode::Char('u')));
        assert!(app.modal.is_some());
        assert_eq!(
            app.handle_key(key(KeyCode::Char('y'))),
            Some(Action::Rollback("plan-applied-1".to_owned()))
        );
    }

    #[test]
    fn plans_discard_confirms_like_apply() {
        let mut app = app_with_data();
        app.handle_key(key(KeyCode::Char('4')));
        app.handle_key(key(KeyCode::Char('d')));
        assert!(app.modal.is_some());
        assert_eq!(
            app.handle_key(key(KeyCode::Char('y'))),
            Some(Action::Discard("plan-test-1".to_owned()))
        );
    }

    #[test]
    fn apply_key_on_applied_row_opens_nothing() {
        let mut app = app_with_data();
        app.handle_key(key(KeyCode::Char('4')));
        app.handle_key(key(KeyCode::Char('j')));
        app.handle_key(key(KeyCode::Char('a')));
        assert!(app.modal.is_none());
    }

    #[test]
    fn ctrl_c_quits_even_with_modal() {
        let mut app = app_with_data();
        app.handle_key(key(KeyCode::Char('4')));
        app.handle_key(key(KeyCode::Char('a')));
        assert!(app.modal.is_some());
        let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert_eq!(app.handle_key(ctrl_c), Some(Action::Quit));
        assert!(app.quit);
    }

    #[test]
    fn locale_spanish_used_for_model_status_only_when_set() {
        let app = App::new(Locale::Es, "root");
        assert_eq!(app.locale, Locale::Es);
    }
}
