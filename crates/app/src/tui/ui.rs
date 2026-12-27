//! TUI rendering: draws the App state only.
//! Every function takes a generic Frame so TestBackend can drive it.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Tabs, Wrap};

use super::app::{App, DiagFilter, FormKind, ModalKind, Tab};
use crate::i18n;
use tautwire_core::ir::DnsRecordType;

pub fn draw(frame: &mut Frame, app: &App) {
    let area = frame.area();
    let labels = i18n::tui_labels(app.locale);

    let chunks = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(1),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .split(area);

    draw_header(frame, app, chunks[0], &labels);
    match app.tab {
        Tab::Topology => draw_topology(frame, app, chunks[1], &labels),
        Tab::Diagnostics => draw_diagnostics(frame, app, chunks[1], &labels),
        Tab::CreatePlan => draw_create_plan(frame, app, chunks[1], &labels),
        Tab::Plans => draw_plans(frame, app, chunks[1], &labels),
    }
    draw_status(frame, app, chunks[2]);
    draw_help(frame, app, chunks[3], &labels);

    if let Some(modal) = &app.modal {
        draw_modal(frame, area, modal.plan_id.as_str(), modal.kind, &labels);
    }
}

fn draw_header(frame: &mut Frame, app: &App, area: Rect, labels: &i18n::TuiLabels) {
    let rows = Layout::vertical([Constraint::Length(2), Constraint::Length(1)]).split(area);
    let summary = app
        .data
        .as_ref()
        .map(|data| {
            format!(
                "  root: {}  |  {} files  |  {} {} / {} {}",
                app.root_display,
                data.checked_files,
                data.error_count,
                labels.errors_word,
                data.warning_count,
                labels.warnings_word
            )
        })
        .unwrap_or_else(|| format!("  root: {}", app.root_display));

    let header = Paragraph::new(vec![
        Line::from(vec![
            Span::styled("tautwire", Style::default().bold().fg(Color::Cyan)),
            Span::styled(" ═", Style::default().fg(Color::DarkGray)),
            Span::raw(summary),
        ]),
        Line::default(),
    ]);
    frame.render_widget(header, rows[0]);

    let titles = [
        labels.tab_topology,
        labels.tab_diagnostics,
        labels.tab_create,
        labels.tab_plans,
    ]
    .iter()
    .map(|title| Line::from(*title))
    .collect::<Vec<_>>();
    let tabs = Tabs::new(titles)
        .select(app.tab.index())
        .highlight_style(Style::default().bold().fg(Color::Yellow));
    frame.render_widget(tabs, rows[1]);
}

fn draw_topology(frame: &mut Frame, app: &App, area: Rect, labels: &i18n::TuiLabels) {
    let columns =
        Layout::horizontal([Constraint::Percentage(58), Constraint::Percentage(42)]).split(area);

    let items: Vec<ListItem> = app
        .data
        .as_ref()
        .map(|data| {
            data.topology
                .iter()
                .map(|entry| {
                    let mut spans = vec![
                        Span::styled(
                            format!("[{}] ", entry.section),
                            Style::default().fg(section_color(entry.section)),
                        ),
                        Span::raw(entry.label.clone()),
                    ];
                    if let Some(badge) = &entry.badge {
                        spans.push(Span::styled(
                            format!("  ({badge})"),
                            Style::default().fg(Color::Magenta),
                        ));
                    }
                    spans.push(Span::styled(
                        format!("  {}:{}", entry.file, entry.line),
                        Style::default().fg(Color::DarkGray),
                    ));
                    ListItem::new(Line::from(spans))
                })
                .collect()
        })
        .unwrap_or_default();

    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(labels.tab_topology),
        )
        .highlight_style(Style::default().bold().fg(Color::Black).bg(Color::Yellow));
    let mut state = ListState::default();
    if !app
        .data
        .as_ref()
        .is_some_and(|data| data.topology.is_empty())
    {
        state.select(Some(app.topology_cursor));
    }
    frame.render_stateful_widget(list, columns[0], &mut state);

    let mut lines: Vec<Line> = Vec::new();
    if let Some(data) = &app.data {
        let selected = app.topology_cursor;
        if let Some(entry) = data.topology.get(selected) {
            lines.push(Line::from(Span::styled(
                entry.label.clone(),
                Style::default().bold(),
            )));
            lines.push(Line::from(Span::styled(
                format!("{}:{}", entry.file, entry.line),
                Style::default().fg(Color::DarkGray),
            )));
            lines.push(Line::default());
            lines.push(Line::from(Span::styled(
                format!("{}:", labels.connections),
                Style::default().add_modifier(ratatui::style::Modifier::UNDERLINED),
            )));
            let mut any = false;
            for connection in &data.connections {
                if let Some(other) = data.topology.get(connection.to)
                    && connection.from == selected
                {
                    any = true;
                    lines.push(Line::from(vec![
                        Span::styled(
                            format!("  -> {} ", connection.edge),
                            Style::default().fg(Color::Green),
                        ),
                        Span::raw(other.label.clone()),
                    ]));
                } else if let Some(other) = data.topology.get(connection.from)
                    && connection.to == selected
                {
                    any = true;
                    lines.push(Line::from(vec![
                        Span::styled(
                            format!("  <- {} ", connection.edge),
                            Style::default().fg(Color::Blue),
                        ),
                        Span::raw(other.label.clone()),
                    ]));
                }
            }
            if !any {
                lines.push(Line::from(Span::styled(
                    format!("  {}", labels.no_selection),
                    Style::default().fg(Color::DarkGray),
                )));
            }
        }
    }
    let panel = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(labels.connections),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(panel, columns[1]);
}

fn draw_diagnostics(frame: &mut Frame, app: &App, area: Rect, labels: &i18n::TuiLabels) {
    let rows =
        Layout::vertical([Constraint::Percentage(45), Constraint::Percentage(55)]).split(area);

    let filter_label = match app.diag_filter {
        DiagFilter::All => labels.filter_all,
        DiagFilter::Errors => labels.filter_errors,
        DiagFilter::Warnings => labels.filter_warnings,
    };

    let visible = app.visible_diagnostics();
    let items: Vec<ListItem> = app
        .data
        .as_ref()
        .map(|data| {
            visible
                .iter()
                .filter_map(|index| data.diagnostics.get(*index))
                .map(|row| {
                    let color = match row.severity.as_str() {
                        "error" => Color::Red,
                        "warning" => Color::Yellow,
                        _ => Color::Gray,
                    };
                    ListItem::new(Line::from(vec![
                        Span::styled(row.code.clone(), Style::default().fg(color).bold()),
                        Span::raw(" "),
                        Span::styled(
                            format!("{}:{}", row.file, row.line),
                            Style::default().fg(Color::DarkGray),
                        ),
                        Span::raw(" "),
                        Span::raw(row.message.clone()),
                    ]))
                })
                .collect()
        })
        .unwrap_or_default();

    let title = format!("{} [f: {}]", labels.tab_diagnostics, filter_label);
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(title))
        .highlight_style(Style::default().bold().fg(Color::Black).bg(Color::Yellow));
    let mut state = ListState::default();
    if !visible.is_empty() {
        state.select(Some(app.diag_cursor));
    }
    frame.render_stateful_widget(list, rows[0], &mut state);

    let mut lines: Vec<Line> = Vec::new();
    if let Some(data) = &app.data
        && let Some(index) = app.selected_diagnostic()
        && let Some(row) = data.diagnostics.get(index)
    {
        for snippet_line in &row.snippet {
            let highlighted = snippet_line.contains(&format!("{:>4}", row.line));
            lines.push(Line::from(Span::styled(
                snippet_line.clone(),
                if highlighted {
                    Style::default().fg(Color::Yellow).bold()
                } else {
                    Style::default()
                },
            )));
        }
        if let Some(help) = &row.help {
            lines.push(Line::default());
            lines.push(Line::from(Span::styled(
                format!("help: {help}"),
                Style::default().fg(Color::Cyan),
            )));
        }
    }
    let panel = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL))
        .wrap(Wrap { trim: false });
    frame.render_widget(panel, rows[1]);
}

fn draw_create_plan(frame: &mut Frame, app: &App, area: Rect, labels: &i18n::TuiLabels) {
    let mut lines: Vec<Line> = Vec::new();

    let forms = [
        ("1 image-tag", app.form_kind == FormKind::ImageTag),
        ("2 dns-record", app.form_kind == FormKind::DnsRecord),
        ("3 proxy-route", app.form_kind == FormKind::ProxyRoute),
    ];
    let spans = forms
        .iter()
        .flat_map(|(name, active)| {
            vec![
                Span::styled(
                    if *active { " > " } else { "   " },
                    Style::default().fg(Color::Cyan),
                ),
                Span::styled(
                    *name,
                    if *active {
                        Style::default().bold().fg(Color::Yellow)
                    } else {
                        Style::default()
                    },
                ),
                Span::raw("  "),
            ]
        })
        .collect::<Vec<_>>();
    lines.push(Line::from(spans));
    lines.push(Line::default());

    let (fields, values, dns_type): (&Vec<&str>, &Vec<String>, Option<DnsRecordType>) =
        match app.form_kind {
            FormKind::ImageTag => (&app.image_tag_form.fields, &app.image_tag_form.values, None),
            FormKind::DnsRecord => (
                &app.dns_form.fields,
                &app.dns_form.values,
                Some(app.dns_type.clone()),
            ),
            FormKind::ProxyRoute => (&app.proxy_form.fields, &app.proxy_form.values, None),
        };
    let focus = match app.form_kind {
        FormKind::ImageTag => app.image_tag_form.focus,
        FormKind::DnsRecord => app.dns_form.focus,
        FormKind::ProxyRoute => app.proxy_form.focus,
    };
    for (idx, field) in fields.iter().enumerate() {
        let focused = idx == focus;
        let value = if *field == "type" && dns_type.is_some() {
            format!("{}", app.dns_type)
        } else {
            values.get(idx).cloned().unwrap_or_default()
        };
        let marker = if focused { "│> " } else { "│  " };
        lines.push(Line::from(vec![
            Span::styled(
                marker,
                Style::default().fg(if focused {
                    Color::Yellow
                } else {
                    Color::DarkGray
                }),
            ),
            Span::styled(format!("{field:<12}"), Style::default().bold()),
            Span::raw(value),
            if focused {
                Span::styled("_", Style::default().fg(Color::Cyan))
            } else {
                Span::raw("")
            },
        ]));
    }
    lines.push(Line::default());
    lines.push(Line::from(Span::styled(
        labels.form_hint,
        Style::default().fg(Color::DarkGray),
    )));

    let panel = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(labels.tab_create),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(panel, area);
}

fn draw_plans(frame: &mut Frame, app: &App, area: Rect, labels: &i18n::TuiLabels) {
    let columns =
        Layout::horizontal([Constraint::Percentage(48), Constraint::Percentage(52)]).split(area);

    let mut items: Vec<ListItem> = Vec::new();
    if let Some(data) = &app.data {
        items.push(ListItem::new(Line::from(Span::styled(
            format!("── {} ──", labels.pending_plans),
            Style::default().bold().fg(Color::Cyan),
        ))));
        for row in &data.pending {
            items.push(ListItem::new(plan_spans(row)));
        }
        if data.pending.is_empty() {
            items.push(ListItem::new(Line::from(Span::styled(
                "  (empty)",
                Style::default().fg(Color::DarkGray),
            ))));
        }
        items.push(ListItem::new(Line::from(Span::styled(
            format!("── {} ──", labels.applied_plans),
            Style::default().bold().fg(Color::Cyan),
        ))));
        for row in &data.applied {
            items.push(ListItem::new(plan_spans(row)));
        }
        if data.applied.is_empty() {
            items.push(ListItem::new(Line::from(Span::styled(
                "  (empty)",
                Style::default().fg(Color::DarkGray),
            ))));
        }
    }

    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(labels.tab_plans),
        )
        .highlight_style(Style::default().bold().fg(Color::Black).bg(Color::Yellow));
    let mut state = ListState::default();
    if app
        .data
        .as_ref()
        .is_some_and(|data| data.pending.len() + data.applied.len() > 0)
    {
        state.select(Some(app.plan_cursor + 1));
    }
    frame.render_stateful_widget(list, columns[0], &mut state);

    let mut lines: Vec<Line> = Vec::new();
    if let Some((row, _)) = app.selected_plan() {
        if let Some(reason) = &row.blocked_reason {
            lines.push(Line::from(Span::styled(
                format!("blocked: {reason}"),
                Style::default().fg(Color::Red),
            )));
        }
        for diff_line in row.diff.lines() {
            let style = if diff_line.starts_with('+') {
                Style::default().fg(Color::Green)
            } else if diff_line.starts_with('-') {
                Style::default().fg(Color::Red)
            } else if diff_line.starts_with('@') {
                Style::default().fg(Color::Cyan)
            } else if diff_line.starts_with("---") || diff_line.starts_with("+++") {
                Style::default().fg(Color::DarkGray)
            } else {
                Style::default()
            };
            lines.push(Line::from(Span::styled(diff_line.to_owned(), style)));
        }
    }
    let panel = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL))
        .wrap(Wrap { trim: false });
    frame.render_widget(panel, columns[1]);
}

fn plan_spans(row: &crate::viewmodel::PlanRow) -> Line<'static> {
    let status_style = if row.status == "applicable" {
        Style::default().fg(Color::Green).bold()
    } else {
        Style::default().fg(Color::Red).bold()
    };
    Line::from(vec![
        Span::styled(format!("  {:<10}", row.status.to_uppercase()), status_style),
        Span::raw(row.plan_id.clone()),
        Span::styled(
            format!("  {}->{} {}", row.errors_before, row.errors_after, row.ops),
            Style::default().fg(Color::DarkGray),
        ),
    ])
}

fn draw_status(frame: &mut Frame, app: &App, area: Rect) {
    let status = if app.status.is_empty() {
        String::new()
    } else {
        format!(" {} ", app.status)
    };
    let paragraph = Paragraph::new(status).style(Style::default().fg(Color::Gray));
    frame.render_widget(paragraph, area);
}

fn draw_help(frame: &mut Frame, _app: &App, area: Rect, labels: &i18n::TuiLabels) {
    let help = Line::from(Span::styled(
        format!(" {} ", labels.help_line),
        Style::default().fg(Color::DarkGray),
    ));
    frame.render_widget(Paragraph::new(help), area);
}

fn draw_modal(
    frame: &mut Frame,
    area: Rect,
    plan_id: &str,
    kind: ModalKind,
    labels: &i18n::TuiLabels,
) {
    let question = match kind {
        ModalKind::Apply => labels.confirm_apply,
        ModalKind::Rollback => labels.confirm_rollback,
        ModalKind::Discard => labels.confirm_discard,
    };
    let modal_area = centered(area, 46, 6);
    frame.render_widget(Clear, modal_area);
    let text = vec![
        Line::from(Span::styled(
            format!(" {question}"),
            Style::default().bold(),
        )),
        Line::from(Span::styled(
            format!(" plan: {plan_id}"),
            Style::default().fg(Color::DarkGray),
        )),
        Line::default(),
        Line::from(Span::styled(
            format!(" {}", labels.confirm_prompt),
            Style::default().fg(Color::Yellow),
        )),
    ];
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Red))
        .title("!");
    frame.render_widget(Paragraph::new(text).block(block), modal_area);
}

fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let vertical = Layout::vertical([
        Constraint::Fill(1),
        Constraint::Length(height),
        Constraint::Fill(1),
    ])
    .split(area);
    let horizontal = Layout::horizontal([
        Constraint::Fill(1),
        Constraint::Length(width),
        Constraint::Fill(1),
    ])
    .split(vertical[1]);
    horizontal[1]
}

fn section_color(section: &str) -> Color {
    match section {
        "dns" => Color::LightGreen,
        "nginx" => Color::LightBlue,
        "compose" => Color::LightMagenta,
        _ => Color::Gray,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::app::tests_support::app_with_data;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    fn rendered(app: &crate::tui::app::App) -> String {
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).expect("test terminal");
        let completed = terminal
            .draw(|frame| draw(frame, app))
            .expect("draw without panic");
        completed
            .buffer
            .content
            .iter()
            .map(|cell| cell.symbol().to_string())
            .collect()
    }

    #[test]
    fn all_four_views_render_without_panics_at_80x24_and_120x36() {
        for (width, height) in [(80u16, 24u16), (120, 36)] {
            for tab in crate::tui::app::Tab::ALL {
                let mut app = app_with_data();
                app.tab = tab;
                let mut terminal =
                    Terminal::new(TestBackend::new(width, height)).expect("test terminal");
                let completed = terminal
                    .draw(|frame| draw(frame, &app))
                    .expect("draw without panic");
                let text: String = completed
                    .buffer
                    .content
                    .iter()
                    .map(|cell| cell.symbol().to_string())
                    .collect();
                assert!(text.contains("tautwire"), "header at {width}x{height}");
            }
        }
    }

    #[test]
    fn topology_view_shows_sections_badges_and_connections() {
        let app = app_with_data();
        let text = rendered(&app);
        assert!(text.contains("Topology"));
        assert!(text.contains("[dns]"));
        assert!(text.contains("[nginx]"));
        assert!(text.contains("[compose]"));
        assert!(text.contains("(host)"));
        assert!(text.contains("connections"));
        assert!(text.contains("zone lab.local."));
        assert!(text.contains("resolves_to"));
    }

    #[test]
    fn diagnostics_view_shows_filter_list_snippet_and_help() {
        let mut app = app_with_data();
        app.tab = crate::tui::app::Tab::Diagnostics;
        let text = rendered(&app);
        assert!(text.contains("DNS-001"));
        assert!(text.contains("ENV-001"));
        assert!(text.contains("[f: all]"));
        assert!(text.contains("8 | server_name"));
        assert!(text.contains("help: add the record"));
        app.handle_key(crossterm::event::KeyEvent::new(
            crossterm::event::KeyCode::Char('f'),
            crossterm::event::KeyModifiers::NONE,
        ));
        let text = rendered(&app);
        assert!(text.contains("DNS-001"));
        assert!(!text.contains("ENV-001"));
    }

    #[test]
    fn create_plan_view_shows_forms_and_fields() {
        let mut app = app_with_data();
        app.tab = crate::tui::app::Tab::CreatePlan;
        let text = rendered(&app);
        assert!(text.contains("image-tag"));
        assert!(text.contains("dns-record"));
        assert!(text.contains("proxy-route"));
        assert!(text.contains("compose file"));
        assert!(text.contains("compose.yaml"));
        app.handle_key(crossterm::event::KeyEvent::new(
            crossterm::event::KeyCode::Right,
            crossterm::event::KeyModifiers::NONE,
        ));
        let text = rendered(&app);
        assert!(text.contains("zone"));
        assert!(text.contains("A"));
    }

    #[test]
    fn plans_view_shows_queue_delta_diff_and_modal() {
        let mut app = app_with_data();
        app.tab = crate::tui::app::Tab::Plans;
        let text = rendered(&app);
        assert!(text.contains("APPLICABLE"));
        assert!(text.contains("plan-test-1"));
        assert!(text.contains("plan-applied-1"));
        assert!(text.contains("0->0"));
        assert!(text.contains("+    image: lab/backend:0.9.0"));
        assert!(text.contains("pending"));
        assert!(text.contains("applied"));

        app.handle_key(crossterm::event::KeyEvent::new(
            crossterm::event::KeyCode::Char('a'),
            crossterm::event::KeyModifiers::NONE,
        ));
        let text = rendered(&app);
        assert!(text.contains("Apply this plan?"));
        assert!(text.contains("[y] confirm"));
    }

    #[test]
    fn spanish_locale_renders_translated_chrome() {
        let mut app = app_with_data();
        app.locale = crate::i18n::Locale::Es;
        let text = rendered(&app);
        assert!(text.contains("Topología"));
        assert!(text.contains("Diagnósticos"));
        app.tab = crate::tui::app::Tab::Plans;
        let text = rendered(&app);
        assert!(text.contains("pendientes"));
    }
}
