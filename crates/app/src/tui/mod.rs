//! Terminal UI (phase 4).
//! ratatui::init/restore own raw mode, the alternate screen and the
//! panic hook that always restores the terminal. app.rs is the pure
//! key->Action model, ui.rs renders, and mod.rs executes engine effects.

mod app;
mod ui;

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use crossterm::event::{self, Event, KeyEventKind};
use tautwire_core::plan::ChangeOp;
use tautwire_ops::store::{discard_pending_plan, load_pending_plan, save_pending_plan};
use tautwire_ops::{ProposeError, propose_plan};

use crate::i18n::{self, Locale};
use crate::viewmodel;
use app::{Action, App};

/// # Errors
pub fn run(root: &Path, state_dir: &Path, locale: Locale) -> Result<()> {
    let mut terminal = ratatui::init();
    let result = event_loop(&mut terminal, root, state_dir, locale);
    ratatui::restore();
    result
}

fn event_loop(
    terminal: &mut ratatui::DefaultTerminal,
    root: &Path,
    state_dir: &Path,
    locale: Locale,
) -> Result<()> {
    let mut app = App::new(locale, &root.to_string_lossy());
    reload(&mut app, root, state_dir, locale);

    loop {
        terminal
            .draw(|frame| ui::draw(frame, &app))
            .context("drawing TUI frame")?;

        if event::poll(Duration::from_millis(200)).context("polling TUI events")?
            && let Event::Key(key) = event::read().context("reading TUI event")?
            && key.kind == KeyEventKind::Press
            && let Some(action) = app.handle_key(key)
        {
            execute(&mut app, action, root, state_dir, locale)?;
        }

        if app.quit {
            break;
        }
    }
    Ok(())
}

fn reload(app: &mut App, root: &Path, state_dir: &Path, locale: Locale) {
    match viewmodel::load_view(root, state_dir, locale) {
        Ok(data) => app.set_data(data),
        Err(error) => app.set_status(format!("error: {error:#}")),
    }
}

fn execute(
    app: &mut App,
    action: Action,
    root: &Path,
    state_dir: &Path,
    locale: Locale,
) -> Result<()> {
    match action {
        Action::Quit => app.quit = true,
        Action::Reload => reload(app, root, state_dir, locale),
        Action::Propose(op) => propose(app, root, state_dir, locale, op),
        Action::Apply(plan_id) => {
            let plan = load_pending_plan(state_dir, &plan_id)
                .with_context(|| format!("loading pending plan `{plan_id}`"))?;
            match viewmodel::apply_plan_with_verification(root, state_dir, &plan) {
                Ok(()) => {
                    let files = plan.proposed_files.len();
                    app.set_status(i18n::status_applied(locale, &plan_id, files));
                    reload(app, root, state_dir, locale);
                }
                Err(error) => {
                    app.set_status(format!("error: {error:#}"));
                    reload(app, root, state_dir, locale);
                }
            }
        }
        Action::Discard(plan_id) => {
            match discard_pending_plan(state_dir, &plan_id) {
                Ok(true) => app.set_status(i18n::status_discarded(locale, &plan_id)),
                Ok(false) => app.set_status(i18n::status_no_pending(locale, &plan_id)),
                Err(error) => app.set_status(format!("error: {error:#}")),
            }
            reload(app, root, state_dir, locale);
        }
        Action::Rollback(plan_id) => {
            match tautwire_ops::backup::rollback_plan(root, state_dir, &plan_id) {
                Ok(restored) => {
                    app.set_status(i18n::status_rolled_back(locale, &plan_id, restored))
                }
                Err(error) => app.set_status(format!("error: {error:#}")),
            }
            reload(app, root, state_dir, locale);
        }
    }
    Ok(())
}

fn propose(app: &mut App, root: &Path, state_dir: &Path, locale: Locale, op: ChangeOp) {
    let tree = match tautwire_ops::fs_loader::load_root(root) {
        Ok(tree) => tree,
        Err(error) => {
            app.set_status(format!("error: {error:#}"));
            return;
        }
    };
    match propose_plan(&tree, vec![op]) {
        Ok(plan) => {
            let applicable = plan.is_applicable();
            let saved = save_pending_plan(state_dir, &plan)
                .map(|_| ())
                .map_err(anyhow::Error::from);
            match saved {
                Ok(()) => {
                    app.set_status(i18n::status_plan_created(locale, &plan.plan_id, applicable));
                }
                Err(error) => {
                    app.set_status(format!("error saving plan: {error:#}"));
                }
            }
        }
        Err(ProposeError::Invalid(error)) => {
            app.set_status(format!("invalid operation: {error:#}"));
        }
        Err(ProposeError::Ops(error)) => {
            app.set_status(format!("error: {error:#}"));
        }
    }
    reload(app, root, state_dir, locale);
}
