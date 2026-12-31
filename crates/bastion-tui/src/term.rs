//! The embedded terminal. "Add-on" TUIs (btop, lazygit, ...) are simply
//! commands run in a tab, so one mechanism covers both ideas.

use crate::theme::*;
use bastion_core::Config;
use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};
use ratatui::{
    Frame,
    crossterm::event::{KeyCode, KeyEvent, KeyModifiers},
    layout::{Constraint, Layout, Rect},
    text::{Line, Span},
    widgets::Paragraph,
};
use std::{
    io::{Read, Write},
    sync::{Arc, Mutex},
};
use tui_term::{vt100, widget::PseudoTerminal};

struct Session {
    parser: Arc<Mutex<vt100::Parser>>,
    writer: Box<dyn Write + Send>,
    master: Box<dyn MasterPty + Send>,
    child: Box<dyn Child + Send + Sync>,
    size: (u16, u16),
    exited: bool,
}

#[derive(Default)]
pub struct Terminals {
    sessions: Vec<Option<Session>>,
    pub active: usize,
    /// one-off commands (name, command) after the fixed tabs; gone once closed
    jobs: Vec<(String, String)>,
}

/// A service account's own "shell" only says no.
fn shell() -> String {
    std::env::var("SHELL")
        .ok()
        .filter(|s| !s.ends_with("/nologin") && !s.ends_with("/false"))
        .unwrap_or_else(|| {
            let bash = "/bin/bash";
            let there = std::path::Path::new(bash).exists();
            if there { bash } else { "/bin/sh" }.into()
        })
}

fn spawn(cmd: Option<&str>, rows: u16, cols: u16) -> anyhow::Result<Session> {
    let pty = native_pty_system();
    let pair = pty.openpty(PtySize {
        rows,
        cols,
        pixel_width: 0,
        pixel_height: 0,
    })?;
    let mut b = match cmd {
        Some(c) => {
            let mut b = CommandBuilder::new("sh");
            b.args(["-c", c]);
            b
        }
        None => CommandBuilder::new(shell()),
    };
    b.env("TERM", "xterm-256color");
    b.env("SHELL", shell());
    if let Ok(h) = std::env::var("HOME") {
        b.cwd(h);
    }
    let child = pair.slave.spawn_command(b)?;
    drop(pair.slave);
    let mut reader = pair.master.try_clone_reader()?;
    let writer = pair.master.take_writer()?;
    let parser = Arc::new(Mutex::new(vt100::Parser::new(rows, cols, 2000)));
    let p2 = parser.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 8192];
        while let Ok(n) = reader.read(&mut buf) {
            if n == 0 {
                break;
            }
            if let Ok(mut p) = p2.lock() {
                p.process(&buf[..n]);
            }
        }
    });
    Ok(Session {
        parser,
        writer,
        master: pair.master,
        child,
        size: (rows, cols),
        exited: false,
    })
}

impl Terminals {
    fn tab_names(&self, cfg: &Config) -> Vec<String> {
        std::iter::once("shell".to_string())
            .chain(cfg.addons.iter().map(|a| a.name.clone()))
            .chain(self.jobs.iter().map(|j| j.0.clone()))
            .collect()
    }

    /// Run a command in a tab of its own, or go back to it if it is still open.
    pub fn run(&mut self, cfg: &Config, name: String, cmd: String) {
        let fixed = 1 + cfg.addons.len();
        let at = match self.jobs.iter().position(|j| j.0 == name) {
            Some(p) => p,
            None => {
                self.jobs.push((name, cmd));
                self.jobs.len() - 1
            }
        };
        self.active = fixed + at;
    }

    pub fn paste(&mut self, s: &str) {
        if let Some(Some(sess)) = self.sessions.get_mut(self.active) {
            let _ = sess.writer.write_all(s.as_bytes());
        }
    }

    pub fn key(&mut self, k: KeyEvent, cfg: &Config) {
        let n = self.tab_names(cfg).len();
        if k.modifiers.contains(KeyModifiers::ALT) {
            match k.code {
                KeyCode::Right => {
                    self.active = (self.active + 1) % n;
                    return;
                }
                KeyCode::Left => {
                    self.active = (self.active + n - 1) % n;
                    return;
                }
                _ => {}
            }
        }
        let Some(Some(s)) = self.sessions.get_mut(self.active) else {
            return;
        };
        if s.exited {
            if k.code == KeyCode::Enter {
                let fixed = 1 + cfg.addons.len();
                if self.active >= fixed {
                    self.jobs.remove(self.active - fixed);
                    self.sessions.remove(self.active);
                    self.active = 0;
                } else {
                    self.sessions[self.active] = None;
                }
            }
            return;
        }
        let app_cursor = s
            .parser
            .lock()
            .map(|p| p.screen().application_cursor())
            .unwrap_or(false);
        if let Some(bytes) = encode(k, app_cursor) {
            let _ = s.writer.write_all(&bytes);
            let _ = s.writer.flush();
        }
    }

    pub fn draw(&mut self, f: &mut Frame, r: Rect, cfg: &Config) {
        let names = self.tab_names(cfg);
        self.sessions.resize_with(names.len(), || None);
        self.active = self.active.min(names.len() - 1);
        let rows = Layout::vertical([Constraint::Length(2), Constraint::Min(3)]).split(r);
        crate::tabs::draw(f, rows[0], &names, self.active);

        let block = panel(
            format!(
                "{}   Alt+←/→ tab · Alt+↑/↓ goal · F keys leave (it keeps running)",
                names[self.active]
            ),
            true,
        );
        let inner = block.inner(rows[1]);
        let (h, w) = (inner.height.max(2), inner.width.max(2));
        let slot = &mut self.sessions[self.active];
        if slot.is_none() {
            let cmd = if self.active == 0 {
                None
            } else if let Some(a) = cfg.addons.get(self.active - 1) {
                Some(a.command.clone())
            } else {
                Some(self.jobs[self.active - 1 - cfg.addons.len()].1.clone())
            };
            match spawn(cmd.as_deref(), h, w) {
                Ok(s) => *slot = Some(s),
                Err(e) => {
                    f.render_widget(
                        Paragraph::new(format!("could not start: {e:#}")).block(block),
                        rows[1],
                    );
                    return;
                }
            }
        }
        let s = slot.as_mut().unwrap();
        if !s.exited && matches!(s.child.try_wait(), Ok(Some(_))) {
            s.exited = true;
        }
        if s.size != (h, w) {
            let _ = s.master.resize(PtySize {
                rows: h,
                cols: w,
                pixel_width: 0,
                pixel_height: 0,
            });
            if let Ok(mut p) = s.parser.lock() {
                p.screen_mut().set_size(h, w);
            }
            s.size = (h, w);
        }
        f.render_widget(block, rows[1]);
        if let Ok(p) = s.parser.lock() {
            f.render_widget(PseudoTerminal::new(p.screen()), inner);
        }
        if s.exited {
            let msg = Line::from(vec![
                pill("process exited", warn()),
                Span::styled(
                    if self.active > cfg.addons.len() {
                        "  press Enter to close, then F1 to go back"
                    } else {
                        "  press Enter to start it again"
                    },
                    dim(),
                ),
            ]);
            f.render_widget(
                Paragraph::new(msg),
                Rect {
                    x: inner.x,
                    y: inner.y + inner.height.saturating_sub(1),
                    width: inner.width,
                    height: 1,
                },
            );
        }
    }
}

fn encode(k: KeyEvent, app_cursor: bool) -> Option<Vec<u8>> {
    let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
    let alt = k.modifiers.contains(KeyModifiers::ALT);
    let arrow = |c: u8| {
        if app_cursor {
            vec![0x1b, b'O', c]
        } else {
            vec![0x1b, b'[', c]
        }
    };
    let mut out = match k.code {
        KeyCode::Char(c) if ctrl && c.is_ascii_alphabetic() => {
            vec![(c.to_ascii_lowercase() as u8) - b'a' + 1]
        }
        KeyCode::Char(' ') if ctrl => vec![0],
        KeyCode::Char(c) => c.to_string().into_bytes(),
        KeyCode::Enter => vec![b'\r'],
        KeyCode::Backspace => vec![0x7f],
        KeyCode::Tab => vec![b'\t'],
        KeyCode::BackTab => b"\x1b[Z".to_vec(),
        KeyCode::Esc => vec![0x1b],
        KeyCode::Up => arrow(b'A'),
        KeyCode::Down => arrow(b'B'),
        KeyCode::Right => arrow(b'C'),
        KeyCode::Left => arrow(b'D'),
        KeyCode::Home => arrow(b'H'),
        KeyCode::End => arrow(b'F'),
        KeyCode::PageUp => b"\x1b[5~".to_vec(),
        KeyCode::PageDown => b"\x1b[6~".to_vec(),
        KeyCode::Delete => b"\x1b[3~".to_vec(),
        KeyCode::Insert => b"\x1b[2~".to_vec(),
        _ => return None,
    };
    if alt && !matches!(k.code, KeyCode::Left | KeyCode::Right) {
        out.insert(0, 0x1b);
    }
    Some(out)
}
