//! A plugin at work, on a thread of its own: a slow one never holds up the dashboard.

use super::{
    Installed, Kind, Manifest,
    host::{Desk, Theme, Wish},
    native::{Killer, Native, kill},
    wasm::Wasm,
};
use crate::{config::Config, paths::Home};
use anyhow::{Context, Result};
use bastion_plugin::proto::{Event, Ui, View};
use std::{
    collections::HashMap,
    sync::mpsc::{Receiver, Sender, TryRecvError, channel},
    time::{Duration, Instant},
};

pub enum Guest {
    Wasm(Box<Wasm>),
    Native(Box<Native>),
}

impl Guest {
    pub fn load(
        h: &Home,
        p: &Installed,
        theme: Theme,
        screen: Option<Sender<Wish>>,
        killer: Killer,
    ) -> Result<(Self, Manifest)> {
        let bytes = p.bytes(h)?;
        let m = super::manifest(&bytes)?;
        let desk = Desk::new(h, p, &m, theme, screen)?;
        Ok((
            match p.kind {
                Kind::Wasm => Self::Wasm(Box::new(Wasm::load(&bytes, desk)?)),
                Kind::Native => Self::Native(Box::new(Native::start(&p.file(h), desk, killer)?)),
            },
            m,
        ))
    }

    /// What it shows after the event, if anything.
    pub fn handle(&mut self, e: &Event) -> Result<Option<View>> {
        let e = serde_json::to_string(e)?;
        let r = match self {
            Self::Wasm(w) => w.handle(&e)?,
            Self::Native(n) => n.handle(&e)?,
        };
        serde_json::from_str(&r).context("Bastion does not understand what it wants to show")
    }
}

enum Out {
    Ready(Box<Manifest>),
    Done(Option<Box<View>>),
    Failed(String),
}

/// A section on the screen.
pub struct Live {
    tx: Sender<Event>,
    rx: Receiver<Out>,
    wishes: Receiver<Wish>,
    killer: Killer,
    pub manifest: Option<Manifest>,
    pub view: Option<View>,
    pub failed: Option<String>,
    /// events it has not dealt with yet
    pending: usize,
    since: Instant,
    ticked: Instant,
    asked: Ui,
}

impl Live {
    pub fn open(h: &Home, p: &Installed, theme: Theme) -> Self {
        let (tx, events) = channel::<Event>();
        let (out, rx) = channel();
        let (screen, wishes) = channel();
        let killer = Killer::default();
        let (h, p, k) = (h.clone(), p.clone(), killer.clone());
        let work = move || {
            let r = (|| -> Result<()> {
                let (mut g, m) = Guest::load(&h, &p, theme, Some(screen), k)?;
                let _ = out.send(Out::Ready(Box::new(m)));
                g.handle(&Event::Start)?;
                while let Ok(e) = events.recv() {
                    let v = g.handle(&e)?;
                    if out.send(Out::Done(v.map(Box::new))).is_err() {
                        break;
                    }
                }
                Ok(())
            })();
            if let Err(e) = r {
                let e = format!("{e:#}");
                super::log(&h, &p.name, &format!("stopped: {e}"));
                let _ = out.send(Out::Failed(e));
            }
        };
        let started = std::thread::Builder::new()
            .stack_size(8 << 20)
            .spawn(work)
            .err();
        Self {
            tx,
            rx,
            wishes,
            killer,
            manifest: None,
            view: None,
            failed: started.map(|e| e.to_string()),
            pending: 0,
            since: Instant::now(),
            ticked: Instant::now(),
            asked: Ui::default(),
        }
    }

    pub fn send(&mut self, e: Event) {
        // keys pressed while it is busy wait, but not without end
        if self.failed.is_some() || self.pending > 20 {
            return;
        }
        if self.pending == 0 {
            self.since = Instant::now();
        }
        if let Event::View { ui } | Event::Key { ui, .. } | Event::Form { ui, .. } = &e {
            self.asked = ui.clone();
        }
        if self.tx.send(e).is_ok() {
            self.pending += 1;
        }
    }

    /// Take in what it said, and tell it about the time and the room it has.
    pub fn poll(&mut self, ui: &Ui) -> Vec<Wish> {
        loop {
            match self.rx.try_recv() {
                Ok(Out::Ready(m)) => self.manifest = Some(*m),
                Ok(Out::Done(v)) => {
                    self.pending = self.pending.saturating_sub(1);
                    self.since = Instant::now();
                    if let Some(v) = v {
                        self.view = Some(*v);
                    }
                }
                Ok(Out::Failed(e)) => self.failed = Some(e),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    if self.failed.is_none() {
                        self.failed = Some("it crashed".into());
                    }
                    break;
                }
            }
        }
        if self.failed.is_none() && self.pending == 0 && ui.width > 0 {
            let every = self.manifest.as_ref().map_or(0, |m| m.refresh);
            if self.asked != *ui {
                self.send(Event::View { ui: ui.clone() });
            } else if every > 0 && self.ticked.elapsed() >= Duration::from_secs(every.into()) {
                self.ticked = Instant::now();
                self.send(Event::Tick { ui: ui.clone() });
            }
        }
        self.wishes.try_iter().collect()
    }

    /// For how long it has been working on something.
    pub fn busy(&self) -> Option<Duration> {
        (self.failed.is_none() && (self.pending > 0 || self.manifest.is_none()))
            .then(|| self.since.elapsed())
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        kill(&self.killer);
    }
}

/// In the background process: the plugins that want to do something regularly, and their programs.
/// Never returns.
pub fn background(h: &Home) {
    struct One {
        end: Sender<()>,
        killer: Killer,
        /// what it was started with
        with: String,
    }
    let mut running: HashMap<String, One> = HashMap::new();
    loop {
        if let Ok(cfg) = Config::load(h) {
            super::service::keep(h, &cfg);
            let want: Vec<&Installed> = cfg
                .plugins
                .list
                .iter()
                .filter(|p| p.enabled && p.background)
                .collect();
            running.retain(|id, one| {
                let stays = want
                    .iter()
                    .any(|p| p.name == *id && format!("{p:?}") == one.with);
                if !stays {
                    let _ = one.end.send(());
                    kill(&one.killer);
                }
                stays
            });
            for p in want {
                if running.contains_key(&p.name) {
                    continue;
                }
                let (end, ended) = channel();
                let killer = Killer::default();
                let (h, q, k) = (h.clone(), p.clone(), killer.clone());
                let _ = std::thread::Builder::new()
                    .stack_size(8 << 20)
                    .spawn(move || work(&h, &q, &k, &ended));
                running.insert(
                    p.name.clone(),
                    One {
                        end,
                        killer,
                        with: format!("{p:?}"),
                    },
                );
            }
        }
        std::thread::sleep(Duration::from_secs(5));
    }
}

fn work(h: &Home, p: &Installed, killer: &Killer, ended: &Receiver<()>) {
    let mut wait = 60;
    loop {
        let r = (|| -> Result<()> {
            // most have nothing to do here: look before starting it
            if p.manifest(h)?.background == 0 {
                let _ = ended.recv();
                return Ok(());
            }
            let (mut g, m) = Guest::load(h, p, Theme::default(), None, killer.clone())?;
            g.handle(&Event::Start)?;
            loop {
                g.handle(&Event::Background)?;
                wait = 60;
                let every = Duration::from_secs(m.background.max(10).into());
                if ended.recv_timeout(every) != Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
                    return Ok(());
                }
            }
        })();
        match r {
            Ok(()) => return,
            Err(e) => super::log(h, &p.name, &format!("in the background: {e:#}")),
        }
        // try again, less and less often
        if ended.recv_timeout(Duration::from_secs(wait))
            != Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        {
            return;
        }
        wait = (wait * 2).min(3600);
    }
}
