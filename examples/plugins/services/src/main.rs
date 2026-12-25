//! What systemd runs on this machine: what failed, its log, and start, stop, restart.
//! An example of a plugin that lets Bastion draw everything.

use bastion_plugin::*;

#[derive(Default)]
struct Services {
    units: Vec<Unit>,
    everything: bool,
    error: String,
}

struct Unit {
    name: String,
    state: String,
    about: String,
}

const RUN: &str = "--type=service --all --no-legend --plain --full --no-pager";

impl Services {
    fn look(&mut self) {
        let args: Vec<&str> = std::iter::once("list-units")
            .chain(RUN.split(' '))
            .collect();
        match host::run("systemctl", &args) {
            Ok(o) if o.code == 0 => {
                self.error.clear();
                self.units = parse(&o.stdout);
            }
            Ok(o) => self.error = o.stderr.trim().into(),
            Err(e) => self.error = e,
        }
    }

    fn act(&mut self, what: &str, unit: &str) {
        let r = if host::info().root {
            host::run("systemctl", &[what, "--", unit]).map(|o| {
                if o.code == 0 {
                    host::notify(true, format!("{unit}: {what} done"));
                } else {
                    host::notify(false, o.stderr.trim());
                }
            })
        } else {
            // it asks for the password there
            host::terminal("sudo", &["systemctl", what, "--", unit])
        };
        if let Err(e) = r {
            host::notify(false, e);
        }
        self.look();
    }
}

/// `name.service loaded active running What it is`
fn parse(text: &str) -> Vec<Unit> {
    let mut v: Vec<Unit> = text
        .lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            let (name, load) = (w.next()?, w.next()?);
            let (_, state) = (w.next()?, w.next()?);
            (load != "not-found").then(|| Unit {
                name: name.trim_end_matches(".service").into(),
                state: state.into(),
                about: w.collect::<Vec<_>>().join(" "),
            })
        })
        .collect();
    // what failed first
    v.sort_by_key(|u| (u.state != "failed", u.state != "running", u.name.clone()));
    v
}

impl Plugin for Services {
    fn start(&mut self) {
        self.look();
    }
    fn tick(&mut self) {
        self.look();
    }

    fn view(&mut self, _: &Ui) -> View {
        let count = |s: &str| self.units.iter().filter(|u| u.state == s).count();
        let failed = count("failed");
        let head = if self.error.is_empty() {
            Line::from(vec![
                bold("good", format!("● {} running", count("running"))),
                if failed > 0 {
                    bold("bad", format!("   ✗ {failed} failed"))
                } else {
                    paint("dim", "   none failed")
                },
            ])
        } else {
            bold("bad", format!("✗ {}", self.error)).into()
        };
        let rows = self
            .units
            .iter()
            .filter(|u| self.everything || matches!(u.state.as_str(), "running" | "failed"))
            .map(|u| {
                let color = match u.state.as_str() {
                    "running" => "good",
                    "failed" => "bad",
                    _ => "dim",
                };
                Row::new(
                    &u.name,
                    [
                        u.name.as_str().into(),
                        paint(color, &u.state).into(),
                        paint("dim", &u.about).into(),
                    ],
                )
            })
            .collect();
        View::default()
            .with(Block::panel(
                "Services of this machine",
                vec![Block::text(head)],
            ))
            .with(Block::table(
                "units",
                if self.everything {
                    "All"
                } else {
                    "Running and failed"
                },
                &["Name", "State", "What it is"],
                rows,
            ))
            .hint("l", "log")
            .hint("r", "restart")
            .hint("s", "start/stop")
            .hint("a", "all or only running")
    }

    fn key(&mut self, key: &str, ui: &Ui) {
        if key == "a" {
            self.everything = !self.everything;
            return;
        }
        let Some(u) = self.units.iter().find(|u| u.name == ui.row) else {
            return;
        };
        let (name, running) = (format!("{}.service", u.name), u.state == "running");
        match key {
            "l" | "enter" => {
                if let Err(e) = host::terminal("journalctl", &["-e", "-n", "500", "-u", &name]) {
                    host::notify(false, e);
                }
            }
            "r" => host::confirm(&format!("restart {name}"), format!("Restart {}?", u.name)),
            "s" if running => host::confirm(
                &format!("stop {name}"),
                format!("Stop {}? Whatever uses it stops working.", u.name),
            ),
            "s" => self.act("start", &name),
            _ => {}
        }
    }

    fn confirm(&mut self, id: &str) {
        if let Some((what, unit)) = id.split_once(' ') {
            self.act(what, unit);
        }
    }

    fn background(&mut self) {
        self.look();
        let failed: Vec<&str> = self
            .units
            .iter()
            .filter(|u| u.state == "failed")
            .map(|u| u.name.as_str())
            .collect();
        host::problem(if failed.is_empty() || host::setting("warn") != "yes" {
            String::new()
        } else {
            format!("failed: {}", failed.join(", "))
        });
    }
}

plugin!(
    Services,
    r#"{
        "id": "services", "name": "Services", "icon": "⚙", "version": "0.1.0", "api": 1,
        "author": "ZexCloud",
        "about": "what systemd runs here: what failed, logs, start and stop",
        "permissions": ["run:systemctl", "run:sudo systemctl", "run:journalctl"],
        "settings": [{
            "key": "warn", "label": "Tell me", "kind": "toggle", "default": "yes",
            "hint": "list services that failed under !"
        }],
        "refresh": 5, "background": 60
    }"#
);

#[cfg(test)]
mod tests {
    #[test]
    fn failed_ones_come_first() {
        let v = super::parse(
            "a.service loaded active running A thing\nb.service not-found inactive dead b\nc.service loaded failed failed Other thing\n",
        );
        let n: Vec<_> = v
            .iter()
            .map(|u| (u.name.as_str(), u.about.as_str()))
            .collect();
        assert_eq!(n, [("c", "Other thing"), ("a", "A thing")]);
    }
}
