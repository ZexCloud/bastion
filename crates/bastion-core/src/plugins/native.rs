//! Native plugins: a program that stays running and is spoken to over its input and output, one line
//! of JSON at a time. We write an event; it may write `{"ask": call}`, each answered with a line,
//! and ends with `{"done": view}`.

use super::host::Desk;
use anyhow::{Context, Result, bail};
use serde_json::Value;
use std::{
    io::{BufRead, BufReader, Read, Write},
    path::Path,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::{Arc, Mutex},
};

const LINE: u64 = 16 << 20;

/// Lets another thread end the program. Emptied before the process number becomes invalid.
pub type Killer = Arc<Mutex<Option<u32>>>;

pub fn kill(k: &Killer) {
    if let Some(p) = *k.lock().unwrap_or_else(|e| e.into_inner()) {
        let _ = nix::sys::signal::killpg(
            nix::unistd::Pid::from_raw(p as i32),
            nix::sys::signal::Signal::SIGKILL,
        );
    }
}

pub struct Native {
    child: Child,
    to: ChildStdin,
    from: BufReader<ChildStdout>,
    desk: Desk,
    killer: Killer,
}

impl Native {
    pub fn start(file: &Path, desk: Desk, killer: Killer) -> Result<Self> {
        use std::os::unix::process::CommandExt;
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(super::log_path(&desk.home, &desk.id))?;
        let mut c = Command::new(file);
        // SAFETY: one system call, which is allowed between fork and exec
        unsafe {
            // it ends with the thread that started it, even when Bastion is killed
            c.pre_exec(|| {
                Ok(nix::sys::prctl::set_pdeathsig(
                    nix::sys::signal::Signal::SIGKILL,
                )?)
            });
        }
        let mut child = c
            .current_dir(desk.data())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(log)
            // not Ctrl+C in the terminal
            .process_group(0)
            .spawn()
            .context("could not start it")?;
        let (to, from) = (
            child.stdin.take().context("no input")?,
            child.stdout.take().context("no output")?,
        );
        *killer.lock().unwrap_or_else(|e| e.into_inner()) = Some(child.id());
        Ok(Self {
            child,
            to,
            from: BufReader::new(from),
            desk,
            killer,
        })
    }

    fn say(&mut self, s: &str) -> Result<()> {
        self.to
            .write_all(format!("{s}\n").as_bytes())
            .and_then(|_| self.to.flush())
            .context("it has ended; its log (l) may say why")
    }

    pub fn handle(&mut self, event: &str) -> Result<String> {
        self.say(event)?;
        loop {
            let mut l = vec![];
            let n = (&mut self.from).take(LINE).read_until(b'\n', &mut l)?;
            if n == 0 {
                bail!("it has ended; its log (l) may say why");
            }
            if n as u64 == LINE {
                bail!("its answer is too large");
            }
            let text = String::from_utf8_lossy(&l);
            match serde_json::from_str::<Value>(&text) {
                Ok(Value::Object(mut m)) if m.contains_key("ask") => {
                    let a = self.desk.answer(&m["ask"].to_string());
                    m.clear();
                    self.say(&a)?;
                }
                Ok(Value::Object(m)) if m.contains_key("done") => return Ok(m["done"].to_string()),
                // something it printed
                _ => self.desk.log(&text),
            }
        }
    }
}

impl Drop for Native {
    fn drop(&mut self) {
        kill(&self.killer);
        *self.killer.lock().unwrap_or_else(|e| e.into_inner()) = None;
        let _ = self.child.wait();
    }
}
