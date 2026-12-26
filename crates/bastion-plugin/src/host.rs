//! What a plugin can ask Bastion for. Everything but the first few needs a permission in the
//! manifest, which the user is shown before the plugin is installed.

use crate::proto::*;
use serde::de::DeserializeOwned;
use serde_json::Value;

pub type Result<T> = std::result::Result<T, String>;

/// Any call; the functions below are shorter.
pub fn call(c: &Call) -> Result<Value> {
    let text = serde_json::to_string(c).map_err(|e| e.to_string())?;
    let Some(answer) = crate::link::call(&text) else {
        return Err("Bastion did not answer".into());
    };
    let mut v: Value = serde_json::from_str(&answer).map_err(|e| e.to_string())?;
    match v.get("error").and_then(Value::as_str) {
        Some(e) => Err(e.to_string()),
        None => Ok(v.get_mut("ok").map(Value::take).unwrap_or_default()),
    }
}

fn typed<T: DeserializeOwned>(c: &Call) -> Result<T> {
    serde_json::from_value(call(c)?).map_err(|e| e.to_string())
}

fn done(c: &Call) -> Result<()> {
    call(c).map(|_| ())
}

fn list(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

pub fn info() -> Info {
    typed(&Call::Info).unwrap_or_default()
}

pub fn log(text: impl Into<String>) {
    let _ = call(&Call::Log { text: text.into() });
}

/// A setting from the manifest, as the user set it.
pub fn setting(key: &str) -> String {
    typed(&Call::Setting { key: key.into() }).unwrap_or_default()
}

/// Something kept with [`save`].
pub fn load<T: DeserializeOwned>(key: &str) -> Option<T> {
    typed::<Option<T>>(&Call::Load { key: key.into() })
        .ok()
        .flatten()
}

pub fn save(key: &str, value: impl serde::Serialize) {
    let value = serde_json::to_value(value).unwrap_or_default();
    let _ = call(&Call::Save {
        key: key.into(),
        value,
    });
}

/// A message at the bottom of the screen; `good` = green, otherwise red.
pub fn notify(good: bool, text: impl Into<String>) {
    let _ = call(&Call::Notify {
        text: text.into(),
        good,
    });
}

/// List a problem under `!`, until it is called with an empty text.
pub fn problem(text: impl Into<String>) {
    let _ = call(&Call::Problem { text: text.into() });
}

/// Open a form. The answers arrive in [`Plugin::form`](crate::Plugin::form).
pub fn ask(id: &str, title: &str, fields: Vec<Field>) {
    let _ = call(&Call::Ask {
        id: id.into(),
        title: title.into(),
        fields,
    });
}

/// Ask yes or no. A yes arrives in [`Plugin::confirm`](crate::Plugin::confirm).
pub fn confirm(id: &str, text: impl Into<String>) {
    let _ = call(&Call::Confirm {
        id: id.into(),
        text: text.into(),
    });
}

pub fn http(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> Result<Response> {
    typed(&Call::Http {
        url: url.into(),
        method: method.into(),
        headers: headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        body: body.map(String::from),
    })
}

/// Fetch a file into the plugin's own folder; `sha256` may be empty.
pub fn download(url: &str, to: &str, sha256: &str, executable: bool) -> Result<()> {
    done(&Call::Download {
        url: url.into(),
        to: to.into(),
        sha256: sha256.into(),
        executable,
    })
}

pub fn read(path: &str) -> Result<String> {
    typed(&Call::Read { path: path.into() })
}

pub fn write(path: &str, text: impl Into<String>) -> Result<()> {
    done(&Call::Write {
        path: path.into(),
        text: text.into(),
    })
}

pub fn remove(path: &str) -> Result<()> {
    done(&Call::Remove { path: path.into() })
}

/// The names in a folder; folders end with `/`.
pub fn dir(path: &str) -> Result<Vec<String>> {
    typed(&Call::List { path: path.into() })
}

/// Run a program and wait for it (at most a minute).
pub fn run(program: &str, args: &[&str]) -> Result<Output> {
    typed(&Call::Run {
        program: program.into(),
        args: list(args),
        stdin: String::new(),
        timeout: 0,
    })
}

/// Run a program in the Terminal section, where the user can type.
pub fn terminal(program: &str, args: &[&str]) -> Result<()> {
    done(&Call::Terminal {
        program: program.into(),
        args: list(args),
    })
}

/// Keep a program running, also after a restart of the machine. Calling it again with something
/// else restarts it.
pub fn service(name: &str, program: &str, args: &[&str], env: &[&str]) -> Result<()> {
    done(&Call::Service {
        name: name.into(),
        program: program.into(),
        args: list(args),
        env: list(env),
        input: false,
    })
}

/// Like [`service`], for a program that reads commands from its standard input: [`input`] types them.
pub fn console_service(name: &str, program: &str, args: &[&str], env: &[&str]) -> Result<()> {
    done(&Call::Service {
        name: name.into(),
        program: program.into(),
        args: list(args),
        env: list(env),
        input: true,
    })
}

/// Type a line into a program started with [`console_service`].
pub fn input(name: &str, text: &str) -> Result<()> {
    done(&Call::Input {
        name: name.into(),
        text: text.into(),
    })
}

/// The last lines a kept program printed, without colours.
pub fn printed(name: &str, lines: u16) -> Vec<String> {
    typed(&Call::Printed {
        name: name.into(),
        lines,
    })
    .unwrap_or_default()
}

pub fn stop_service(name: &str) -> Result<()> {
    done(&Call::Unservice { name: name.into() })
}

pub fn running(name: &str) -> Option<u32> {
    typed(&Call::Running { name: name.into() }).ok().flatten()
}

/// Give a port on this machine an address with HTTPS. `host` is `music` (then the user's own domain
/// is added) or a full name. Returns the URL.
pub fn publish(name: &str, host: &str, port: u16) -> Result<String> {
    typed(&Call::Publish {
        name: name.into(),
        host: host.into(),
        port,
    })
}

pub fn unpublish(name: &str) -> Result<()> {
    done(&Call::Unpublish { name: name.into() })
}

/// Let the internet reach a port one of the plugin's programs listens on: Bastion opens it on the
/// router. For games and the like; websites want [`publish`]. Returns the user's domain, if any.
pub fn open(name: &str, port: u16, udp: bool) -> Result<String> {
    typed(&Call::Open {
        name: name.into(),
        port,
        udp,
    })
}

pub fn close(name: &str) -> Result<()> {
    done(&Call::Close { name: name.into() })
}
