//! What goes back and forth between Bastion and a plugin, as JSON. Bastion itself uses these same
//! types. See `docs/plugins.md` for the description without Rust.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The version of all this. 2 = with `input`, `printed`, `open` and `close`.
pub const API: u32 = 2;

/// In a plugin's file its manifest follows this text, whatever language it is written in.
pub const MARK: &str = "BASTION-PLUGIN:";

/// What a plugin says about itself.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Manifest {
    /// lowercase letters, digits and `-`
    pub id: String,
    /// the section's name in the sidebar
    pub name: String,
    /// one character for the sidebar
    pub icon: String,
    pub version: String,
    pub author: String,
    /// one line
    pub about: String,
    pub api: u32,
    /// `net:api.example.org`, `read:/proc`, `write:/srv/music`, `run:systemctl status`, `service`,
    /// `publish`, `open`
    pub permissions: Vec<String>,
    pub settings: Vec<Setting>,
    /// seconds between `tick` events while the section is on the screen; 0 = none
    pub refresh: u32,
    /// seconds between `background` events, also with the dashboard closed; 0 = none
    pub background: u32,
}

/// A setting Bastion asks the user for and keeps.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Setting {
    pub key: String,
    pub label: String,
    pub hint: String,
    pub kind: Kind,
    /// for `choice`
    pub choices: Vec<String>,
    pub default: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    #[default]
    Text,
    /// typed as dots
    Secret,
    Choice,
    /// `yes` or `no`
    Toggle,
}

/// A form's field, see `ask`.
pub type Field = Setting;

/// What Bastion tells a plugin.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "lowercase")]
pub enum Event {
    /// first of all
    Start,
    /// draw anew: opened, resized, another row chosen
    View {
        #[serde(default)]
        ui: Ui,
    },
    /// `a`, `A`, `enter`, `space`, `up`, `ctrl-x`...
    Key {
        key: String,
        #[serde(default)]
        ui: Ui,
    },
    /// a form from `ask` was filled in
    Form {
        id: String,
        values: Value,
        #[serde(default)]
        ui: Ui,
    },
    /// a question from `confirm` was answered with yes
    Confirm {
        id: String,
        #[serde(default)]
        ui: Ui,
    },
    Tick {
        #[serde(default)]
        ui: Ui,
    },
    /// in the background process: nothing is shown, only calls count
    Background,
}

/// The room there is, and what is chosen in it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Ui {
    pub width: u16,
    pub height: u16,
    /// the table the arrow keys are in
    pub table: String,
    /// the id of its chosen row; empty = none
    pub row: String,
}

/// A plugin's screen. Bastion draws it, in the colours of the user's theme.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct View {
    /// draws a frame with this title around everything; empty = no frame
    pub title: String,
    pub blocks: Vec<Block>,
    /// shown at the bottom: key and what it does
    pub keys: Vec<(String, String)>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Block {
    Text {
        lines: Vec<Line>,
        /// long lines continue on the next one; off = cut
        #[serde(default = "yes")]
        wrap: bool,
    },
    /// Rows the arrow keys move through.
    Table {
        id: String,
        #[serde(default)]
        title: String,
        #[serde(default)]
        head: Vec<String>,
        #[serde(default)]
        rows: Vec<Row>,
        /// shown when there are no rows
        #[serde(default)]
        empty: String,
    },
    /// How full something is, 0 to 1: green, yellow, red.
    Bar {
        label: String,
        value: f64,
        #[serde(default)]
        note: String,
    },
    /// A small graph of the last values.
    Chart {
        #[serde(default)]
        title: String,
        values: Vec<f64>,
    },
    Panel {
        #[serde(default)]
        title: String,
        blocks: Vec<Block>,
    },
    /// Side by side.
    Columns {
        columns: Vec<Vec<Block>>,
    },
    Space,
}

fn yes() -> bool {
    true
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Row {
    /// comes back in [`Ui::row`]
    pub id: String,
    pub cells: Vec<Line>,
}

/// Just a text, or pieces with their own looks.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Line {
    Plain(String),
    Spans(Vec<Span>),
}

impl Default for Line {
    fn default() -> Self {
        Self::Plain(String::new())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Span {
    Plain(String),
    Styled(Styled),
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Styled {
    pub text: String,
    /// `accent`, `accent2`, `good`, `warn`, `bad`, `dim`, `strong`, `text` follow the theme;
    /// `#ff8800` and `red` do not. Empty = the usual one.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub color: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub back: String,
    #[serde(skip_serializing_if = "is_false")]
    pub bold: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub italic: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub underline: bool,
}

fn is_false(b: &bool) -> bool {
    !b
}

impl View {
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            ..Default::default()
        }
    }
    /// Add a block below the others.
    pub fn with(mut self, b: Block) -> Self {
        self.blocks.push(b);
        self
    }
    /// Say what a key does.
    pub fn hint(mut self, key: &str, what: &str) -> Self {
        self.keys.push((key.into(), what.into()));
        self
    }
}

impl Block {
    pub fn text(line: impl Into<Line>) -> Self {
        Self::lines([line.into()])
    }
    pub fn lines(lines: impl IntoIterator<Item = Line>) -> Self {
        Self::Text {
            lines: lines.into_iter().collect(),
            wrap: true,
        }
    }
    pub fn bar(label: &str, value: f64, note: impl Into<String>) -> Self {
        Self::Bar {
            label: label.into(),
            value,
            note: note.into(),
        }
    }
    pub fn panel(title: &str, blocks: Vec<Block>) -> Self {
        Self::Panel {
            title: title.into(),
            blocks,
        }
    }
    pub fn table(id: &str, title: &str, head: &[&str], rows: Vec<Row>) -> Self {
        Self::Table {
            id: id.into(),
            title: title.into(),
            head: head.iter().map(|s| s.to_string()).collect(),
            rows,
            empty: "nothing here".into(),
        }
    }
}

impl Row {
    pub fn new(id: impl Into<String>, cells: impl IntoIterator<Item = Line>) -> Self {
        Self {
            id: id.into(),
            cells: cells.into_iter().collect(),
        }
    }
}

impl From<&str> for Line {
    fn from(s: &str) -> Self {
        Self::Plain(s.into())
    }
}
impl From<String> for Line {
    fn from(s: String) -> Self {
        Self::Plain(s)
    }
}
impl From<Vec<Span>> for Line {
    fn from(s: Vec<Span>) -> Self {
        Self::Spans(s)
    }
}
impl From<Span> for Line {
    fn from(s: Span) -> Self {
        Self::Spans(vec![s])
    }
}
impl From<&str> for Span {
    fn from(s: &str) -> Self {
        Self::Plain(s.into())
    }
}
impl From<String> for Span {
    fn from(s: String) -> Self {
        Self::Plain(s)
    }
}

/// Coloured text: `paint("good", "running")`.
pub fn paint(color: &str, text: impl Into<String>) -> Span {
    Span::Styled(Styled {
        text: text.into(),
        color: color.into(),
        ..Default::default()
    })
}

/// The same in bold.
pub fn bold(color: &str, text: impl Into<String>) -> Span {
    Span::Styled(Styled {
        text: text.into(),
        color: color.into(),
        bold: true,
        ..Default::default()
    })
}

/// What a program that was run said.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Output {
    /// 0 = fine
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Response {
    pub status: u16,
    /// names in lower case
    pub headers: Vec<(String, String)>,
    pub body: String,
}

/// Where the plugin runs.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Info {
    /// Bastion's version
    pub bastion: String,
    pub api: u32,
    pub hostname: String,
    /// `x86_64`, `aarch64`
    pub arch: String,
    /// Bastion runs as root
    pub root: bool,
    /// the user's own domain, when there is one
    pub domain: String,
    /// seconds since 1970
    pub now: u64,
    /// the plugin's own folder, as a full path
    pub data: String,
    /// name and `#rrggbb` (or a terminal colour) of the theme
    pub theme: Vec<(String, String)>,
}

/// What a plugin asks Bastion for. The answer is `{"ok": ...}` or `{"error": "why not"}`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "call", rename_all = "lowercase")]
pub enum Call {
    /// -> [`Info`]
    Info,
    /// one line in the plugin's log
    Log { text: String },
    /// -> the setting's text, or its default
    Setting { key: String },
    /// -> what was put there, or null
    Load { key: String },
    /// keep something; null = forget it
    Save {
        key: String,
        #[serde(default)]
        value: Value,
    },
    /// a message at the bottom of the screen
    Notify {
        text: String,
        #[serde(default = "yes")]
        good: bool,
    },
    /// list something under `!`; empty = solved
    Problem {
        #[serde(default)]
        text: String,
    },
    /// open a form; the answer comes as the event `form`
    Ask {
        id: String,
        title: String,
        fields: Vec<Field>,
    },
    /// ask yes or no; yes comes as the event `confirm`
    Confirm { id: String, text: String },
    /// `net:` -> [`Response`]. Redirects are not followed.
    Http {
        url: String,
        #[serde(default = "get")]
        method: String,
        #[serde(default)]
        headers: Vec<(String, String)>,
        #[serde(default)]
        body: Option<String>,
    },
    /// `net:` Fetch a file into the plugin's folder.
    Download {
        url: String,
        /// a name in the plugin's folder
        to: String,
        /// checked when given
        #[serde(default)]
        sha256: String,
        /// make it a program (see `run:./name`)
        #[serde(default)]
        executable: bool,
    },
    /// `read:` -> the text. A path without `/` in front is in the plugin's own folder, which needs
    /// no permission.
    Read { path: String },
    /// `write:`
    Write { path: String, text: String },
    /// `write:` delete a file
    Remove { path: String },
    /// `read:` -> names, folders with a `/` at the end
    List { path: String },
    /// `run:` -> [`Output`]
    Run {
        program: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        stdin: String,
        /// seconds; 0 = 60
        #[serde(default)]
        timeout: u32,
    },
    /// `run:` in a tab of the Terminal section, where the user can type
    Terminal {
        program: String,
        #[serde(default)]
        args: Vec<String>,
    },
    /// `run:` and `service`: keep a program running, also after a restart of the machine
    Service {
        name: String,
        program: String,
        #[serde(default)]
        args: Vec<String>,
        /// `NAME=value`
        #[serde(default)]
        env: Vec<String>,
        /// it reads commands from its standard input: see `input`
        #[serde(default, skip_serializing_if = "is_false")]
        input: bool,
    },
    /// `service`: type a line into a program that was started with `input`
    Input { name: String, text: String },
    /// `service` -> the last lines a kept program printed
    Printed {
        name: String,
        #[serde(default)]
        lines: u16,
    },
    /// `service`: end it for good
    Unservice { name: String },
    /// `service` -> its process number, or null
    Running { name: String },
    /// `publish`: an address with HTTPS for a port on this machine -> its URL
    Publish {
        name: String,
        /// `music` (in the user's domain) or `music.example.org`
        host: String,
        port: u16,
    },
    /// `publish`
    Unpublish { name: String },
    /// `open`: let the internet reach a port a program of this plugin listens on, for what is not a
    /// website. -> the user's domain, or an empty text
    Open {
        name: String,
        port: u16,
        #[serde(default)]
        udp: bool,
    },
    /// `open`
    Close { name: String },
}

fn get() -> String {
    "GET".into()
}
