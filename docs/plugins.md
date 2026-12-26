# Writing plugins for Bastion

A plugin is one file that adds a section to the dashboard. It describes its screen, Bastion draws it in
the user's colours, passes on the keys, and does what the plugin asks for, if the user allowed it.

| | WebAssembly | native |
|---|---|---|
| language | any that builds WebAssembly | Rust, with the `bastion-plugin` crate |
| runs on | every machine | the kind of processor it was built for |
| can do | only what its permissions say | anything a program can |
| threads, sockets, any crate | no | yes |

Both speak the same language with Bastion, so with the Rust crate one source makes either.

## In Rust

```
bastion plugin new my-plugin
cd my-plugin
cargo build --release --target wasm32-unknown-unknown    # sandboxed
cargo build --release                                    # or native
bastion plugin add target/wasm32-unknown-unknown/release/my-plugin.wasm
```

After a change build again and press `u` on F7. `bastion plugin check FILE` shows the manifest and the
first screen without installing it; `l` on F7 shows the log, with panics in it.

```rust
use bastion_plugin::*;

#[derive(Default)]
struct App { count: u32 }

impl Plugin for App {
    fn view(&mut self, _ui: &Ui) -> View {
        View::new("Counter")
            .with(Block::text(format!("The count is {}", self.count)))
            .hint("a", "add one")
    }
    fn key(&mut self, key: &str, _ui: &Ui) {
        if key == "a" { self.count += 1 }
    }
}

plugin!(App, r#"{ "id": "counter", "name": "Counter", "version": "0.1.0", "api": 1 }"#);
```

`view` is called after every event. The other methods of `Plugin`: `start`, `form`, `confirm`, `tick`,
`background`. What can be asked of Bastion is in the module `host`.

**Drawing everything yourself** works with [ratatui], in both kinds: turn on the crate's feature
`ratatui` and return `draw::view(ui, |buffer, area| ...)`. `draw::Theme::now()` has the user's colours.

Examples: [services](https://github.com/ZexCloud/bastion-plugins/tree/main/plugins/services) (Bastion draws),
[pulse](https://github.com/ZexCloud/bastion-plugins/tree/main/plugins/pulse) (ratatui),
[pumpkin](https://github.com/ZexCloud/bastion-plugins/tree/main/plugins/pumpkin) (runs a server), [c-hello](../examples/plugins/c-hello/hello.c) (plain C).

[ratatui]: https://ratatui.rs

## The manifest

JSON that stands anywhere in the file, right after the text `BASTION-PLUGIN:`. So in any language it is
enough to have a string constant that starts with it (UTF-8, and used, so that the compiler keeps it).

| field | |
|---|---|
| `id` | lowercase letters, digits, `-` |
| `name`, `icon` | for the sidebar; the icon is one character |
| `version`, `author`, `about` | shown before installing |
| `api` | `2`; `1` for plugins that should run on Bastion 0.23 too |
| `permissions` | see below |
| `settings` | what the user can set with `e`: `{"key", "label", "hint", "kind", "choices", "default"}`; `kind` is `text`, `secret`, `choice` or `toggle` (`yes`/`no`) |
| `refresh` | seconds between `tick` events while the section is on the screen |
| `background` | seconds (at least 10) between `background` events, also with the dashboard closed |

## Permissions

| | |
|---|---|
| `net:api.example.org` | this host, on the usual ports; `net:localhost:8080` one port; `net:*.example.org` all names below; `net:*` everything |
| `read:/var/log` | this file or folder and what is in it |
| `write:/srv/music` | read, change and delete there |
| `run:systemctl status` | this program, when its arguments begin like that; `run:NAME` with any, `run:./NAME` one it downloaded, `run:*` everything |
| `service` | keep programs running (each also needs its `run:`) |
| `publish` | addresses for ports on this machine |
| `open` | ports the router lets through, for programs that are not websites |

A plugin always has its own folder (`cache/` in it is left out of backups), a store for values, messages, forms and questions. Ask for as little
as possible: the user sees the list, and an update that adds something asks again.

## In any other language

The module exports

- `memory`
- `bastion_alloc(len: i32) -> i32`: the address of `len` free bytes. Bastion writes there.
- `bastion_handle(ptr: i32, len: i32) -> i64`: an event. Returns the new screen.

and may import `call(ptr: i32, len: i32) -> i64` from the module `bastion`. All texts are JSON in UTF-8.
A returned text is `address << 32 | length`, 0 = nothing; it has to stay there until the next call.
After an answer to `call`, the bytes from `bastion_alloc` belong to the plugin.

Of WASI (`wasi_snapshot_preview1`) there are the clock, random numbers and printing, which goes to the
log; everything else says "not supported". An exported `_initialize` is called first (build a "reactor"
or library, not a command).

An event may use about a billion instructions and 128 MiB of memory; then the plugin is stopped.

### Events

`{"event": "start"}`, then `view`, `key`, `form`, `confirm`, `tick`, and `background` in the background
process. All but the first and last carry the room there is and what is chosen:

```json
{"event": "key", "key": "enter", "ui": {"width": 110, "height": 40, "table": "units", "row": "ssh"}}
{"event": "form", "id": "new", "values": {"name": "x", "on": "yes"}, "ui": {}}
{"event": "confirm", "id": "delete x", "ui": {}}
```

Keys are `a`, `A`, `space`, `enter`, `esc`, `up`, `pagedown`, `ctrl-x`... Bastion keeps `q ? ! B M R T U`,
Tab, Ctrl+R and the F keys, and the arrow keys while there is a table.

### Screens

```json
{
  "title": "a frame around everything; leave out for none",
  "blocks": [
    {"type": "text", "lines": ["plain", ["in ", {"text": "colour", "color": "good", "bold": true}]]},
    {"type": "bar", "label": "Disk", "value": 0.7, "note": "7/10 GB"},
    {"type": "chart", "title": "Load", "values": [1, 2, 3]},
    {"type": "table", "id": "t", "title": "Things", "head": ["Name", "State"], "empty": "none yet",
     "rows": [{"id": "x", "cells": ["x", [{"text": "on", "color": "good"}]]}]},
    {"type": "panel", "title": "Box", "blocks": []},
    {"type": "columns", "columns": [[], []]},
    {"type": "space"}
  ],
  "keys": [["a", "add"], ["d", "delete"]]
}
```

Colours: `text`, `strong`, `dim`, `border`, `accent`, `accent2`, `good`, `warn`, `bad` follow the theme;
`#ff8800` and `red` do not. Also `back`, `bold`, `italic`, `underline`. `"wrap": false` in a text cuts
long lines. Tables share the height that is left; what does not fit can be scrolled.

### Calls

`{"call": "read", "path": "/proc/loadavg"}` is answered with `{"ok": "..."}` or `{"error": "why"}`.

| call | with | gives |
|---|---|---|
| `info` | | version, hostname, `arch`, `root`, the user's `domain`, `now`, `data` (own folder), `theme` |
| `log` | `text` | |
| `setting` | `key` | its text |
| `load`, `save` | `key`, `value` | any JSON; `null` forgets it |
| `notify` | `text`, `good` | a message at the bottom |
| `problem` | `text` | listed under `!` until called with an empty text |
| `ask` | `id`, `title`, `fields` (like settings) | later the event `form` |
| `confirm` | `id`, `text` | later the event `confirm`, if the answer is yes |
| `http` | `url`, `method`, `headers` (pairs), `body` | `status`, `headers`, `body`; redirects are not followed |
| `download` | `url`, `to`, `sha256`, `executable` | a file in the own folder |
| `read`, `list` | `path` | the text; the names, folders with `/` |
| `write`, `remove` | `path`, `text` | |
| `run` | `program`, `args`, `stdin`, `timeout` | `code`, `stdout`, `stderr` |
| `terminal` | `program`, `args` | runs it in the Terminal section, where the user can type |
| `service` | `name`, `program`, `args`, `env`, `input` | keeps it running, also after a reboot; `"input": true` if it reads commands |
| `input` | `name`, `text` | types a line into such a program |
| `printed` | `name`, `lines` | the last lines a kept program printed |
| `unservice`, `running` | `name` | |
| `publish` | `name`, `host`, `port` | the URL; `host` without a dot is put in the user's domain |
| `unpublish` | `name` | |
| `open` | `name`, `port`, `udp` | the router lets this port through to the plugin's program; gives the user's domain or an empty text |
| `close` | `name` | |

Paths without `/` in front are in the plugin's own folder. There is no shell: arguments are passed as
they are.

### Without WebAssembly

A native plugin is started once and speaks over its standard input and output, one line of JSON each. It
gets an event, may write `{"ask": {"call": ...}}` and read the answer, any number of times, and ends with
`{"done": screen-or-null}`. Other lines it prints go to the log. The Rust crate does all of this.

## Giving it to others

**In a bucket**, one repository for all your plugins. It needs a `bucket.json`, which Bastion writes:

```
bastion plugin bucket make --url https://github.com/you/plugins/releases/download/files/ \
    one.wasm two-linux-x86_64 two-linux-aarch64
```

Upload the files where the address says and commit `bucket.json`. Run it again for new versions: it replaces
the plugins you name and keeps the others. Others add your bucket once (F7, `n`, `b`: `you/plugins`) and then
see everything in it, with updates. To have a plugin in Bastion's own list, open a pull request at
[ZexCloud/bastion-plugins](https://github.com/ZexCloud/bastion-plugins).

**In a repository of its own:**

Publish a GitHub release with the `.wasm` file, or for native ones files with `linux` and `x86_64` or
`aarch64` in their names (bare or as `.tar.gz`), and a `SHA256SUMS`, which Bastion checks. Then
`owner/name` is all others need. With several plugins in one release: `owner/name/part-of-the-file-name`;
`#native` at the end prefers the native one.
