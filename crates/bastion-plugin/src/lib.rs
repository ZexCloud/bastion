//! Write plugins for [Bastion](https://github.com/ZexCloud/bastion): each one is a section of its
//! own in the dashboard.
//!
//! The same code becomes either kind of plugin:
//!
//! * `cargo build --release --target wasm32-unknown-unknown`: WebAssembly. Runs on every machine, in
//!   a sandbox: it can only do what its permissions say.
//! * `cargo build --release`: a native Rust program. Nothing holds it back, threads and any crate
//!   work, and it only runs on the kind of machine it was built for.
//!
//! ```no_run
//! use bastion_plugin::*;
//!
//! #[derive(Default)]
//! struct Hello {
//!     greeted: u32,
//! }
//!
//! impl Plugin for Hello {
//!     fn view(&mut self, _: &Ui) -> View {
//!         View::new("Hello")
//!             .with(Block::text(format!("greeted {} times", self.greeted)))
//!             .hint("g", "greet")
//!     }
//!     fn key(&mut self, key: &str, _: &Ui) {
//!         if key == "g" {
//!             self.greeted += 1;
//!             host::notify(true, "hello!");
//!         }
//!     }
//! }
//!
//! plugin!(Hello, r#"{ "id": "hello", "name": "Hello", "version": "0.1.0", "api": 1 }"#);
//! # // the macro makes `main` too
//! ```

#[cfg(feature = "ratatui")]
pub mod draw;
pub mod host;
pub mod proto;

pub use proto::{Block, Field, Kind, Line, Row, Span, Ui, View, bold, paint};
#[cfg(feature = "ratatui")]
pub use ratatui;
pub use serde_json::{Value, json};

/// A section of the dashboard. Only [`Plugin::view`] is needed.
///
/// After every event `view` is called and drawn. While the plugin works on something the dashboard
/// stays usable.
pub trait Plugin: Default {
    /// Once, when the section is opened for the first time (and in the background process).
    fn start(&mut self) {}
    /// What is on the screen now.
    fn view(&mut self, ui: &Ui) -> View;
    /// A key was pressed. Bastion keeps `q ? ! B M R T U`, Tab and the F keys for itself, and the
    /// arrow keys while there is a table.
    fn key(&mut self, key: &str, ui: &Ui) {
        let _ = (key, ui);
    }
    /// A form opened with [`host::ask`] was filled in.
    fn form(&mut self, id: &str, values: &Values) {
        let _ = (id, values);
    }
    /// A question asked with [`host::confirm`] was answered with yes.
    fn confirm(&mut self, id: &str) {
        let _ = id;
    }
    /// Every `refresh` seconds (see the manifest) while the section is on the screen.
    fn tick(&mut self) {}
    /// Every `background` seconds, also with the dashboard closed. It runs in another process than
    /// the screen: share things through [`host::save`] and [`host::load`].
    fn background(&mut self) {}
}

/// A form's answers.
pub struct Values(pub Value);

impl Values {
    pub fn get(&self, key: &str) -> &str {
        self.0.get(key).and_then(Value::as_str).unwrap_or("")
    }
    pub fn yes(&self, key: &str) -> bool {
        self.get(key) == "yes"
    }
}

#[doc(hidden)]
pub fn __handle<P: Plugin>(p: &mut P, event: &str) -> String {
    use proto::Event as E;
    let ui = match serde_json::from_str::<E>(event) {
        Ok(E::Start) => {
            // in WebAssembly the reason of a panic would be lost
            #[cfg(target_arch = "wasm32")]
            std::panic::set_hook(Box::new(|i| host::log(i.to_string())));
            p.start();
            return "null".into();
        }
        Ok(E::Background) => {
            p.background();
            return "null".into();
        }
        Ok(E::View { ui }) => ui,
        Ok(E::Key { key, ui }) => {
            p.key(&key, &ui);
            ui
        }
        Ok(E::Form { id, values, ui }) => {
            p.form(&id, &Values(values));
            ui
        }
        Ok(E::Confirm { id, ui }) => {
            p.confirm(&id);
            ui
        }
        Ok(E::Tick { ui }) => {
            p.tick();
            ui
        }
        // something a newer Bastion says
        Err(_) => return "null".into(),
    };
    serde_json::to_string(&p.view(&ui)).unwrap_or_else(|_| "null".into())
}

/// How the calls travel.
#[cfg(target_arch = "wasm32")]
#[doc(hidden)]
pub mod link {
    #[link(wasm_import_module = "bastion")]
    unsafe extern "C" {
        #[link_name = "call"]
        fn host_call(ptr: *const u8, len: usize) -> u64;
    }

    pub fn call(text: &str) -> Option<String> {
        // SAFETY: Bastion only reads these bytes, during the call.
        let packed = unsafe { host_call(text.as_ptr(), text.len()) };
        if packed == 0 {
            return None;
        }
        Some(take((packed >> 32) as *mut u8, packed as u32 as usize))
    }

    pub fn alloc(len: usize) -> *mut u8 {
        Box::leak(vec![0u8; len].into_boxed_slice()).as_mut_ptr()
    }

    pub fn take(ptr: *mut u8, len: usize) -> String {
        // SAFETY: made by `alloc` with this length, filled by Bastion and handed over.
        let b = unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)) };
        String::from_utf8_lossy(&b).into_owned()
    }
}

/// How the calls travel: a line of JSON each way.
#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub mod link {
    use std::io::{BufRead, Write};

    fn say(kind: &str, json: &str) -> std::io::Result<()> {
        let mut o = std::io::stdout().lock();
        writeln!(o, "{{\"{kind}\":{json}}}")?;
        o.flush()
    }

    fn hear() -> Option<String> {
        let mut s = String::new();
        match std::io::stdin().lock().read_line(&mut s) {
            Ok(n) if n > 0 => Some(s),
            _ => None,
        }
    }

    pub fn call(text: &str) -> Option<String> {
        // one question at a time, also from several threads
        static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        say("ask", text).ok()?;
        hear()
    }

    pub fn main<P: crate::Plugin>(manifest: &str) {
        use std::io::IsTerminal;
        if std::io::stdin().is_terminal() {
            println!(
                "This is a plugin for Bastion. Install it there: F7, then a, or `bastion plugin add FILE`.\n\n{manifest}"
            );
            return;
        }
        let mut p = P::default();
        while let Some(event) = hear() {
            if say("done", &crate::__handle(&mut p, &event)).is_err() {
                return;
            }
        }
    }
}

#[doc(hidden)]
pub const fn __marked<const N: usize>(text: &str) -> [u8; N] {
    let (mark, text) = (proto::MARK.as_bytes(), text.as_bytes());
    let mut out = [0; N];
    let mut i = 0;
    while i < N {
        out[i] = if i < mark.len() {
            mark[i]
        } else {
            text[i - mark.len()]
        };
        i += 1;
    }
    out
}

/// Make a program of a type that implements [`Plugin`]: `plugin!(MyType, "{ the manifest }")`.
/// The manifest may also be a file: `plugin!(MyType, include_str!("../plugin.json"))`.
#[macro_export]
macro_rules! plugin {
    ($t:ty, $manifest:expr) => {
        const __MANIFEST: &str = $manifest;
        #[used]
        static __MARKED: [u8; __MANIFEST.len() + $crate::proto::MARK.len()] =
            $crate::__marked(__MANIFEST);

        #[cfg(not(target_arch = "wasm32"))]
        fn main() {
            // keeps the linker from dropping it
            std::hint::black_box(&__MARKED);
            $crate::link::main::<$t>(__MANIFEST);
        }

        #[cfg(target_arch = "wasm32")]
        fn main() {}

        #[cfg(target_arch = "wasm32")]
        #[unsafe(no_mangle)]
        extern "C" fn bastion_alloc(len: usize) -> *mut u8 {
            std::hint::black_box(&__MARKED);
            $crate::link::alloc(len)
        }

        #[cfg(target_arch = "wasm32")]
        #[unsafe(no_mangle)]
        extern "C" fn bastion_handle(ptr: *mut u8, len: usize) -> u64 {
            use std::cell::RefCell;
            thread_local! {
                static PLUGIN: RefCell<$t> = RefCell::new(<$t>::default());
                // Bastion reads it after we return, so it stays until the next answer
                static ANSWER: RefCell<String> = const { RefCell::new(String::new()) };
            }
            let event = $crate::link::take(ptr, len);
            let text = PLUGIN.with_borrow_mut(|p| $crate::__handle(p, &event));
            ANSWER.with_borrow_mut(|a| {
                *a = text;
                (a.as_ptr() as u64) << 32 | a.len() as u64
            })
        }
    };
}
