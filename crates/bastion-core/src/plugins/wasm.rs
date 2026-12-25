//! WebAssembly plugins, in the wasmi interpreter: pure Rust, small, and the same on every
//! processor. A plugin gets a limited amount of memory and of work per event, and nothing of the
//! outside world but [`Desk::answer`].
//!
//! It exports `memory`, `bastion_alloc(len) -> ptr` and `bastion_handle(ptr, len) -> u64`, and may
//! import `bastion.call(ptr, len) -> u64`. Texts are JSON; a returned one is `ptr << 32 | len`,
//! 0 = none.

use super::host::Desk;
use anyhow::{Context, Result, anyhow, bail};
use wasmi::{
    Caller, Config, Engine, ExternType, Func, Linker, Memory, Module, Store, StoreLimits,
    StoreLimitsBuilder, TrapCode, TypedFunc, Val,
};

/// Work per event; an ordinary machine does this in a few seconds.
const FUEL: u64 = 1_000_000_000;
const MEMORY: usize = 128 << 20;
const TEXT: usize = 16 << 20;

struct State {
    desk: Desk,
    limits: StoreLimits,
    memory: Option<Memory>,
    alloc: Option<TypedFunc<u32, u32>>,
}

pub struct Wasm {
    store: Store<State>,
    handle: TypedFunc<(u32, u32), u64>,
}

fn engine() -> Engine {
    let mut c = Config::default();
    c.consume_fuel(true);
    Engine::new(&c)
}

fn module(e: &Engine, bytes: &[u8]) -> Result<Module> {
    Module::new(e, bytes).map_err(|e| anyhow!("it is not valid WebAssembly: {e}"))
}

/// Could it work here?
pub fn validate(bytes: &[u8]) -> Result<()> {
    let e = engine();
    let m = module(&e, bytes)?;
    for n in ["memory", "bastion_alloc", "bastion_handle"] {
        if m.get_export(n).is_none() {
            bail!("it does not export \"{n}\", so Bastion cannot talk to it");
        }
    }
    for i in m.imports() {
        match (i.module(), i.name(), i.ty()) {
            ("bastion", "call", ExternType::Func(_)) => {}
            // languages bring these along; they get harmless answers
            ("wasi_snapshot_preview1", _, ExternType::Func(_)) => {}
            (m, n, _) => bail!("it needs \"{m}.{n}\", which Bastion does not have"),
        }
    }
    Ok(())
}

fn failed(e: wasmi::Error) -> anyhow::Error {
    if e.as_trap_code() == Some(TrapCode::OutOfFuel) {
        return anyhow!("it worked too long without an answer and was stopped");
    }
    match e.i32_exit_status() {
        Some(n) => anyhow!("it ended itself (code {n})"),
        None => anyhow!("it crashed: {e}"),
    }
}

fn get(c: &Caller<'_, State>, ptr: u32, len: u32) -> Option<Vec<u8>> {
    let all = c.data().memory?.data(c);
    let at = ptr as usize;
    (len as usize <= TEXT).then_some(())?;
    all.get(at..at.checked_add(len as usize)?)
        .map(<[u8]>::to_vec)
}

fn put(c: &mut Caller<'_, State>, ptr: u32, b: &[u8]) -> bool {
    c.data()
        .memory
        .is_some_and(|m| m.write(&mut *c, ptr as usize, b).is_ok())
}

impl Wasm {
    pub fn load(bytes: &[u8], desk: Desk) -> Result<Self> {
        validate(bytes)?;
        let engine = engine();
        let module = module(&engine, bytes)?;
        let mut store = Store::new(
            &engine,
            State {
                desk,
                limits: StoreLimitsBuilder::new().memory_size(MEMORY).build(),
                memory: None,
                alloc: None,
            },
        );
        store.limiter(|s| &mut s.limits);
        store.set_fuel(FUEL).map_err(failed)?;
        let mut linker = Linker::<State>::new(&engine);
        linker
            .func_wrap(
                "bastion",
                "call",
                |mut c: Caller<'_, State>, ptr: u32, len: u32| -> Result<u64, wasmi::Error> {
                    let Some(ask) = get(&c, ptr, len) else {
                        return Ok(0);
                    };
                    let answer = c.data().desk.answer(&String::from_utf8_lossy(&ask));
                    let Some(alloc) = c.data().alloc else {
                        return Ok(0);
                    };
                    let at = alloc.call(&mut c, answer.len() as u32)?;
                    if !put(&mut c, at, answer.as_bytes()) {
                        return Ok(0);
                    }
                    Ok((at as u64) << 32 | answer.len() as u64)
                },
            )
            .map_err(|e| anyhow!("{e}"))?;
        wasi(&mut linker, &mut store, &module)?;
        let i = linker
            .instantiate_and_start(&mut store, &module)
            .map_err(failed)?;
        let memory = i.get_memory(&store, "memory").context("no memory")?;
        let alloc = i
            .get_typed_func::<u32, u32>(&store, "bastion_alloc")
            .map_err(|e| anyhow!("bastion_alloc: {e}"))?;
        let handle = i
            .get_typed_func::<(u32, u32), u64>(&store, "bastion_handle")
            .map_err(|e| anyhow!("bastion_handle: {e}"))?;
        store.data_mut().memory = Some(memory);
        store.data_mut().alloc = Some(alloc);
        // some languages set themselves up here
        if let Ok(f) = i.get_typed_func::<(), ()>(&store, "_initialize") {
            f.call(&mut store, ()).map_err(failed)?;
        }
        Ok(Self { store, handle })
    }

    pub fn handle(&mut self, event: &str) -> Result<String> {
        self.store.set_fuel(FUEL).map_err(failed)?;
        let (memory, alloc) = match self.store.data() {
            State {
                memory: Some(m),
                alloc: Some(a),
                ..
            } => (*m, *a),
            _ => bail!("not loaded"),
        };
        let at = alloc
            .call(&mut self.store, event.len() as u32)
            .map_err(failed)?;
        memory
            .write(&mut self.store, at as usize, event.as_bytes())
            .map_err(|_| anyhow!("it has no room for an event"))?;
        let r = self
            .handle
            .call(&mut self.store, (at, event.len() as u32))
            .map_err(failed)?;
        if r == 0 {
            return Ok("null".into());
        }
        let (at, len) = ((r >> 32) as usize, r as u32 as usize);
        let text = memory
            .data(&self.store)
            .get(at..at.saturating_add(len))
            .filter(|t| t.len() <= TEXT)
            .context("its answer is not where it says")?;
        Ok(String::from_utf8_lossy(text).into_owned())
    }
}

/// Just enough of WASI for the runtimes of Go, C and others: a clock, random numbers and printing
/// into the plugin's log. No files, no arguments, no environment.
fn wasi(l: &mut Linker<State>, store: &mut Store<State>, m: &Module) -> Result<()> {
    const W: &str = "wasi_snapshot_preview1";
    const BADF: i32 = 8;
    const NOSYS: i32 = 52;
    const FAULT: i32 = 21;
    fn err(b: bool) -> i32 {
        if b { 0 } else { FAULT }
    }
    let r: Result<(), wasmi::errors::LinkerError> = (|| {
        l.func_wrap(
            W,
            "fd_write",
            |mut c: Caller<'_, State>, fd: u32, iov: u32, n: u32, out: u32| -> i32 {
                if fd != 1 && fd != 2 {
                    return BADF;
                }
                let mut text = vec![];
                for i in 0..n.min(1024) {
                    let Some(v) = get(&c, iov.wrapping_add(i * 8), 8) else {
                        return FAULT;
                    };
                    let word = |a: usize| u32::from_le_bytes([v[a], v[a + 1], v[a + 2], v[a + 3]]);
                    let Some(b) = get(&c, word(0), word(4)) else {
                        return FAULT;
                    };
                    text.extend(b);
                }
                c.data().desk.log(&String::from_utf8_lossy(&text));
                err(put(&mut c, out, &(text.len() as u32).to_le_bytes()))
            },
        )?;
        l.func_wrap(
            W,
            "clock_time_get",
            |mut c: Caller<'_, State>, _: u32, _: u64, out: u32| -> i32 {
                let t = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos() as u64);
                err(put(&mut c, out, &t.to_le_bytes()))
            },
        )?;
        l.func_wrap(
            W,
            "random_get",
            |mut c: Caller<'_, State>, at: u32, len: u32| -> i32 {
                use rand_core::RngCore;
                let mut b = vec![0; (len as usize).min(1 << 20)];
                rand_core::OsRng.fill_bytes(&mut b);
                err(b.len() == len as usize && put(&mut c, at, &b))
            },
        )?;
        for n in ["environ_sizes_get", "args_sizes_get"] {
            l.func_wrap(W, n, |mut c: Caller<'_, State>, a: u32, b: u32| -> i32 {
                err(put(&mut c, a, &[0; 4]) && put(&mut c, b, &[0; 4]))
            })?;
        }
        for n in ["environ_get", "args_get"] {
            l.func_wrap(W, n, |_: Caller<'_, State>, _: u32, _: u32| -> i32 { 0 })?;
        }
        l.func_wrap(
            W,
            "fd_prestat_get",
            |_: Caller<'_, State>, _: u32, _: u32| -> i32 { BADF },
        )?;
        l.func_wrap(W, "sched_yield", |_: Caller<'_, State>| -> i32 { 0 })?;
        l.func_wrap(
            W,
            "proc_exit",
            |_: Caller<'_, State>, n: i32| -> Result<(), wasmi::Error> {
                Err(wasmi::Error::i32_exit(n))
            },
        )?;
        Ok(())
    })();
    r.map_err(|e| anyhow!("{e}"))?;
    // everything else: "not supported"
    for i in m.imports().filter(|i| i.module() == W) {
        let ExternType::Func(t) = i.ty() else {
            continue;
        };
        if l.get(&*store, W, i.name()).is_some() {
            continue;
        }
        let f = Func::new(&mut *store, t.clone(), |_, _, out| {
            for o in out {
                *o = Val::I32(NOSYS);
            }
            Ok(())
        });
        l.define(W, i.name(), f).map_err(|e| anyhow!("{e}"))?;
    }
    Ok(())
}
