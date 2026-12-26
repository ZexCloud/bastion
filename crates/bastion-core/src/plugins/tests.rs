use super::{host::*, live::*, native::Killer, perm::Url, *};
use bastion_plugin::proto::{Event, Ui, View};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

struct Temp(Home);
impl Temp {
    fn new(n: &str) -> Self {
        let d = std::env::temp_dir().join(format!("bastion-plugin-{n}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let h = Home { root: d };
        h.ensure().unwrap();
        Self(h)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0.root);
    }
}

fn desk(h: &Home, perms: &[&str]) -> Desk {
    let p = Installed {
        name: "t".into(),
        permissions: perms.iter().map(|s| s.to_string()).collect(),
        ..Default::default()
    };
    Desk::new(h, &p, &Manifest::default(), Theme::default(), None).unwrap()
}

fn ask(d: &Desk, c: Value) -> Result<Value, String> {
    let v: Value = serde_json::from_str(&d.answer(&c.to_string())).unwrap();
    match v["error"].as_str() {
        Some(e) => Err(e.into()),
        None => Ok(v["ok"].clone()),
    }
}

#[test]
fn the_manifest_is_found_in_any_file() {
    let f =
        |s: &str| manifest(&[b"\x7fELF BASTION-PLUGIN:x junk ", s.as_bytes(), b"\0\xff}"].concat());
    let m = f(r#"BASTION-PLUGIN:{"id":"a-b","api":1,"permissions":["run:ls -l"]}"#).unwrap();
    assert_eq!(
        (m.id.as_str(), m.name.as_str(), m.icon.as_str()),
        ("a-b", "a-b", "◇")
    );
    let e = |s| format!("{:#}", f(s).unwrap_err());
    assert!(e(r#"BASTION-PLUGIN:{"id":"../x","api":1}"#).contains("lowercase"));
    assert!(e(r#"BASTION-PLUGIN:{"id":"x","api":9}"#).contains("newer Bastion"));
    assert!(e(r#"BASTION-PLUGIN:{"id":"x","api":1,"permissions":["fly"]}"#).contains("unknown"));
    assert!(e(r#"BASTION-PLUGIN:{"id":"x",}"#).contains("mistake"));
    assert!(e("nothing").contains("not a plugin"));
}

#[test]
fn addresses_need_permission() {
    let ok = |p: &str, u: &str| {
        let (p, u) = (p.parse::<Perm>().unwrap(), u.parse::<Url>());
        u.is_ok_and(|u| p.allows_net(&u))
    };
    assert!(ok("net:a.org", "https://a.org/x?y"));
    assert!(ok("net:a.org", "http://A.org"));
    assert!(ok("net:*.a.org", "https://b.a.org"));
    assert!(ok("net:localhost:81", "http://localhost:81/"));
    assert!(ok("net:[::1]:81", "http://[::1]:81/"));
    assert!(ok("net:*", "http://192.0.2.1:9/"));
    for bad in [
        "https://a.org.evil.org",
        "https://evil.org/a.org",
        "https://a.org@evil.org",
        "https://evil.org#a.org",
        "https://evil.org\\@a.org",
        "https://a.org:8443",
        "file:///etc/passwd",
        "https://a.org\n",
        "https://xa.org",
    ] {
        assert!(!ok("net:a.org", bad), "{bad}");
    }
    assert!(!ok("net:*.a.org", "https://xa.org"));
    for bad in [
        "net:",
        "net:a b",
        "read:etc",
        "read:/a/../b",
        "run:",
        "service:x",
    ] {
        assert!(bad.parse::<Perm>().is_err(), "{bad}");
    }
}

#[test]
fn files_need_permission_and_links_do_not_help() {
    let t = Temp::new("files");
    let h = &t.0;
    let out = h.root.with_extension("out");
    let _ = std::fs::remove_dir_all(&out);
    std::fs::create_dir_all(out.join("in")).unwrap();
    std::fs::write(out.join("secret"), "s").unwrap();
    std::fs::write(out.join("in/open"), "o").unwrap();
    std::os::unix::fs::symlink(out.join("secret"), out.join("in/link")).unwrap();
    std::os::unix::fs::symlink(out.join("nowhere"), out.join("in/dangling")).unwrap();
    let s = |n: &str| out.join(n).display().to_string();
    let d = desk(h, &[&format!("read:{}", s("in"))]);
    let read = |p: &str| ask(&d, json!({"call": "read", "path": p}));
    let write = |d: &Desk, p: &str| ask(d, json!({"call": "write", "path": p, "text": "x"}));
    assert_eq!(read(&s("in/open")), Ok(json!("o")));
    assert!(read(&s("secret")).is_err());
    assert!(read(&s("in/link")).unwrap_err().contains("not allowed"));
    assert!(read(&s("in/../secret")).is_err());
    assert!(write(&d, &s("in/open")).is_err());
    let w = desk(h, &[&format!("write:{}", s("in")), "read:/"]);
    assert!(write(&w, &s("in/sub/new")).is_ok());
    assert!(write(&w, &s("in/dangling")).is_err());
    assert!(write(&w, &s("secret")).is_err());
    // even with everything allowed, not where the passwords are
    std::fs::write(h.config_file(), "x").unwrap();
    let e = ask(&w, json!({"call": "read", "path": h.config_file()}));
    assert!(e.unwrap_err().contains("off limits"));
    // its own folder
    assert!(write(&d, "a/b.txt").is_ok());
    assert_eq!(read("a/b.txt"), Ok(json!("x")));
    assert!(read("../store.json").is_err());
    assert_eq!(
        ask(&d, json!({"call": "list", "path": "."})),
        Ok(json!(["a/"]))
    );
    std::fs::remove_dir_all(out).unwrap();
}

#[test]
fn programs_need_permission() {
    let t = Temp::new("run");
    let d = desk(&t.0, &["run:echo hello", "run:cat", "run:sleep"]);
    let run = |p: &str, a: &[&str]| {
        ask(
            &d,
            json!({"call": "run", "program": p, "args": a, "stdin": "in", "timeout": 1}),
        )
    };
    assert_eq!(
        run("echo", &["hello", "you"]).unwrap()["stdout"],
        "hello you\n"
    );
    assert_eq!(run("cat", &[]).unwrap()["stdout"], "in");
    assert!(run("echo", &["bye"]).unwrap_err().contains("not allowed"));
    assert!(run("echo", &[]).is_err());
    assert!(run("sh", &["-c", "id"]).is_err());
    assert!(
        run("sleep", &["30"])
            .unwrap_err()
            .contains("did not finish")
    );
    // nobody is there to answer
    assert!(ask(&d, json!({"call": "confirm", "id": "x", "text": "?"})).is_err());
}

#[test]
fn values_are_kept() {
    let t = Temp::new("store");
    let d = desk(&t.0, &[]);
    let load = || ask(&d, json!({"call": "load", "key": "k"}));
    assert_eq!(load(), Ok(Value::Null));
    ask(&d, json!({"call": "save", "key": "k", "value": [1, "b"]})).unwrap();
    assert_eq!(load(), Ok(json!([1, "b"])));
    ask(&d, json!({"call": "save", "key": "k", "value": null})).unwrap();
    assert_eq!(load(), Ok(Value::Null));
    assert!(ask(&d, json!({"call": "fly"})).is_err());
    assert!(
        ask(
            &d,
            json!({"call": "publish", "name": "a", "host": "b", "port": 1})
        )
        .is_err()
    );
}

#[test]
fn a_program_is_kept_running_until_it_is_taken_away() {
    let t = Temp::new("service");
    let h = &t.0;
    std::fs::create_dir_all(folder(h, "t").join("data")).unwrap();
    let mut cfg = Config::default();
    cfg.plugins.list.push(Installed {
        name: "t".into(),
        enabled: true,
        ..Default::default()
    });
    cfg.save(h).unwrap();
    let spec = service::Spec {
        program: "sleep".into(),
        args: vec!["300".into()],
        env: vec![],
        input: false,
    };
    let all = std::collections::BTreeMap::from([("one", spec)]);
    std::fs::write(
        folder(h, "t").join("services.json"),
        serde_json::to_string(&all).unwrap(),
    )
    .unwrap();
    service::keep(h, &cfg);
    let p = service::running(h, "t", "one").unwrap();
    service::keep(h, &cfg);
    assert_eq!(service::running(h, "t", "one"), Some(p));
    service::unset(h, "t", "one").unwrap();
    assert_eq!(service::running(h, "t", "one"), None);
    assert!(!std::path::Path::new(&format!("/proc/{p}/cwd")).exists());
}

/// A plugin in WebAssembly's text form. It answers everything with `$out`.
fn wat(id: &str, handle: &str) -> Vec<u8> {
    let view = r#"{"title":"hi","blocks":[{"type":"text","lines":["there",[{"text":"x","bold":true}]]}],"keys":[["a","b"]]}"#;
    let esc = |s: &str| s.replace('"', "\\\"");
    let handle = handle.replace("LEN", &view.len().to_string());
    wat::parse_str(format!(
        r#"(module
          (import "bastion" "call" (func $call (param i32 i32) (result i64)))
          (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "{}")
          (data (i32.const 1024) "{}")
          (data (i32.const 2048) "{}")
          (func (export "bastion_alloc") (param i32) (result i32) (i32.const 4096))
          (func (export "bastion_handle") (param $p i32) (param $n i32) (result i64) {handle}))"#,
        esc(&format!(
            r#"BASTION-PLUGIN:{{"id":"{id}","name":"T","api":1}}"#
        )),
        esc(view),
        esc(r#"{"call":"save","key":"k","value":7}"#),
    ))
    .unwrap()
    .into_iter()
    .collect()
}

fn installed(h: &Home, bytes: &[u8]) -> Installed {
    let f = h.root.join("p.wasm");
    std::fs::write(&f, bytes).unwrap();
    let c = fetch(h, &f.display().to_string()).unwrap();
    let mut cfg = Config::default();
    assert!(c.must_ask(&cfg));
    install(h, &mut cfg, &c).unwrap();
    assert!(!c.must_ask(&cfg));
    cfg.plugins.list.remove(0)
}

#[test]
fn a_webassembly_plugin_shows_something_and_calls_back() {
    let t = Temp::new("wasm");
    let h = &t.0;
    let answer = "(i64.or (i64.shl (i64.const 1024) (i64.const 32)) (i64.const LEN))";
    let p = installed(
        h,
        &wat(
            "ok",
            &format!(
                "(drop (call $call (i32.const 2048) (i32.const 35))) (drop (call $close (i32.const 5))) {answer}"
            ),
        ),
    );
    let (mut g, m) = Guest::load(h, &p, Theme::default(), None, Killer::default()).unwrap();
    assert_eq!(m.name, "T");
    let v: View = g.handle(&Event::Start).unwrap().unwrap();
    assert_eq!((v.title.as_str(), v.keys.len()), ("hi", 1));
    let kept = std::fs::read_to_string(folder(h, "ok").join("store.json")).unwrap();
    assert_eq!(kept, r#"{"k":7}"#);
    // a changed file is not run
    std::fs::write(p.file(h), wat("ok", answer)).unwrap();
    assert!(p.bytes(h).unwrap_err().to_string().contains("was changed"));
}

#[test]
fn bad_webassembly_plugins_are_stopped() {
    let t = Temp::new("bad");
    let h = &t.0;
    for (id, body, why) in [
        ("loops", "(loop $l (br $l)) (i64.const 0)", "too long"),
        ("crashes", "(unreachable)", "crashed"),
        ("lies", "(i64.const -1)", "not where it says"),
    ] {
        let p = installed(h, &wat(id, body));
        let (mut g, _) = Guest::load(h, &p, Theme::default(), None, Killer::default()).unwrap();
        let e = format!("{:#}", g.handle(&Event::Start).unwrap_err());
        assert!(e.contains(why), "{id}: {e}");
    }
    let far = wat::parse_str(r#"(module (import "env" "open" (func)) (memory (export "memory") 1) (func (export "bastion_alloc")) (func (export "bastion_handle")))"#).unwrap();
    assert!(
        wasm::validate(&far)
            .unwrap_err()
            .to_string()
            .contains("env.open")
    );
}

/// A native plugin can be any program that speaks the language; here a shell in its place.
#[test]
fn a_native_plugin_answers_and_a_stuck_one_can_be_ended() {
    let t = Temp::new("native");
    let h = &t.0;
    std::fs::create_dir_all(folder(h, "n")).unwrap();
    let mut p = Installed {
        name: "n".into(),
        kind: Kind::Native,
        ..Default::default()
    };
    let script = r#"#!/bin/sh
# BASTION-PLUGIN:{"id":"n","api":1}
while read -r e; do
  case "$e" in
    *start*) echo 'just talking'; echo '{"ask":{"call":"save","key":"a","value":1}}'; read -r r; echo '{"done":null}';;
    *view*) echo '{"done":{"title":"native"}}';;
    *) sleep 300;;
  esac
done
"#;
    std::fs::write(p.file(h), script).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p.file(h), std::fs::Permissions::from_mode(0o700)).unwrap();
    p.sha256 = sha256_hex(&p.file(h)).unwrap();
    let mut l = Live::open(h, &p, Theme::default());
    let ui = Ui {
        width: 10,
        height: 5,
        ..Default::default()
    };
    let end = Instant::now() + Duration::from_secs(10);
    while l.view.is_none() && Instant::now() < end {
        l.poll(&ui);
        assert_eq!(l.failed, None);
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(l.view.as_ref().unwrap().title, "native");
    assert!(folder(h, "n").join("store.json").exists());
    assert!(tail(h, "n", 9)[0].contains("just talking"));
    l.send(Event::Key {
        key: "x".into(),
        ui,
    });
    std::thread::sleep(Duration::from_millis(200));
    assert!(l.busy().is_some());
    drop(l);
}

#[test]
fn a_new_one_is_a_folder_that_makes_sense() {
    let t = Temp::new("new");
    let d = t.0.root.join("my-app");
    scaffold(&d).unwrap();
    let s = std::fs::read(d.join("src/main.rs")).unwrap();
    // the macro adds the mark; here the text follows r#"
    let at = s.windows(4).position(|w| w == b"r#\"{").unwrap();
    let m = manifest(&[MARK.as_bytes(), &s[at + 3..]].concat()).unwrap();
    assert_eq!((m.id.as_str(), m.name.as_str()), ("my-app", "My app"));
    assert!(scaffold(&d).is_err());
}

#[test]
fn a_release_offers_the_sandboxed_one_first() {
    let a = |n: &[&str]| {
        json!(
            n.iter()
                .map(|n| json!({"name": n, "browser_download_url": format!("u/{n}")}))
                .collect::<Vec<_>>()
        )
    };
    let arch = std::env::consts::ARCH;
    let (nat, sum) = (format!("x-linux-{arch}"), format!("x-linux-{arch}.sha256"));
    let both = a(&["x.wasm", &nat, &sum, "SHA256SUMS"]);
    assert_eq!(pick(&both, false, "").unwrap().0, "x.wasm");
    assert_eq!(pick(&both, true, "").unwrap().0, nat);
    let two = a(&["x.wasm", "y.wasm"]);
    assert!(
        pick(&two, false, "")
            .unwrap_err()
            .to_string()
            .contains("several")
    );
    assert_eq!(pick(&two, false, "y").unwrap().0, "y.wasm");
    assert!(pick(&a(&["x.zip"]), false, "").is_err());
}

#[test]
fn commands_can_be_typed_into_a_kept_program() {
    let t = Temp::new("input");
    let h = &t.0;
    let run = |input| service::Spec {
        program: "sh".into(),
        args: vec![
            "-c".into(),
            "while read l; do echo \"got $l\"; done; echo end".into(),
        ],
        env: vec![],
        input,
    };
    // written down first, as `set` would also start the background process
    std::fs::create_dir_all(folder(h, "t").join("data")).unwrap();
    let write = |input| {
        let all = BTreeMap::from([("p".to_string(), run(input))]);
        let text = serde_json::to_string(&all).unwrap();
        std::fs::write(folder(h, "t").join("services.json"), text).unwrap();
        for (_, r) in service::restart(h, "t") {
            r.unwrap();
        }
    };
    write(true);
    let one = service::running(h, "t", "p").unwrap();
    service::input(h, "t", "p", "hello you").unwrap();
    assert!(service::input(h, "t", "p", "a\nb").is_err());
    let until = |want: &str| {
        for _ in 0..100 {
            if service::printed(h, "t", "p", 10).unwrap().join("|") == want {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("{:?}", service::printed(h, "t", "p", 10));
    };
    until("got hello you");
    // another one after a restart, and it listens too
    service::restart(h, "t");
    assert_ne!(service::running(h, "t", "p"), Some(one));
    service::input(h, "t", "p", "2").unwrap();
    until("got hello you|got 2");
    assert!(service::printed(h, "t", "../x", 1).is_err());
    service::stop_all(h, "t");
    assert!(service::input(h, "t", "p", "x").is_err());
    // without `input` there is nothing to read
    write(false);
    until("got hello you|got 2|end");
    service::stop_all(h, "t");
}

#[test]
fn a_port_is_opened_for_the_plugin_that_asked() {
    let t = Temp::new("open");
    let h = &t.0;
    let mut cfg = Config::default();
    cfg.router.auto = Some(false);
    cfg.plugins.list.push(Installed {
        name: "t".into(),
        enabled: true,
        ..Default::default()
    });
    cfg.save(h).unwrap();
    let open = |d: &Desk, port: u16| ask(d, json!({"call": "open", "name": "game", "port": port}));
    assert!(open(&desk(h, &[]), 5000).unwrap_err().contains("\"open\""));
    let d = desk(h, &["open"]);
    let wanted = || -> Vec<(u16, bool, String)> {
        let c = Config::load(h).unwrap();
        crate::router::wanted(h, &c)
            .into_iter()
            .map(|w| (w.port, w.udp, w.name))
            .collect()
    };
    assert_eq!(open(&d, 5000), Ok(json!("")));
    assert_eq!(wanted(), [(5000, false, "t".into())]);
    // another port under the same name takes its place
    open(&d, 5001).unwrap();
    assert_eq!(wanted(), [(5001, false, "t".into())]);
    switch(h, "t", false).unwrap();
    assert!(wanted().is_empty());
    switch(h, "t", true).unwrap();
    ask(&d, json!({"call": "close", "name": "game"})).unwrap();
    assert!(wanted().is_empty());
    open(&d, 5002).unwrap();
    let c = uninstall(h, "t", true).unwrap();
    assert!(c.plugins.open.is_empty());
}

#[test]
fn a_bucket_lists_plugins_and_only_the_listed_file_is_taken() {
    let t = Temp::new("bucket");
    let h = &t.0;
    let dir = h.root.join("shop");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("t.wasm");
    std::fs::write(&file, wat("t", "(i64.const 0)")).unwrap();
    let list = dir.join("bucket.json");
    let made = bucket::make(&list, "", std::slice::from_ref(&file)).unwrap();
    assert_eq!(made.len(), 1);
    // made again, it is not there twice
    bucket::make(&list, "", std::slice::from_ref(&file)).unwrap();
    let at = bucket::tidy(&dir.display().to_string()).unwrap();
    assert_eq!(at, list.display().to_string());
    let b = bucket::load(&at).unwrap();
    assert_eq!(b.plugins.len(), 1);
    let from = bucket::Offer {
        bucket: at.clone(),
        entry: b.plugins[0].clone(),
    }
    .source();
    let c = fetch(h, &from).unwrap();
    assert!(c.checked && c.source == from && c.manifest.id == "t");
    assert!(fetch(h, &format!("{at}:nope")).is_err());
    // the file was changed after it was listed
    std::fs::write(&file, wat("t", "(i64.const 1)")).unwrap();
    let e = format!("{:#}", fetch(h, &from).unwrap_err());
    assert!(e.contains("not the one listed"), "{e}");
}

#[test]
fn where_buckets_are() {
    let ok = |s: &str| bucket::tidy(s).ok();
    assert_eq!(ok("https://github.com/a/b.git").as_deref(), Some("a/b"));
    assert_eq!(ok(" a/b/ ").as_deref(), Some("a/b"));
    let u = "https://git.example.org/x/bucket.json";
    assert_eq!(ok(u).as_deref(), Some(u));
    for bad in [
        "a",
        "a/b/c",
        "http://x.org/b.json",
        "../b",
        "https://x.org/y",
    ] {
        assert_eq!(ok(bad), None, "{bad}");
    }
    assert_eq!(bucket::split("bastion:pulse"), Some(("bastion", "pulse")));
    assert_eq!(bucket::split("a/b:c-d"), Some(("a/b", "c-d")));
    assert_eq!(bucket::split(&format!("{u}:x")), Some((u, "x")));
    for no in ["https://x.org/y.wasm", "a/b", "/tmp/x", "https://x.org:80"] {
        assert_eq!(bucket::split(no), None, "{no}");
    }
}

#[test]
fn a_removed_plugin_does_not_come_back() {
    let t = Temp::new("gone");
    let h = &t.0;
    let mut cfg = Config::default();
    cfg.router.auto = Some(false);
    cfg.plugins.list.push(Installed {
        name: "t".into(),
        enabled: true,
        ..Default::default()
    });
    cfg.save(h).unwrap();
    std::fs::create_dir_all(folder(h, "t").join("data")).unwrap();
    // takes a moment to end, like a server that saves its world
    let slow = service::Spec {
        program: "sh".into(),
        args: vec![
            "-c".into(),
            "echo $$ >> pids; trap 'sleep 0.4; exit' TERM; while :; do sleep 0.05; done".into(),
        ],
        ..Default::default()
    };
    let all = serde_json::to_string(&BTreeMap::from([("p", slow)])).unwrap();
    std::fs::write(folder(h, "t").join("services.json"), all).unwrap();
    service::keep(h, &cfg);
    assert!(service::running(h, "t", "p").is_some());
    std::thread::sleep(Duration::from_millis(200));
    // the background process, which looks after it all the time
    let (h2, c2) = (h.clone(), cfg.clone());
    let end = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let e2 = end.clone();
    let keeper = std::thread::spawn(move || {
        while !e2.load(std::sync::atomic::Ordering::Relaxed) {
            service::keep(&h2, &c2);
            std::thread::sleep(Duration::from_millis(5));
        }
    });
    uninstall(h, "t", false).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    end.store(true, std::sync::atomic::Ordering::Relaxed);
    keeper.join().unwrap();
    let pids = std::fs::read_to_string(folder(h, "t").join("data/pids")).unwrap();
    let left: Vec<&str> = pids
        .lines()
        .filter(|p| Path::new("/proc").join(p).join("exe").exists())
        .collect();
    left.iter().for_each(|p| {
        let _ = Command::new("kill").args(["-9", p]).status();
    });
    assert_eq!((pids.lines().count(), left.len()), (1, 0));
}
