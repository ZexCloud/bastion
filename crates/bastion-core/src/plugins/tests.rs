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
