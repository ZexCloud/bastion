//! Against real servers: `BASTION_TEST_REMOTES=list.toml cargo test --test remotes`. Without the list
//! there is nothing to do.

use bastion_core::{Home, remote::Remote};

#[derive(serde::Deserialize)]
struct List {
    remotes: Vec<Remote>,
}

#[test]
fn files_go_there_and_back() {
    let Ok(f) = std::env::var("BASTION_TEST_REMOTES") else {
        return;
    };
    let l: List = toml::from_str(&std::fs::read_to_string(f).unwrap()).unwrap();
    let results: Vec<_> = l
        .remotes
        .into_iter()
        .map(|r| (r.name.clone(), std::thread::spawn(move || one(r))))
        .collect();
    let mut bad = vec![];
    for (n, t) in results {
        match t.join() {
            Ok(Ok(m)) => println!("{n}: {m}"),
            Ok(Err(e)) => bad.push(format!("{n}: {e:#}")),
            Err(_) => bad.push(format!("{n}: panicked")),
        }
    }
    assert!(bad.is_empty(), "\n{}", bad.join("\n"));
}

fn one(mut r: Remote) -> anyhow::Result<String> {
    use anyhow::ensure;
    let d = std::env::temp_dir().join(format!("remote-{}-{}", r.name, std::process::id()));
    let h = Home { root: d.clone() };
    h.ensure()?;
    // a key that is known over there already
    if let Ok(k) = std::env::var("BASTION_TEST_SSH")
        && r.name == "sshd"
    {
        std::fs::create_dir_all(d.join("ssh"))?;
        for n in ["id_ed25519", "id_ed25519.pub"] {
            std::fs::copy(std::path::Path::new(&k).join(n), d.join("ssh").join(n))?;
        }
    }
    let said = r.connect(&h)?;
    // a second time everything is there already
    r.connect(&h)?;
    let mut big = vec![7u8; 20 << 20];
    for (i, b) in big.iter_mut().enumerate() {
        *b = (i * 31 % 251) as u8;
    }
    let f = d.join("big");
    std::fs::write(&f, &big)?;
    let name = |n: u32| format!("bastion-2026122{n}-030000.tar.age");
    for n in 1..=4 {
        r.send(&h, &f, &name(n), 3)?;
    }
    // sent again after a problem
    r.send(&h, &f, &name(4), 3)?;
    let l = r.list(&h)?;
    let names: Vec<_> = l.iter().map(|f| f.name.clone()).collect();
    ensure!(names == [name(4), name(3), name(2)], "{names:?}");
    ensure!(l[0].size == big.len() as u64);
    let back = d.join("back");
    r.get(&h, &name(3), &back)?;
    ensure!(std::fs::read(&back)? == big, "another file came back");
    ensure!(
        r.get(&h, &name(1), &d.join("no")).is_err(),
        "got a file that is not there"
    );
    let mut w = r.clone();
    if !w.secret.is_empty() {
        w.secret = "wrong".into();
        let e = w.list(&h).err();
        ensure!(e.is_some(), "a wrong password works");
        println!("{}: wrong password -> {:#}", r.name, e.unwrap());
    }
    std::fs::remove_dir_all(d)?;
    Ok(said)
}
