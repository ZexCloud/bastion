use super::*;

fn r(kind: Kind, at: &str, folder: &str) -> Remote {
    Remote {
        name: "x".into(),
        kind,
        at: at.into(),
        folder: folder.into(),
        user: "u".into(),
        ..Default::default()
    }
}

#[test]
fn only_backups_are_backups() {
    assert!(is_archive("bastion-20261226-030000.tar"));
    assert!(is_archive("bastion-20261226-030000.tar.age"));
    for no in [
        "bastion-20261226-030000",
        "bastion-20261226-030000.tar.part",
        "bastion-2026122-0300000.tar",
        "holiday.tar",
        "bastion-20261226-030000.tar.age.age",
        "../bastion-20261226-030000.tar",
        "",
    ] {
        assert!(!is_archive(no), "{no}");
    }
}

#[test]
fn passwords_do_not_travel_in_the_open() {
    let ok = |k, at: &str| r(k, at, "b/f").validate().is_ok();
    assert!(ok(Kind::Webdav, "https://cloud.example.org/dav"));
    assert!(ok(Kind::Webdav, "http://192.168.1.5:8080/dav"));
    assert!(ok(Kind::Webdav, "http://nas.local/dav"));
    assert!(!ok(Kind::Webdav, "http://cloud.example.org/dav"));
    assert!(!ok(Kind::Webdav, "http://192.168.1.5@evil.org/"));
    assert!(!ok(Kind::Webdav, "cloud.example.org"));
    assert!(ok(Kind::Ftp, "ftp.example.org"));
    assert!(!ok(Kind::Ftp, "ftp://ftp.example.org"));
    assert!(ok(Kind::Ftp, "ftp://10.0.0.2"));
    assert!(ok(Kind::Ssh, "nas:2222"));
    assert!(ok(Kind::Ssh, "[2001:db8::1]:22"));
    for bad in ["-oProxyCommand=x", "a b", "", "h:0", "h:x", "a;b"] {
        assert!(!ok(Kind::Ssh, bad), "{bad}");
    }
    let mut c = r(Kind::S3, "https://s3.example.org", "bucket");
    c.any_cert = true;
    assert!(c.validate().is_err());
    c.any_cert = false;
    assert!(c.validate().is_ok());
    for f in ["../up", "a\"b", "a\nb"] {
        assert!(r(Kind::Ssh, "h", f).validate().is_err(), "{f}");
    }
}

#[test]
fn lists_of_several_servers_are_read() {
    let t = "sftp> ls -ln\n-rw-------    1 1000 1000     1234 Dec 26 03:00 bastion-20261226-030000.tar\n\
             drwxr-xr-x    2 0    0        4096 Dec 26 03:00 sub\n\
             12-26-26  03:00AM                 77 bastion-20261225-030000.tar.age\r\n\
             12-26-26  03:00AM       <DIR>          other\r\n";
    let v = long_list(t);
    assert_eq!(v.len(), 2);
    assert_eq!((v[0].size, v[1].size), (1234, 77));
    assert_eq!(v[1].name, "bastion-20261225-030000.tar.age");
}

#[test]
fn requests_are_signed_as_amazon_shows_it() {
    // "GET Object" of the documentation has a Range header; this is its bucket list instead
    let a = s3::Ask {
        method: "GET",
        host: "examplebucket.s3.amazonaws.com",
        path: "/",
        query: "max-keys=2&prefix=J",
        time: "20130524T000000Z",
        payload: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    };
    let s = s3::sign(
        &a,
        "us-east-1",
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    );
    assert!(
        s.ends_with("Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"),
        "{s}"
    );
}

#[test]
fn a_backup_is_closed_and_opened_again() {
    let d = std::env::temp_dir().join(format!("bastion-seal-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let name = "bastion-20261226-030000";
    let s = d.join("a").join(name);
    std::fs::create_dir_all(s.join("sub")).unwrap();
    std::fs::write(s.join("backup.json"), "{}").unwrap();
    let big: Vec<u8> = (0..300_000u32).flat_map(u32::to_le_bytes).collect();
    std::fs::write(s.join("sub/big"), &big).unwrap();
    let to = d.join("b");
    std::fs::create_dir_all(&to).unwrap();
    for (pw, file) in [
        ("", format!("{name}.tar")),
        ("geheim", format!("{name}.tar.age")),
    ] {
        let f = d.join(&file);
        seal(&s, &f, pw).unwrap();
        let at = unseal(&f, name, &to, pw).unwrap();
        assert_eq!(std::fs::read(at.join("sub/big")).unwrap(), big);
        std::fs::remove_dir_all(at).unwrap();
        if pw.is_empty() {
            continue;
        }
        // nothing readable in it
        let raw = std::fs::read(&f).unwrap();
        assert!(!raw.windows(11).any(|w| w == b"backup.json"));
        let e = |p: &str| format!("{:#}", unseal(&f, name, &to, p).unwrap_err());
        assert!(e("wrong").contains("another password"));
        assert!(e("").contains("encrypted"));
        // one changed byte, or a missing end
        let mut bad = raw.clone();
        let mid = bad.len() / 2;
        bad[mid] ^= 1;
        std::fs::write(&f, &bad).unwrap();
        assert!(e(pw).contains("damaged"), "{}", e(pw));
        std::fs::write(&f, &raw[..raw.len() - 5000]).unwrap();
        assert!(e(pw).contains("damaged"));
    }
    assert_eq!(
        std::fs::read_dir(&to).unwrap().count(),
        0,
        "nothing half done is left"
    );
    std::fs::remove_dir_all(d).unwrap();
    let p = new_password().unwrap();
    assert!(p.len() == 29 && p != new_password().unwrap());
}
