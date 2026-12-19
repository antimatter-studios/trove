//! Database-level operations: merge (KDBX-standard semantics), rekey, Argon2
//! retuning, db-info facts, and XML export.

#![allow(missing_docs)]

use tempfile::TempDir;
use trove_core::{Database, Error};

const PW: &str = "database-ops-pw";

#[test]
fn merge_combines_divergent_copies() {
    let dir = TempDir::new().unwrap();
    let base = dir.path().join("base.kdbx");
    let fork = dir.path().join("fork.kdbx");

    // A database with one entry, copied, then both sides diverge.
    let mut v = Database::create(&base, PW).unwrap();
    let id = v.add_entry("shared").unwrap();
    v.set_field(&id, "UserName", "orig").unwrap();
    v.save().unwrap();
    drop(v);
    std::fs::copy(&base, &fork).unwrap();

    let mut a = Database::open(&base, PW).unwrap();
    a.add_entry("only-in-base").unwrap();
    a.save().unwrap();

    let mut b = Database::open(&fork, PW).unwrap();
    b.add_entry("only-in-fork").unwrap();
    let id = b.find_by_title("shared").unwrap();
    // KDBX modification times have 1-second granularity; an edit in the same
    // second as creation is "diverged with equal mod time" — unresolvable by
    // design. Step past the boundary so the fork's edit is strictly later,
    // as any real-world divergence would be.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    b.set_field(&id, "UserName", "changed-in-fork").unwrap();
    b.save().unwrap();
    drop(b);

    // Merge fork → base: both new entries present, fork's later edit wins.
    let summary = a.merge_from(&fork, PW, None).expect("merge");
    assert!(summary.created >= 1, "{summary:?}");
    drop(a);

    let v = Database::open(&base, PW).unwrap();
    let mut paths: Vec<String> = v.list_entries().iter().map(|e| e.display_path()).collect();
    paths.sort();
    assert_eq!(paths, vec!["only-in-base", "only-in-fork", "shared"]);
    let id = v.find_by_title("shared").unwrap();
    assert_eq!(
        v.get_field(&id, "UserName").unwrap().as_deref(),
        Some("changed-in-fork"),
        "the fork's later modification must win"
    );
}

#[test]
fn merge_takes_an_attachment_rotated_in_the_source() {
    let dir = TempDir::new().unwrap();
    let base = dir.path().join("base.kdbx");
    let fork = dir.path().join("fork.kdbx");

    let mut v = Database::create(&base, PW).unwrap();
    let id = v.add_entry("server").unwrap();
    v.attach_binary(&id, "id_ed25519", b"old key").unwrap();
    v.save().unwrap();
    drop(v);
    std::fs::copy(&base, &fork).unwrap();

    // Each side adds a different attachment elsewhere, so the two files use
    // the same attachment IDs for different data.
    let mut a = Database::open(&base, PW).unwrap();
    let mine = a.add_entry("mine").unwrap();
    a.attach_binary(&mine, "note", b"base data").unwrap();
    a.save().unwrap();

    let mut b = Database::open(&fork, PW).unwrap();
    let theirs = b.add_entry("theirs").unwrap();
    b.attach_binary(&theirs, "note", b"fork data").unwrap();
    // Step past KDBX's 1-second time granularity, so the rotation is later.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    b.attach_binary(&id, "id_ed25519", b"new key").unwrap();
    b.save().unwrap();
    drop(b);

    let summary = a.merge_from(&fork, PW, None).expect("merge");
    assert!(summary.updated >= 1, "{summary:?}");
    drop(a);

    let v = Database::open(&base, PW).unwrap();
    let binary = |title: &str, name: &str| {
        let id = v.find_by_title(title).unwrap();
        v.read_binary(&id, name).unwrap()
    };
    assert_eq!(
        binary("server", "id_ed25519").as_deref(),
        Some(&b"new key"[..])
    );
    assert_eq!(binary("mine", "note").as_deref(), Some(&b"base data"[..]));
    assert_eq!(binary("theirs", "note").as_deref(), Some(&b"fork data"[..]));
}

#[test]
fn merge_source_credential_failures_are_clean() {
    let dir = TempDir::new().unwrap();
    let base = dir.path().join("base.kdbx");
    let fork = dir.path().join("fork.kdbx");
    Database::create(&fork, "other-pw").unwrap();
    let mut v = Database::create(&base, PW).unwrap();

    assert!(matches!(
        v.merge_from(&fork, "wrong", None),
        Err(Error::BadPassword)
    ));
    assert!(matches!(
        v.merge_from(std::path::Path::new("/no/such.kdbx"), PW, None),
        Err(Error::NotFound(_))
    ));
}

/// The UserName of every version of `title`, current first.
fn user_names(v: &Database, title: &str) -> Vec<String> {
    let id = v.find_by_title(title).unwrap();
    v.entry_revisions(&id)
        .unwrap()
        .into_iter()
        .map(|revision| {
            revision
                .fields
                .into_iter()
                .find(|field| field.name == "UserName")
                .map(|field| field.value)
                .unwrap_or_default()
        })
        .collect()
}

#[test]
fn merge_copy_takes_the_edit_saved_elsewhere_and_keeps_both_versions() {
    // iCloud keeps the phone's save as the file and the Mac's save, made
    // offline, as a conflict copy of it.
    let dir = TempDir::new().unwrap();
    let file = dir.path().join("vault.kdbx");
    let conflict = dir.path().join("conflict-copy.kdbx");

    let mut v = Database::create(&file, PW).unwrap();
    let id = v.add_entry("mail").unwrap();
    v.set_field(&id, "UserName", "before").unwrap();
    v.save().unwrap();
    drop(v);
    std::fs::copy(&file, &conflict).unwrap();

    let mut phone = Database::open(&file, PW).unwrap();
    let id = phone.find_by_title("mail").unwrap();
    phone.set_field(&id, "UserName", "phone").unwrap();
    phone.add_entry("added-on-phone").unwrap();
    phone.save().unwrap();

    // Past KDBX's one-second time granularity, so the Mac's edit is later.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let mut mac = Database::open(&conflict, PW).unwrap();
    let id = mac.find_by_title("mail").unwrap();
    mac.set_field(&id, "UserName", "mac").unwrap();
    mac.add_entry("added-on-mac").unwrap();
    mac.save().unwrap();
    drop(mac);

    let summary = phone
        .merge_copy(&conflict)
        .expect("merge the conflict copy");
    assert!(!summary.is_empty(), "{summary:?}");
    assert!(summary.created >= 1 && summary.updated >= 1, "{summary:?}");

    // Merged in memory only: the caller decides when to save.
    let on_disk = Database::open(&file, PW).unwrap();
    assert!(on_disk.find_by_title("added-on-mac").is_none());
    drop(on_disk);

    phone.save().unwrap();
    drop(phone);
    let v = Database::open(&file, PW).unwrap();
    assert!(v.find_by_title("added-on-phone").is_some());
    assert!(v.find_by_title("added-on-mac").is_some());
    let names = user_names(&v, "mail");
    assert_eq!(names.first().map(String::as_str), Some("mac"), "{names:?}");
    assert!(
        names.iter().any(|name| name == "phone"),
        "the phone's edit stays in history: {names:?}"
    );
    assert!(names.iter().any(|name| name == "before"), "{names:?}");
}

#[test]
fn merge_copy_refuses_what_is_not_this_database_and_changes_nothing() {
    let dir = TempDir::new().unwrap();
    let file = dir.path().join("vault.kdbx");
    let stranger = dir.path().join("stranger.kdbx");
    let other_password = dir.path().join("other-password.kdbx");

    let mut v = Database::create(&file, PW).unwrap();
    v.add_entry("mine").unwrap();
    v.save().unwrap();
    let mut s = Database::create(&stranger, PW).unwrap();
    s.add_entry("not-mine").unwrap();
    s.save().unwrap();
    Database::create(&other_password, "other-pw").unwrap();

    assert!(matches!(v.merge_copy(&stranger), Err(Error::Kdbx(_))));
    assert!(matches!(
        v.merge_copy(&other_password),
        Err(Error::BadPassword)
    ));
    assert!(matches!(
        v.merge_copy(&dir.path().join("gone.kdbx")),
        Err(Error::NotFound(_))
    ));
    let titles: Vec<String> = v.list_entries().iter().map(|e| e.display_path()).collect();
    assert_eq!(titles, vec!["mine"]);
}

#[test]
fn rekey_swaps_password_and_keyfile() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("rk.kdbx");
    let mut v = Database::create(&path, PW).unwrap();
    v.add_entry("keep-me").unwrap();

    let keyfile: Vec<u8> = (0u8..32).collect();
    v.rekey("new-password", Some(&keyfile)).expect("rekey");
    drop(v);

    // Old credentials fail; the new composite pair works and data survived.
    assert!(matches!(Database::open(&path, PW), Err(Error::BadPassword)));
    assert!(matches!(
        Database::open(&path, "new-password"),
        Err(Error::BadPassword)
    ));
    let v = Database::open_with_key(&path, "new-password", Some(&keyfile)).unwrap();
    assert!(v.find_by_title("keep-me").is_some());
}

#[test]
fn argon2_retune_persists_and_database_reopens() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("kdf.kdbx");
    let mut v = Database::create(&path, PW).unwrap();
    v.set_argon2_params(Some(128 * 1024), Some(3), Some(2))
        .expect("retune");
    drop(v);

    let v = Database::open(&path, PW).expect("reopen after retune");
    let info = v.db_info();
    assert!(
        info.kdf.contains("134217728"),
        "memory should reflect the retune: {}",
        info.kdf
    );
    assert!(info.kdf.contains("Argon2"), "{}", info.kdf);
}

#[test]
fn db_info_counts() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("info.kdbx");
    let mut v = Database::create(&path, PW).unwrap();
    v.add_entry("Work/SSH/alpha").unwrap();
    v.add_entry("Work/beta").unwrap();
    v.add_entry("gamma").unwrap();
    v.save().unwrap();

    let info = v.db_info();
    assert_eq!(info.entries, 3);
    assert_eq!(info.groups, 2, "Work + SSH (root excluded)");
    assert!(info.version.contains('4'), "{}", info.version);
    assert!(info.kdf.contains("Argon2"), "{}", info.kdf);
}
