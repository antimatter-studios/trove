//! Databases the iPhone app opens in place: files that stay in iCloud Drive or
//! another file provider, which Trove reads and writes where they are.
//!
//! iOS grants access to a file picked in the Files picker for the running app
//! only. To come back after a relaunch or an update, Trove keeps a *security-scoped
//! bookmark* for each database: opaque bytes that resolve to the file's current
//! URL and renew the access. Paths alone do not survive: the app's own container
//! is `/private/var/mobile/Containers/Data/Application/<UUID>/…`, and the UUID can
//! change when the app is updated.
//!
//! Access covers the file, not its folder, so a save cannot write its temporary
//! file beside the database. [`install_replacer`] gives trove-core a replacer that
//! writes it in the folder iOS sets aside for replacing that file, and swaps it in
//! under a file coordinator, as a document-based iOS app does.
//!
//! When two devices save while out of touch, iCloud keeps one save as the file
//! and the other as a *conflict version* beside it. [`conflict_copies`] lists
//! those, Trove merges each into the database with its usual entry merge, and
//! [`resolve_conflicts`] tells iOS they are dealt with.
//!
//! Everything here is a no-op on other platforms, where paths last and the
//! default write-beside-and-rename works.

use std::path::{Path, PathBuf};

/// A bookmark resolved to the file's current path. `refreshed` holds new bookmark
/// bytes when iOS reported the stored ones stale; store them in place of the old.
#[derive(Debug)]
pub struct Resolved {
    pub path: PathBuf,
    pub refreshed: Option<Vec<u8>>,
}

/// The part of an app container path that changes between installs.
const CONTAINER_MARKER: &str = "/Containers/Data/Application/";

/// The part of `path` after its app container (`Documents/x.kdbx` for
/// `/…/Containers/Data/Application/<UUID>/Documents/x.kdbx`): the same in every
/// install, where the full path is not. `None` outside any app container.
pub fn container_relative(path: &Path) -> Option<&str> {
    let text = path.to_str()?;
    let start = text.find(CONTAINER_MARKER)? + CONTAINER_MARKER.len();
    let rest = &text[start..];
    Some(rest.find('/').map_or("", |slash| &rest[slash + 1..]))
}

/// A path saved inside an earlier install's container, moved into the current
/// one: `/…/Containers/Data/Application/<old>/Documents/x.kdbx` becomes
/// `<home>/Documents/x.kdbx`. `None` for a path outside any app container.
pub fn rebase_container_path(stored: &Path, home: &Path) -> Option<PathBuf> {
    container_relative(stored).map(|relative| home.join(relative))
}

#[cfg(target_os = "ios")]
mod imp {
    use super::Resolved;
    use std::cell::RefCell;
    use std::collections::HashSet;
    use std::path::{Path, PathBuf};
    use std::ptr::NonNull;
    use std::rc::Rc;
    use std::sync::Mutex;

    use block2::RcBlock;
    use objc2::rc::Retained;
    use objc2::runtime::Bool;
    use objc2_foundation::{
        NSData, NSError, NSFileCoordinator, NSFileCoordinatorReadingOptions,
        NSFileCoordinatorWritingOptions, NSFileManager, NSFileManagerItemReplacementOptions,
        NSFileVersion, NSSearchPathDirectory, NSSearchPathDomainMask, NSString,
        NSURLBookmarkCreationOptions, NSURLBookmarkResolutionOptions, NSURL,
    };

    /// Paths whose security-scoped access this process has started, so each is
    /// started once and stopped once.
    static ACCESSING: Mutex<Option<HashSet<PathBuf>>> = Mutex::new(None);

    fn url(path: &Path) -> Retained<NSURL> {
        NSURL::fileURLWithPath(&NSString::from_str(&path.to_string_lossy()))
    }

    fn path_of(url: &NSURL) -> Option<PathBuf> {
        url.path().map(|p| PathBuf::from(p.to_string()))
    }

    fn describe(error: &NSError) -> String {
        error.localizedDescription().to_string()
    }

    pub fn home() -> Option<PathBuf> {
        std::env::var_os("HOME").map(PathBuf::from)
    }

    pub fn begin_access(path: &Path) -> bool {
        let mut guard = ACCESSING.lock().unwrap_or_else(|e| e.into_inner());
        let active = guard.get_or_insert_with(HashSet::new);
        if active.contains(path) {
            return true;
        }
        // False for a file the app can reach anyway (its own container): fine.
        let started = unsafe { url(path).startAccessingSecurityScopedResource() };
        if started {
            active.insert(path.to_path_buf());
        }
        started
    }

    pub fn end_access(path: &Path) {
        let mut guard = ACCESSING.lock().unwrap_or_else(|e| e.into_inner());
        if guard.get_or_insert_with(HashSet::new).remove(path) {
            unsafe { url(path).stopAccessingSecurityScopedResource() };
        }
    }

    pub fn bookmark(path: &Path) -> Result<Vec<u8>, String> {
        url(path)
            .bookmarkDataWithOptions_includingResourceValuesForKeys_relativeToURL_error(
                NSURLBookmarkCreationOptions(0),
                None,
                None,
            )
            .map(|data| data.to_vec())
            .map_err(|e| format!("keeping access to {}: {}", path.display(), describe(&e)))
    }

    pub fn resolve(bookmark: &[u8]) -> Result<Resolved, String> {
        let data = NSData::with_bytes(bookmark);
        let mut stale = Bool::NO;
        let resolved = unsafe {
            NSURL::URLByResolvingBookmarkData_options_relativeToURL_bookmarkDataIsStale_error(
                &data,
                NSURLBookmarkResolutionOptions::WithoutUI,
                None,
                &mut stale,
            )
        }
        .map_err(|e| format!("finding the database again: {}", describe(&e)))?;
        let path = path_of(&resolved).ok_or("the bookmark has no file path")?;
        // Access must be live before a stale bookmark can be renewed.
        begin_access(&path);
        let refreshed = if stale.as_bool() {
            bookmark_url(&resolved).ok()
        } else {
            None
        };
        Ok(Resolved { path, refreshed })
    }

    fn bookmark_url(url: &NSURL) -> Result<Vec<u8>, String> {
        url.bookmarkDataWithOptions_includingResourceValuesForKeys_relativeToURL_error(
            NSURLBookmarkCreationOptions(0),
            None,
            None,
        )
        .map(|data| data.to_vec())
        .map_err(|e| describe(&e))
    }

    /// Bring an iCloud file down and wait for any other writer, before reading it.
    pub fn prepare_read(path: &Path) -> Result<(), String> {
        let coordinator = NSFileCoordinator::new();
        let mut error: Option<Retained<NSError>> = None;
        let block = RcBlock::new(|_: NonNull<NSURL>| {});
        coordinator.coordinateReadingItemAtURL_options_error_byAccessor(
            &url(path),
            NSFileCoordinatorReadingOptions(0),
            Some(&mut error),
            &block,
        );
        match error {
            Some(e) => Err(format!("reading {}: {}", path.display(), describe(&e))),
            None => Ok(()),
        }
    }

    /// Ask iOS to fetch an iCloud file that is not on the phone yet.
    pub fn start_download(path: &Path) {
        let manager = NSFileManager::defaultManager();
        let file = url(path);
        if manager.isUbiquitousItemAtURL(&file) {
            let _ = manager.startDownloadingUbiquitousItemAtURL_error(&file);
        }
    }

    fn unresolved_versions(path: &Path) -> Vec<Retained<NSFileVersion>> {
        NSFileVersion::unresolvedConflictVersionsOfItemAtURL(&url(path))
            .map(|versions| versions.to_vec())
            .unwrap_or_default()
    }

    /// The conflict copies iCloud set aside for `path`: one per other device
    /// whose edit lost the race to become the file. Each is a whole file Trove
    /// can open and merge. Copies not on the phone yet wait for a later look.
    pub fn conflict_copies(path: &Path) -> Vec<PathBuf> {
        unresolved_versions(path)
            .iter()
            .filter(|version| version.hasLocalContents())
            .filter_map(|version| path_of(&version.URL()))
            .collect()
    }

    /// Tell iOS the `merged` conflict copies of `path` are dealt with, and
    /// delete them. Copies that came in since are left for the next merge.
    pub fn resolve_conflicts(path: &Path, merged: &[PathBuf]) -> Result<(), String> {
        let coordinator = NSFileCoordinator::new();
        let mut error: Option<Retained<NSError>> = None;
        let (target, merged) = (path.to_path_buf(), merged.to_vec());
        let block = RcBlock::new(move |_: NonNull<NSURL>| {
            for version in unresolved_versions(&target) {
                if path_of(&version.URL()).is_some_and(|p| merged.contains(&p)) {
                    version.setResolved(true);
                    // Resolved is enough for iOS; removing frees the space.
                    let _ = version.removeAndReturnError();
                }
            }
        });
        coordinator.coordinateWritingItemAtURL_options_error_byAccessor(
            &url(path),
            NSFileCoordinatorWritingOptions(0),
            Some(&mut error),
            &block,
        );
        match error {
            Some(e) => Err(format!(
                "resolving conflicts on {}: {}",
                path.display(),
                describe(&e)
            )),
            None => Ok(()),
        }
    }

    pub struct CoordinatedReplacer;

    impl trove_core::FileReplacer for CoordinatedReplacer {
        fn temp_dir_for(&self, target: &Path) -> std::io::Result<PathBuf> {
            // The system's replacement folder for this file: on its volume and
            // writable by the app, even when the file's own folder is not.
            let near = if target.exists() {
                url(target)
            } else {
                url(target.parent().unwrap_or(target))
            };
            let manager = NSFileManager::defaultManager();
            match manager.URLForDirectory_inDomain_appropriateForURL_create_error(
                NSSearchPathDirectory::ItemReplacementDirectory,
                NSSearchPathDomainMask::UserDomainMask,
                Some(&near),
                true,
            ) {
                Ok(dir) => path_of(&dir).ok_or_else(|| other("replacement folder has no path")),
                // Fall back to the app's own temporary folder: `replace` copies
                // across volumes when it has to.
                Err(_) => Ok(std::env::temp_dir()),
            }
        }

        fn replace(&self, tmp: &Path, target: &Path) -> std::io::Result<()> {
            let coordinator = NSFileCoordinator::new();
            let mut error: Option<Retained<NSError>> = None;
            let outcome: Rc<RefCell<Option<std::io::Result<()>>>> = Rc::new(RefCell::new(None));
            let (tmp_owned, slot) = (tmp.to_path_buf(), outcome.clone());
            let block = RcBlock::new(move |new_url: NonNull<NSURL>| {
                let target_url = unsafe { new_url.as_ref() };
                *slot.borrow_mut() = Some(swap_in(&tmp_owned, target_url));
            });
            coordinator.coordinateWritingItemAtURL_options_error_byAccessor(
                &url(target),
                NSFileCoordinatorWritingOptions::ForReplacing,
                Some(&mut error),
                &block,
            );
            if let Some(e) = error {
                return Err(other(&describe(&e)));
            }
            let result = outcome
                .borrow_mut()
                .take()
                .unwrap_or_else(|| Err(other("the file coordinator did not run the write")));
            result
        }
    }

    /// Replace `target` with `tmp`: atomically through the file manager, or by
    /// moving it in when there is no file yet. If the file manager refuses, write
    /// the bytes over the file in place, so a save still lands.
    fn swap_in(tmp: &Path, target: &NSURL) -> std::io::Result<()> {
        let manager = NSFileManager::defaultManager();
        let new_file = url(tmp);
        let target_path = path_of(target).ok_or_else(|| other("target has no path"))?;
        if !target_path.exists() {
            return manager
                .moveItemAtURL_toURL_error(&new_file, target)
                .or_else(|_| copy_over(tmp, &target_path));
        }
        manager
            .replaceItemAtURL_withItemAtURL_backupItemName_options_resultingItemURL_error(
                target,
                &new_file,
                None,
                NSFileManagerItemReplacementOptions(0),
                None,
            )
            .or_else(|e| {
                eprintln!(
                    "trove: atomic replace of {} refused ({}); writing in place",
                    target_path.display(),
                    describe(&e)
                );
                copy_over(tmp, &target_path)
            })
    }

    fn copy_over(tmp: &Path, target: &Path) -> std::io::Result<()> {
        let bytes = std::fs::read(tmp)?;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(target)?;
        std::io::Write::write_all(&mut file, &bytes)?;
        file.sync_all()?;
        let _ = std::fs::remove_file(tmp);
        Ok(())
    }

    fn other(message: &str) -> std::io::Error {
        std::io::Error::other(message.to_string())
    }
}

#[cfg(not(target_os = "ios"))]
mod imp {
    use super::Resolved;
    use std::path::{Path, PathBuf};

    pub fn home() -> Option<PathBuf> {
        None
    }
    pub fn begin_access(_path: &Path) -> bool {
        true
    }
    pub fn end_access(_path: &Path) {}
    pub fn bookmark(_path: &Path) -> Result<Vec<u8>, String> {
        Err("bookmarks are only kept on iOS".to_string())
    }
    pub fn resolve(_bookmark: &[u8]) -> Result<Resolved, String> {
        Err("bookmarks are only kept on iOS".to_string())
    }
    pub fn prepare_read(_path: &Path) -> Result<(), String> {
        Ok(())
    }
    pub fn start_download(_path: &Path) {}
    pub fn conflict_copies(_path: &Path) -> Vec<PathBuf> {
        Vec::new()
    }
    pub fn resolve_conflicts(_path: &Path, _merged: &[PathBuf]) -> Result<(), String> {
        Ok(())
    }
}

pub use imp::{
    begin_access, bookmark, conflict_copies, end_access, prepare_read, resolve, resolve_conflicts,
    start_download,
};

/// The current install's container (its `HOME`) on iOS; `None` elsewhere.
pub fn container_home() -> Option<PathBuf> {
    imp::home()
}

/// Whether this platform keeps databases as bookmarks rather than paths.
pub const KEEPS_BOOKMARKS: bool = cfg!(target_os = "ios");

/// Install the coordinated replacer for every save (iOS only).
pub fn install_replacer() {
    #[cfg(target_os = "ios")]
    {
        let _ = trove_core::set_file_replacer(Box::new(imp::CoordinatedReplacer));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_in_an_earlier_install_moves_into_the_current_container() {
        let home = Path::new("/private/var/mobile/Containers/Data/Application/NEW-UUID");
        let stored = Path::new(
            "/private/var/mobile/Containers/Data/Application/OLD-UUID/Documents/Inbox/My Vault.kdbx",
        );
        assert_eq!(
            rebase_container_path(stored, home),
            Some(home.join("Documents/Inbox/My Vault.kdbx"))
        );
    }

    #[test]
    fn the_container_relative_part_is_the_same_in_every_install() {
        let before = Path::new(
            "/private/var/mobile/Containers/Data/Application/OLD-UUID/Documents/vault.kdbx",
        );
        let after =
            Path::new("/var/mobile/Containers/Data/Application/NEW-UUID/Documents/vault.kdbx");
        assert_eq!(container_relative(before), Some("Documents/vault.kdbx"));
        assert_eq!(container_relative(after), container_relative(before));
        assert_eq!(container_relative(Path::new("/home/me/vault.kdbx")), None);
    }

    #[test]
    fn a_path_outside_any_app_container_is_left_alone() {
        let home = Path::new("/private/var/mobile/Containers/Data/Application/NEW-UUID");
        let icloud = Path::new(
            "/private/var/mobile/Library/Mobile Documents/com~apple~CloudDocs/vault.kdbx",
        );
        assert_eq!(rebase_container_path(icloud, home), None);
        assert_eq!(
            rebase_container_path(Path::new("/home/me/vault.kdbx"), home),
            None
        );
    }

    #[test]
    fn other_platforms_keep_paths_and_need_no_access() {
        if KEEPS_BOOKMARKS {
            return;
        }
        let path = Path::new("/tmp/vault.kdbx");
        assert!(begin_access(path));
        assert!(bookmark(path).is_err());
        assert!(resolve(b"bytes").is_err());
        assert!(prepare_read(path).is_ok());
        assert!(conflict_copies(path).is_empty());
        assert!(resolve_conflicts(path, &[]).is_ok());
        assert_eq!(container_home(), None);
    }
}
