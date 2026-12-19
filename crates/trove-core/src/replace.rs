//! How a save puts the newly written database file in place of the old one.
//!
//! By default a save writes the new file beside the database and renames it over
//! the old one: one atomic step, so a reader sees either the old file or the new.
//! That needs write access to the database's folder. An iPhone app that opens a
//! document in place (iCloud Drive, a file provider) holds access to the file
//! alone, so it installs its own [`FileReplacer`] once at startup with
//! [`set_file_replacer`]: there the temporary file goes where the system says,
//! and the system swaps it in.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Where a save writes the new file, and how that file replaces the database.
pub trait FileReplacer: Send + Sync {
    /// The folder for the temporary file that will replace `target`. It must be
    /// on the same volume as `target` when [`replace`](Self::replace) renames.
    fn temp_dir_for(&self, target: &Path) -> io::Result<PathBuf>;

    /// Put the file at `tmp` in place of `target`, atomically: a reader sees the
    /// old file or the new one, never a mix. `target` may not exist yet.
    fn replace(&self, tmp: &Path, target: &Path) -> io::Result<()>;
}

/// The default: the temporary file sits beside the database and is renamed
/// over it, which is atomic on POSIX.
struct BesideAndRename;

impl FileReplacer for BesideAndRename {
    fn temp_dir_for(&self, target: &Path) -> io::Result<PathBuf> {
        Ok(target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(".")))
    }

    fn replace(&self, tmp: &Path, target: &Path) -> io::Result<()> {
        std::fs::rename(tmp, target)
    }
}

static REPLACER: OnceLock<Box<dyn FileReplacer>> = OnceLock::new();

/// Install the replacer every save in this process uses. Call it once, before
/// the first save; a second call is refused and hands the replacer back.
pub fn set_file_replacer(replacer: Box<dyn FileReplacer>) -> Result<(), Box<dyn FileReplacer>> {
    REPLACER.set(replacer)
}

#[cfg(test)]
thread_local! {
    /// Tests run in parallel in one process, so a test swaps the replacer for
    /// its own thread only, never the process-wide one.
    static TEST_REPLACER: std::cell::RefCell<Option<std::sync::Arc<dyn FileReplacer>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn with_test_replacer<T>(
    replacer: std::sync::Arc<dyn FileReplacer>,
    run: impl FnOnce() -> T,
) -> T {
    TEST_REPLACER.with(|slot| *slot.borrow_mut() = Some(replacer));
    let out = run();
    TEST_REPLACER.with(|slot| *slot.borrow_mut() = None);
    out
}

/// The folder for the temporary file that replaces `target`.
pub(crate) fn temp_dir_for(target: &Path) -> io::Result<PathBuf> {
    #[cfg(test)]
    if let Some(r) = TEST_REPLACER.with(|slot| slot.borrow().clone()) {
        return r.temp_dir_for(target);
    }
    current().temp_dir_for(target)
}

/// Put `tmp` in place of `target` with the installed replacer.
pub(crate) fn replace(tmp: &Path, target: &Path) -> io::Result<()> {
    #[cfg(test)]
    if let Some(r) = TEST_REPLACER.with(|slot| slot.borrow().clone()) {
        return r.replace(tmp, target);
    }
    current().replace(tmp, target)
}

fn current() -> &'static dyn FileReplacer {
    match REPLACER.get() {
        Some(replacer) => replacer.as_ref(),
        None => &BesideAndRename,
    }
}
