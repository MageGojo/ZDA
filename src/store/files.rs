// Modified by apizero for ZDA. See NOTICE.
//! Checked file opens and publication primitives shared by the stores.
#[cfg(zda_analyzer)]
use super::is_redirect;
use anyhow::Result;
#[cfg(any(feature = "dex", feature = "jvm"))]
use anyhow::{Context, ensure};
#[cfg(any(feature = "dex", feature = "jvm"))]
use sha2::{Digest, Sha256};
use std::{fs, io, path::Path};
#[cfg(zda_analyzer)]
use std::{
    fs::{File, Metadata, OpenOptions},
    io::ErrorKind,
    time::Duration,
};

pub(crate) const AUTHORITY: &str = ".zword-capsule-authority";

pub(crate) fn ensure_native_write_root(root: &Path) -> Result<()> {
    match fs::symlink_metadata(root.join(AUTHORITY)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(_) => anyhow::bail!("packed store is read-only"),
        Err(error) => Err(error.into()),
    }
}

/// Only an active, privately owned capsule draft may omit a sync.
pub(crate) fn may_skip_sync(path: &Path) -> bool {
    #[cfg(feature = "native")]
    {
        crate::capsule::omit_draft_sync(path)
    }
    #[cfg(not(feature = "native"))]
    {
        let _ = path;
        false
    }
}

#[cfg(zda_analyzer)]
pub(crate) fn open_checked(path: &Path, directory: bool) -> std::io::Result<File> {
    open_checked_with_write_sharing(path, directory, false)
}

#[cfg(zda_analyzer)]
pub(crate) fn open_checked_with_write_sharing(
    path: &Path,
    directory: bool,
    #[cfg_attr(not(windows), allow(unused_variables))] share_write: bool,
) -> std::io::Result<File> {
    let before = fs::symlink_metadata(path)?;
    if is_redirect(&before) || !expected_kind(&before, directory) {
        return Err(std::io::Error::other(
            "redirected or unexpected source entry",
        ));
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW and O_NONBLOCK prevent final-component redirects and FIFO blocking.
        // Their values differ by architecture (aarch64 Linux and Android) and
        // operating system (the BSDs), so they come from libc.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Darwin's open flags differ from Linux's.
        const O_NOFOLLOW: i32 = 0x0100;
        const O_NONBLOCK: i32 = 0x0004;
        options.custom_flags(O_NOFOLLOW | O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT and FILE_FLAG_BACKUP_SEMANTICS.
        options.custom_flags(0x00200000 | 0x02000000);
        // The store directory permits hard-link publication while its handle is
        // open. Both share modes omit FILE_SHARE_DELETE to pin the directory.
        const FILE_SHARE_READ: u32 = 0x1;
        const FILE_SHARE_WRITE: u32 = 0x2;
        options.share_mode(FILE_SHARE_READ | if share_write { FILE_SHARE_WRITE } else { 0 });
    }
    let file = options.open(path)?;
    let after = file.metadata()?;
    if is_redirect(&after) || !expected_kind(&after, directory) {
        return Err(std::io::Error::other(
            "source entry redirected or changed while opening",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.ino() != after.ino() || before.dev() != after.dev() {
            return Err(std::io::Error::other("source entry changed while opening"));
        }
    }
    Ok(file)
}

#[cfg(zda_analyzer)]
fn expected_kind(metadata: &Metadata, directory: bool) -> bool {
    if directory {
        metadata.is_dir()
    } else {
        metadata.is_file()
    }
}

#[cfg(zda_analyzer)]
pub(crate) const REPLACE_BUSY_ATTEMPTS: u32 = 40;

#[cfg(zda_analyzer)]
pub(crate) const REPLACE_BUSY_PAUSE: Duration = Duration::from_millis(25);

#[cfg(zda_analyzer)]
/// Replace a published file that another handle may hold for a moment.
///
/// On Windows a handle opened without delete sharing (a scanner, an export
/// verification) refuses a replacing rename with access denied or a sharing
/// violation. The replace is retried a bounded number of times. A destination
/// that verifies between attempts was repaired by another writer and is
/// adopted. A persistent refusal returns the last error unchanged.
pub(crate) fn replace_busy(
    mut replace: impl FnMut() -> io::Result<()>,
    mut intact: impl FnMut() -> bool,
    attempts: u32,
    pause: Duration,
) -> io::Result<()> {
    const ERROR_SHARING_VIOLATION: i32 = 32;
    let mut tried = 0;
    loop {
        match replace() {
            Err(error)
                if cfg!(windows)
                    && tried < attempts
                    && (error.kind() == ErrorKind::PermissionDenied
                        || error.raw_os_error() == Some(ERROR_SHARING_VIOLATION)) =>
            {
                if intact() {
                    return Ok(());
                }
                tried += 1;
                std::thread::sleep(pause);
            }
            result => return result,
        }
    }
}

#[cfg(any(feature = "dex", feature = "jvm"))]
pub(crate) fn checked_file(path: &Path, options: &OpenOptions) -> Result<File> {
    let metadata =
        fs::symlink_metadata(path).with_context(|| format!("checking {}", path.display()))?;
    ensure!(
        !is_redirect(&metadata) && metadata.is_file(),
        "bytecode store path is redirected or is not a file"
    );
    options
        .open(path)
        .with_context(|| format!("opening {}", path.display()))
}

#[cfg(any(feature = "dex", feature = "jvm"))]
pub(crate) fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
