//! Object-bound file I/O for user-picked paths. `paths::is_allowed` only
//! authorises a PATHNAME; between that check and the actual open an attacker
//! with write access to a directory on that path can swap a symlink in. The
//! helpers here never reopen an unchecked pathname: a picked write destination
//! keeps its directory open from the pick on (`WriteGrant`), and the write goes
//! to an exclusively created temp file inside it that is renamed into place
//! (rename replaces a symlink at the destination, it never follows it); a
//! picked file is opened once, refusing any symlink on the path that was
//! authorised (`read_picked_capped`), and judged on the open handle.
//!
//! Not covered, because the path stays the authorised one: a regular file put
//! in its place, a hard link, or a directory moved onto it.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use super::PickedPath;

/// Upper bound for reading a vault file back for a ciphertext copy export.
/// Vault files are bounded by the vault open limit; this is a defensive cap.
pub const MAX_VAULT_COPY_SIZE: u64 = 1024 * 1024 * 1024;

/// Splits a destination into its directory, resolved once, and the file name.
/// Temp creation and rename then use the same resolved directory, never the
/// original (re-resolvable) spelling; the name itself is never followed.
pub(super) fn split_dest(dest: &Path) -> std::io::Result<(PathBuf, &OsStr)> {
    let name = dest
        .file_name()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "no file name"))?;
    let parent = match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    Ok((parent.canonicalize()?, name))
}

fn temp_name(name: &OsStr) -> OsString {
    let mut tmp = OsString::from(".");
    tmp.push(name);
    tmp.push(format!(".{}.tmp", uuid::Uuid::new_v4().simple()));
    tmp
}

/// Writes `bytes` to `path` owner-only (0600 / owner-only DACL), atomically:
/// temp file (create_new, no-follow, owner-only BEFORE any data is written) in
/// the same directory, `sync_all`, then rename over the destination. The temp
/// file is removed on any error. An existing destination is replaced, and its
/// old mode/ACL is NOT inherited. Pure + Tauri-free (testable). The directory
/// is resolved here, so a destination the user picked earlier goes through
/// [`WriteGrant`] instead.
pub fn write_atomic_owner_only(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    write_atomic_with(Path::new(path), bytes, create_new_owner_only)
}

/// Atomic write of a small app file: 0600 on unix from creation on. On Windows
/// the file keeps the ACL inherited from its directory: an owner-only DACL
/// written by an elevated run would name the Administrators group as owner and
/// lock out a normal-privilege reader (the next run of the app, the browser).
pub fn write_atomic_inherited_acl(dest: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_atomic_with(dest, bytes, create_new_inherited_acl)
}

fn write_atomic_with(
    dest: &Path,
    bytes: &[u8],
    create_new: fn(&Path) -> std::io::Result<File>,
) -> std::io::Result<()> {
    let (dir, name) = split_dest(dest)?;
    let final_path = dir.join(name);
    let tmp_path = dir.join(temp_name(name));

    let result = (|| -> std::io::Result<()> {
        let mut f = create_new(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp_path, &final_path)?;
        #[cfg(unix)]
        {
            // Best effort: persist the rename itself.
            if let Ok(d) = File::open(&dir) {
                let _ = d.sync_all();
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    result
}

#[cfg(unix)]
type DirHandle = std::os::fd::OwnedFd;
#[cfg(not(unix))]
type DirHandle = File;

/// One write destination the user picked, bound to the directory as it was at
/// pick time: the directory is held open and the write happens inside it, so a
/// parent swapped for a symlink (or another directory) later cannot redirect
/// the write. A symlink at the file name is replaced, never followed.
pub struct WriteGrant {
    dir: PathBuf,
    name: OsString,
    /// `None` when the directory could not be held (see [`hold_dir`]); the
    /// write tries once more, then goes by path, after checking that `dir`
    /// still resolves to itself.
    #[cfg_attr(not(unix), allow(dead_code))]
    held: Option<DirHandle>,
    /// Whether `dir` resolved to itself at pick time. Some network filesystems
    /// on Windows have no such form; the check would refuse every save there.
    stable: bool,
}

impl WriteGrant {
    pub fn new(picked: &Path) -> std::io::Result<Self> {
        let (dir, name) = split_dest(picked)?;
        let stable = dir.canonicalize().is_ok_and(|d| d == dir);
        let held = hold_dir(&dir, stable)?;
        Ok(Self { name: name.to_os_string(), held, stable, dir })
    }

    pub fn same_dest(&self, other: &WriteGrant) -> bool {
        self.is_for(&other.dir, &other.name)
    }

    pub fn is_for(&self, dir: &Path, name: &OsStr) -> bool {
        self.dir == dir && self.name == name
    }

    pub fn path(&self) -> PathBuf {
        self.dir.join(&self.name)
    }

    /// Same result as [`write_atomic_owner_only`], inside the bound directory.
    pub fn write(&self, bytes: &[u8]) -> std::io::Result<()> {
        let again = match self.held {
            Some(_) => None,
            None => hold_dir(&self.dir, self.stable)?,
        };
        let _held = self.held.as_ref().or(again.as_ref());
        #[cfg(unix)]
        if let Some(dir) = _held {
            return write_atomic_at(dir, &self.name, bytes);
        }
        // On Windows the held handle keeps the directory from being renamed or
        // removed; an empty one can still be turned into a junction in place.
        if self.stable && self.dir.canonicalize()? != self.dir {
            return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "destination folder changed"));
        }
        write_atomic_with(&self.path(), bytes, create_new_owner_only)
    }
}

/// [`write_atomic_with`] relative to an open directory.
#[cfg(unix)]
fn write_atomic_at(dir: &DirHandle, name: &OsStr, bytes: &[u8]) -> std::io::Result<()> {
    use rustix::fs::{openat, renameat, unlinkat, AtFlags, Mode, OFlags};
    use rustix::io::retry_on_intr;

    let tmp = temp_name(name);
    let result = (|| -> std::io::Result<()> {
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut f = File::from(retry_on_intr(|| openat(dir, &tmp, flags, Mode::RUSR | Mode::WUSR))?);
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        retry_on_intr(|| renameat(dir, &tmp, dir, name))?;
        // Best effort: persist the rename itself. `dir` may be a search-only
        // handle that cannot be synced, hence the reopen.
        if let Ok(d) = openat(dir, ".", OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty()) {
            let _ = File::from(d).sync_all();
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = unlinkat(dir, &tmp, AtFlags::empty());
    }
    result
}

/// Opens the canonical directory `dir` so that it can be held. `Ok(None)` when
/// it cannot be opened for another reason than having been swapped, such as one
/// the user may write into but not read (a drop box): a legitimate pick must
/// not fail over that.
#[cfg(unix)]
fn hold_dir(dir: &Path, _stable: bool) -> std::io::Result<Option<DirHandle>> {
    use rustix::fs::OFlags;
    // O_PATH needs no read permission on the directory.
    #[cfg(target_os = "linux")]
    let flags = OFlags::PATH | OFlags::DIRECTORY;
    #[cfg(not(target_os = "linux"))]
    let flags = OFlags::RDONLY | OFlags::DIRECTORY;
    match open_nofollow(dir, flags) {
        Ok(fd) => Ok(Some(fd)),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR | libc::ENOENT)) => Err(e),
        Err(_) => Ok(None),
    }
}

/// Holds the canonical directory `dir` without `FILE_SHARE_DELETE`: while the
/// handle is open neither it nor a parent can be renamed or removed. Listing
/// access is what makes the share mode count; an attributes-only open takes no
/// part in sharing checks. `Ok(None)` when the open itself is refused, such as
/// while another process has the directory open for deletion.
#[cfg(windows)]
fn hold_dir(dir: &Path, stable: bool) -> std::io::Result<Option<DirHandle>> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_LIST_DIRECTORY, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    let opened = std::fs::OpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(dir);
    match opened {
        Ok(f) if stable && final_path(&f)? != dir => {
            Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "destination folder changed"))
        }
        Ok(f) => Ok(Some(f)),
        Err(_) => Ok(None),
    }
}

#[cfg(not(any(unix, windows)))]
fn hold_dir(_dir: &Path, _stable: bool) -> std::io::Result<Option<DirHandle>> {
    Ok(None)
}

/// Opens an already canonical path without following a symlink in ANY
/// component. A canonical path has none, so this fails only when one was put
/// there after the path was resolved.
///
/// Comparing the path of the opened handle instead would break legitimate
/// files: macOS `F_GETPATH` may name another hard link, and reports a firmlink
/// or a case-only rename differently from `canonicalize`.
#[cfg(target_os = "macos")]
fn open_nofollow(canonical: &Path, flags: rustix::fs::OFlags) -> std::io::Result<std::os::fd::OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    let flags = flags | OFlags::CLOEXEC | OFlags::from_bits_retain(libc::O_NOFOLLOW_ANY as _);
    Ok(rustix::io::retry_on_intr(|| rustix::fs::open(canonical, flags, Mode::empty()))?)
}

/// See the macOS version. Walks with `O_PATH`, which needs search permission
/// only (as resolving the path did) and, unlike `openat2`, is available on
/// every kernel and under every sandbox the app ships in.
#[cfg(target_os = "linux")]
fn open_nofollow(canonical: &Path, flags: rustix::fs::OFlags) -> std::io::Result<std::os::fd::OwnedFd> {
    use rustix::fs::{openat, Mode, OFlags};
    use rustix::io::retry_on_intr;
    use std::path::Component;

    let bad = || std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a canonical path");
    let dir_flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut parts = canonical.components().peekable();
    if parts.next() != Some(Component::RootDir) {
        return Err(bad());
    }
    let mut dir = rustix::fs::open("/", dir_flags, Mode::empty())?;
    let mut last = OsStr::new(".");
    while let Some(part) = parts.next() {
        let Component::Normal(name) = part else { return Err(bad()) };
        if parts.peek().is_none() {
            last = name;
        } else {
            dir = retry_on_intr(|| openat(&dir, name, dir_flags, Mode::empty()))?;
        }
    }
    Ok(retry_on_intr(|| openat(&dir, last, flags | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty()))?)
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn open_nofollow(canonical: &Path, flags: rustix::fs::OFlags) -> std::io::Result<std::os::fd::OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    Ok(rustix::fs::open(canonical, flags | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty())?)
}

/// Path of an open handle, in the exact form `canonicalize` returns (which is
/// this same call on a handle of its own).
#[cfg(windows)]
fn final_path(f: &File) -> std::io::Result<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;

    let mut buf = vec![0u16; 512];
    loop {
        // SAFETY: the handle is open for the duration of the call; `buf` is
        // writable for the length passed.
        let n = unsafe { GetFinalPathNameByHandleW(f.as_raw_handle(), buf.as_mut_ptr(), buf.len() as u32, 0) } as usize;
        if n == 0 {
            return Err(std::io::Error::last_os_error());
        }
        if n < buf.len() {
            return Ok(OsString::from_wide(&buf[..n]).into());
        }
        buf.resize(n + 1, 0);
    }
}

#[cfg(unix)]
fn create_new_inherited_acl(path: &Path) -> std::io::Result<File> {
    create_new_owner_only(path)
}

#[cfg(not(unix))]
fn create_new_inherited_acl(path: &Path) -> std::io::Result<File> {
    std::fs::OpenOptions::new().write(true).create_new(true).open(path)
}

#[cfg(unix)]
fn create_new_owner_only(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

#[cfg(windows)]
fn create_new_owner_only(path: &Path) -> std::io::Result<File> {
    // create_new never follows or reuses an existing name. The DACL is locked
    // down before any plaintext is written, so it is never under the
    // inherited/broad ACL.
    let f = std::fs::OpenOptions::new().write(true).create_new(true).open(path)?;
    if let Err(e) = restrict_to_owner(path) {
        drop(f);
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    Ok(f)
}

#[cfg(not(any(unix, windows)))]
fn create_new_owner_only(path: &Path) -> std::io::Result<File> {
    std::fs::OpenOptions::new().write(true).create_new(true).open(path)
}

/// Reads a regular file of at most `max` bytes, opening it ONCE: type and size
/// are judged on the open handle and the read itself is capped with
/// `take(max + 1)`, so a file swapped or grown after any earlier check cannot
/// cause an oversized read. `Ok(None)` = not a regular file or over the cap. On
/// Windows a directory cannot be opened at all and is an `Err` instead.
///
/// Follows symlinks: for the app's own files. A file the user picked goes
/// through [`read_picked_capped`].
pub fn read_regular_capped(path: &Path, max: u64) -> std::io::Result<Option<Vec<u8>>> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A FIFO/device would otherwise block in open() before we can look at it.
        opts.custom_flags(libc::O_NONBLOCK);
    }
    read_capped(opts.open(path)?, max)
}

/// [`read_regular_capped`] of exactly the path the allowlist authorised: a
/// symlink swapped in anywhere on it after the check is an error.
pub fn read_picked_capped(picked: &PickedPath, max: u64) -> std::io::Result<Option<Vec<u8>>> {
    read_capped(open_picked(picked)?, max)
}

#[cfg(unix)]
fn open_picked(picked: &PickedPath) -> std::io::Result<File> {
    use rustix::fs::OFlags;
    // NONBLOCK for the same reason as in `read_regular_capped`.
    Ok(File::from(open_nofollow(&picked.canonical, OFlags::RDONLY | OFlags::NONBLOCK)?))
}

/// Opens the spelling that was resolved, so for an unchanged file the path of
/// the handle is the very value `canonicalize` gave.
#[cfg(windows)]
fn open_picked(picked: &PickedPath) -> std::io::Result<File> {
    let f = File::open(&picked.raw)?;
    if final_path(&f)? != picked.canonical {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "file changed after it was picked"));
    }
    Ok(f)
}

#[cfg(not(any(unix, windows)))]
fn open_picked(picked: &PickedPath) -> std::io::Result<File> {
    File::open(&picked.canonical)
}

fn read_capped(f: File, max: u64) -> std::io::Result<Option<Vec<u8>>> {
    let md = f.metadata()?;
    if !md.is_file() || md.len() > max {
        return Ok(None);
    }
    let mut buf = Vec::with_capacity(md.len().min(max) as usize);
    f.take(max.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() as u64 > max {
        return Ok(None);
    }
    Ok(Some(buf))
}

/// Replaces the file's DACL with a protected (non-inherited) one granting
/// full access only to the Owner Rights SID (`OW`), i.e. the file's owner.
#[cfg(windows)]
pub fn restrict_to_owner(path: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    };

    let wide = |s: &std::ffi::OsStr| -> Vec<u16> { s.encode_wide().chain(std::iter::once(0)).collect() };
    let wpath = wide(path.as_os_str());
    let sddl = wide(std::ffi::OsStr::new("D:P(A;;FA;;;OW)"));

    let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
    // SAFETY: `sddl` is NUL-terminated; `sd` is freed with LocalFree below.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut())
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut present = 0;
    let mut defaulted = 0;
    let mut dacl: *mut ACL = std::ptr::null_mut();
    // SAFETY: `sd` is a valid self-relative descriptor returned above; `dacl`
    // points into it and stays valid until LocalFree.
    let got = unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) };
    let result = if got == 0 || present == 0 || dacl.is_null() {
        Err(std::io::Error::last_os_error())
    } else {
        // SAFETY: `wpath` is NUL-terminated; `dacl` is valid (see above).
        let rc = unsafe {
            SetNamedSecurityInfoW(
                wpath.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null(),
            )
        };
        if rc == 0 { Ok(()) } else { Err(std::io::Error::from_raw_os_error(rc as i32)) }
    };
    // SAFETY: `sd` was allocated by the SDDL conversion (LocalAlloc).
    unsafe { LocalFree(sd) };
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn write_owner_only_is_0600_even_over_existing_0644() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("export.json");
        std::fs::write(&p, b"{}").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_atomic_owner_only(p.to_str().unwrap(), b"{\"secret\":\"x\"}").unwrap();
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read(&p).unwrap(), b"{\"secret\":\"x\"}");
        let p2 = dir.path().join("new.json");
        write_atomic_owner_only(p2.to_str().unwrap(), b"{}").unwrap();
        assert_eq!(std::fs::metadata(&p2).unwrap().permissions().mode() & 0o777, 0o600);
        // No temp file is left behind.
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_at_destination_is_replaced_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim.txt");
        std::fs::write(&victim, b"keep").unwrap();
        let link = dir.path().join("export.json");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        write_atomic_owner_only(link.to_str().unwrap(), b"secret").unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep", "symlink target must be untouched");
        assert_eq!(std::fs::read(&link).unwrap(), b"secret");
        assert!(!std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
    }

    #[test]
    fn path_writer_replaces_the_file_and_leaves_no_temp() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f.json");
        std::fs::write(&p, b"old").unwrap();
        write_atomic_inherited_acl(&p, b"new").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"new");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn read_regular_capped_enforces_cap_and_type() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("f.bin");
        std::fs::write(&f, b"hello").unwrap();
        assert_eq!(read_regular_capped(&f, 5).unwrap().as_deref(), Some(&b"hello"[..]));
        assert!(read_regular_capped(&f, 4).unwrap().is_none());
        #[cfg(unix)]
        assert!(read_regular_capped(dir.path(), u64::MAX).unwrap().is_none());
    }

    fn picked(path: &Path) -> PickedPath {
        PickedPath { raw: path.to_path_buf(), canonical: path.canonicalize().unwrap() }
    }

    #[test]
    fn read_picked_enforces_cap_and_type() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("f.bin");
        std::fs::write(&f, b"hello").unwrap();
        assert_eq!(read_picked_capped(&picked(&f), 5).unwrap().as_deref(), Some(&b"hello"[..]));
        assert!(read_picked_capped(&picked(&f), 4).unwrap().is_none());
        #[cfg(unix)]
        {
            assert!(read_picked_capped(&picked(dir.path()), u64::MAX).unwrap().is_none());
            let fifo = dir.path().join("f.fifo");
            assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());
            assert!(read_picked_capped(&picked(&fifo), u64::MAX).unwrap().is_none(), "must not block");
        }
    }

    #[test]
    fn read_picked_accepts_a_file_replaced_by_a_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("f.csv");
        std::fs::write(&f, b"old").unwrap();
        let p = picked(&f);
        std::fs::write(dir.path().join("new"), b"new").unwrap();
        std::fs::rename(dir.path().join("new"), &f).unwrap();
        assert_eq!(read_picked_capped(&p, 10).unwrap().as_deref(), Some(&b"new"[..]));
    }

    #[cfg(unix)]
    #[test]
    fn read_picked_refuses_a_symlink_swapped_in_for_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("secret.txt");
        std::fs::write(&secret, b"secret").unwrap();
        let f = dir.path().join("f.csv");
        std::fs::write(&f, b"mine").unwrap();
        let p = picked(&f);
        std::fs::remove_file(&f).unwrap();
        std::os::unix::fs::symlink(&secret, &f).unwrap();
        assert!(read_picked_capped(&p, 100).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn read_picked_refuses_a_symlink_swapped_in_for_a_parent() {
        let dir = tempfile::tempdir().unwrap();
        for (sub, data) in [("a", "mine"), ("b", "secret")] {
            std::fs::create_dir(dir.path().join(sub)).unwrap();
            std::fs::write(dir.path().join(sub).join("f.csv"), data).unwrap();
        }
        let p = picked(&dir.path().join("a/f.csv"));
        std::fs::rename(dir.path().join("a"), dir.path().join("moved")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("b"), dir.path().join("a")).unwrap();
        assert!(read_picked_capped(&p, 100).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn read_picked_follows_a_symlink_the_user_picked() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("real")).unwrap();
        std::fs::write(dir.path().join("real/f.csv"), b"mine").unwrap();
        let link = dir.path().join("link.csv");
        std::os::unix::fs::symlink(dir.path().join("real/f.csv"), &link).unwrap();
        assert_eq!(read_picked_capped(&picked(&link), 10).unwrap().as_deref(), Some(&b"mine"[..]));
        let dir_link = dir.path().join("linked-dir");
        std::os::unix::fs::symlink(dir.path().join("real"), &dir_link).unwrap();
        assert_eq!(read_picked_capped(&picked(&dir_link.join("f.csv")), 10).unwrap().as_deref(), Some(&b"mine"[..]));
        std::fs::hard_link(dir.path().join("real/f.csv"), dir.path().join("hard.csv")).unwrap();
        assert_eq!(read_picked_capped(&picked(&dir.path().join("hard.csv")), 10).unwrap().as_deref(), Some(&b"mine"[..]));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn read_picked_survives_a_case_only_rename() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("Export.csv");
        std::fs::write(&f, b"mine").unwrap();
        // A case-sensitive volume has nothing to check here.
        if !dir.path().join("EXPORT.CSV").exists() {
            return;
        }
        let p = picked(&f);
        let other_case = picked(&dir.path().join("EXPORT.CSV"));
        std::fs::rename(&f, dir.path().join("export.csv")).unwrap();
        assert_eq!(read_picked_capped(&p, 10).unwrap().as_deref(), Some(&b"mine"[..]));
        assert_eq!(read_picked_capped(&other_case, 10).unwrap().as_deref(), Some(&b"mine"[..]));
    }

    #[cfg(unix)]
    #[test]
    fn write_grant_stays_in_the_picked_directory() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("picked")).unwrap();
        std::fs::create_dir(dir.path().join("elsewhere")).unwrap();
        let grant = WriteGrant::new(&dir.path().join("picked/out.json")).unwrap();
        assert!(grant.held.is_some());
        std::fs::rename(dir.path().join("picked"), dir.path().join("moved")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("elsewhere"), dir.path().join("picked")).unwrap();

        grant.write(b"secret").unwrap();
        assert_eq!(std::fs::read_dir(dir.path().join("elsewhere")).unwrap().count(), 0, "write was redirected");
        let written = dir.path().join("moved/out.json");
        assert_eq!(std::fs::read(&written).unwrap(), b"secret");
        assert_eq!(std::fs::metadata(&written).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read_dir(dir.path().join("moved")).unwrap().count(), 1, "no temp file left");
    }

    #[cfg(unix)]
    #[test]
    fn write_grant_replaces_the_destination_and_never_follows_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim.txt");
        std::fs::write(&victim, b"keep").unwrap();
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        WriteGrant::new(&link).unwrap().write(b"secret").unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep", "symlink target must be untouched");
        assert!(!std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink());

        let open = dir.path().join("open.json");
        std::fs::write(&open, b"old").unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o644)).unwrap();
        WriteGrant::new(&open).unwrap().write(b"new").unwrap();
        assert_eq!(std::fs::read(&open).unwrap(), b"new");
        assert_eq!(std::fs::metadata(&open).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn write_grant_works_in_a_directory_that_cannot_be_read() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let dropbox = dir.path().join("dropbox");
        std::fs::create_dir(&dropbox).unwrap();
        std::fs::set_permissions(&dropbox, std::fs::Permissions::from_mode(0o300)).unwrap();
        let result = WriteGrant::new(&dropbox.join("out.json")).and_then(|g| g.write(b"x"));
        std::fs::set_permissions(&dropbox, std::fs::Permissions::from_mode(0o700)).unwrap();
        result.unwrap();
        assert_eq!(std::fs::read(dropbox.join("out.json")).unwrap(), b"x");
    }

    #[cfg(unix)]
    #[test]
    fn an_unheld_grant_refuses_a_redirected_directory() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().canonicalize().unwrap();
        for d in ["picked", "elsewhere"] {
            std::fs::create_dir(dir.join(d)).unwrap();
        }
        let grant = WriteGrant { dir: dir.join("picked"), name: "out.json".into(), held: None, stable: true };
        std::fs::rename(dir.join("picked"), dir.join("moved")).unwrap();
        assert!(grant.write(b"x").is_err(), "the directory is gone");
        std::os::unix::fs::symlink(dir.join("elsewhere"), dir.join("picked")).unwrap();
        assert!(grant.write(b"x").is_err(), "the directory is a symlink now");
        assert_eq!(std::fs::read_dir(dir.join("elsewhere")).unwrap().count(), 0);
    }

    #[test]
    fn write_grant_creates_a_new_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("new.json");
        let grant = WriteGrant::new(&p).unwrap();
        assert_eq!(grant.path(), dir.path().canonicalize().unwrap().join("new.json"));
        grant.write(b"x").unwrap();
        drop(grant);
        assert_eq!(std::fs::read(&p).unwrap(), b"x");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
