//! Shared local files for the two distinct FastV1 operator handoffs.

use crate::{SessionCtlError, StageResult, stage};
use same_file::Handle;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};
use transport_iroh::MAX_FAST_OPERATOR_HANDOFF_BYTES;
use zeroize::Zeroizing;

/// Owns one atomically published Fast operator handoff and, before best-effort
/// removal, confirms that the pathname still identifies the published file.
/// A concurrent pathname swap after that comparison remains possible.
#[doc(hidden)]
pub struct FastAdapterAuthorityFileGuard {
    published: Option<GuardedAuthorityPath>,
    temporary: Option<GuardedAuthorityPath>,
}

struct GuardedAuthorityPath {
    path: PathBuf,
    identity: Handle,
}

impl FastAdapterAuthorityFileGuard {
    /// Publishes a new bounded handoff file without replacing an existing path.
    pub fn create(path: PathBuf, bytes: &[u8]) -> Result<Self, SessionCtlError> {
        Self::create_bounded(path, bytes, MAX_FAST_OPERATOR_HANDOFF_BYTES)
    }

    fn create_bounded(
        path: PathBuf,
        bytes: &[u8],
        maximum: usize,
    ) -> Result<Self, SessionCtlError> {
        if bytes.is_empty() || bytes.len() > maximum {
            return Err(stage("Fast adapter handoff bound"));
        }
        Self::create_with_identity(path, bytes, |file| {
            file.try_clone().and_then(Handle::from_file)
        })
    }

    // An import or a ProcessRoot takes ownership only after verified publication.
    pub(crate) fn persist(mut self) {
        self.published.take();
    }

    fn create_with_identity(
        path: PathBuf,
        bytes: &[u8],
        retain_published_identity: impl FnOnce(&File) -> std::io::Result<Handle>,
    ) -> Result<Self, SessionCtlError> {
        let temporary = validate_new_handoff_paths(&path)?;
        #[cfg(unix)]
        let file = {
            use std::os::unix::fs::OpenOptionsExt as _;
            let mut options = OpenOptions::new();
            options
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW);
            options
                .open(&temporary)
                .at_stage("Fast adapter handoff create")?
        };
        #[cfg(windows)]
        let file = session_native_fs::create_owner_only_file(&temporary)
            .at_stage("Fast adapter handoff create")?;
        let temporary_identity =
            Handle::from_file(file).at_stage("Fast adapter handoff identity")?;
        let mut guard = Self {
            published: None,
            temporary: Some(GuardedAuthorityPath {
                path: temporary.clone(),
                identity: temporary_identity,
            }),
        };
        let temporary_file = guard
            .temporary
            .as_mut()
            .expect("temporary authority exists while it is written")
            .identity
            .as_file_mut();
        temporary_file
            .write_all(bytes)
            .at_stage("Fast adapter handoff write")?;
        temporary_file
            .sync_all()
            .at_stage("Fast adapter handoff sync")?;
        let published_identity =
            retain_published_identity(temporary_file).at_stage("Fast adapter handoff identity")?;
        fs::hard_link(&temporary, &path).at_stage("Fast adapter handoff publish")?;
        let published_path_identity =
            Handle::from_path(&path).at_stage("Fast adapter handoff identity")?;
        if published_path_identity != published_identity {
            return Err(stage("Fast adapter handoff identity"));
        }
        guard.published = Some(GuardedAuthorityPath {
            path,
            identity: published_identity,
        });
        #[cfg(windows)]
        session_native_fs::verify_owner_only_file(temporary_file)
            .at_stage("Fast adapter handoff permissions")?;
        remove_guarded_path(&mut guard.temporary)?;
        Ok(guard)
    }

    /// Removes the owned paths when their retained identities still match.
    pub fn remove(&mut self) -> Result<(), SessionCtlError> {
        remove_guarded_path(&mut self.published)?;
        remove_guarded_path(&mut self.temporary)?;
        Ok(())
    }
}

impl Drop for FastAdapterAuthorityFileGuard {
    fn drop(&mut self) {
        let _ = remove_guarded_path(&mut self.published);
        let _ = remove_guarded_path(&mut self.temporary);
    }
}

pub(crate) fn publish_invitation(path: &Path, bytes: &[u8]) -> Result<(), SessionCtlError> {
    FastAdapterAuthorityFileGuard::create_bounded(
        path.to_owned(),
        bytes,
        session_protocol::MAX_WIRE_OBJECT_BYTES,
    )?
    .persist();
    Ok(())
}

// Explorer can stay open here after the private session tree disappears.
// A shared folder is never owned by ProcessRoot or swept on shutdown.
#[cfg(any(windows, test))]
pub(crate) fn with_chat_invitation<T>(
    temp: &Path,
    bytes: &[u8],
    receive: impl FnOnce(&Path) -> Result<T, SessionCtlError>,
) -> Result<T, SessionCtlError> {
    let folder = temp.join("Session Chat Invitations");
    validate_path(&folder)?;
    match fs::create_dir(&folder) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(stage("invitation folder")),
    }
    // As with the session root, cap-std holds this Windows directory
    // without delete sharing during publication and cleanup.
    #[cfg(windows)]
    let _directory = cap_std::fs::Dir::open_ambient_dir(&folder, cap_std::ambient_authority())
        .at_stage("invitation folder")?;
    let metadata = fs::symlink_metadata(&folder).at_stage("invitation folder")?;
    if !metadata.is_dir() {
        return Err(stage("invitation folder"));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        if metadata.file_attributes() & 0x400 != 0 {
            return Err(stage("invitation folder"));
        }
    }
    let id = u128::from_be_bytes(crate::random_nonzero()?);
    let path = folder.join(format!("invitation-{id:032x}.v2"));
    let mut guard = FastAdapterAuthorityFileGuard::create_bounded(
        path.clone(),
        bytes,
        session_protocol::MAX_WIRE_OBJECT_BYTES,
    )?;
    // Retaining a writer can block Explorer's copy operation. Keep a
    // read-only handle to the same verified file for cleanup instead.
    #[cfg(windows)]
    {
        let owned = guard
            .published
            .as_mut()
            .ok_or_else(|| stage("invitation identity"))?;
        let reader = session_native_fs::open_owner_only_regular_file(&path)
            .and_then(Handle::from_file)
            .at_stage("invitation identity")?;
        if reader != owned.identity {
            return Err(stage("invitation identity"));
        }
        owned.identity = reader;
    }
    let result = receive(&path);
    guard.remove()?;
    result
}

pub(crate) fn validate_new_handoff_path(path: &Path) -> Result<(), SessionCtlError> {
    validate_path(path)?;
    match fs::symlink_metadata(path) {
        Ok(_) => return Err(stage("Fast adapter handoff path")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(stage("Fast adapter handoff path")),
    }
    if path.parent().is_none_or(|parent| !parent.is_dir()) {
        return Err(stage("Fast adapter handoff path"));
    }
    Ok(())
}

pub(crate) fn validate_new_handoff_paths(path: &Path) -> Result<PathBuf, SessionCtlError> {
    validate_new_handoff_path(path)?;
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".partial");
    let temporary = PathBuf::from(temporary);
    if temporary == path {
        return Err(stage("Fast adapter handoff path"));
    }
    validate_new_handoff_path(&temporary)?;
    Ok(temporary)
}

fn remove_guarded_path(path: &mut Option<GuardedAuthorityPath>) -> Result<(), SessionCtlError> {
    let Some(owned) = path.as_ref() else {
        return Ok(());
    };
    let current = match Handle::from_path(&owned.path) {
        Ok(current) => current,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            *path = None;
            return Ok(());
        }
        Err(_) => return Err(stage("Fast adapter handoff identity")),
    };
    if current != owned.identity {
        *path = None;
        return Ok(());
    }
    drop(current);
    fs::remove_file(&owned.path).at_stage("Fast adapter handoff removal")?;
    *path = None;
    Ok(())
}

/// Only an explicit import accepts inherited Windows permissions.
pub(crate) fn read_download(
    path: &Path,
    maximum: usize,
) -> Result<Zeroizing<Vec<u8>>, SessionCtlError> {
    validate_path(path)?;
    read_secret(open_regular_file(path, maximum)?, maximum)
}

pub(crate) fn read_for_join(
    path: &Path,
    maximum: usize,
) -> Result<Zeroizing<Vec<u8>>, SessionCtlError> {
    validate_path(path)?;
    #[cfg(windows)]
    let file = session_native_fs::open_owner_only_regular_file(path)
        .at_stage("Fast adapter handoff read")?;
    #[cfg(unix)]
    let file = open_regular_file(path, maximum)?;
    read_secret(file, maximum)
}

fn validate_path(path: &Path) -> Result<(), SessionCtlError> {
    if !path.is_absolute() || path.as_os_str().len() > 4_096 {
        return Err(stage("Fast adapter handoff path"));
    }
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        let mut components = path.components();
        // Accept drive paths only. Do not open device names, UNC shares or alternate streams.
        if !matches!(components.next(), Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
            || components.any(|part| part.as_os_str().as_encoded_bytes().contains(&b':'))
        {
            return Err(stage("Fast adapter handoff path"));
        }
    }
    Ok(())
}

fn read_secret(file: File, maximum: usize) -> Result<Zeroizing<Vec<u8>>, SessionCtlError> {
    let len = file.metadata().at_stage("handoff metadata")?.len();
    if len == 0 || len > maximum as u64 {
        return Err(stage("handoff source bound"));
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(maximum + 1));
    file.take((maximum + 1) as u64)
        .read_to_end(&mut bytes)
        .at_stage("handoff source read")?;
    if bytes.len() as u64 != len {
        return Err(stage("handoff source changed"));
    }
    Ok(bytes)
}

pub(crate) fn open_regular_file(path: &Path, maximum: usize) -> Result<fs::File, SessionCtlError> {
    let before = fs::symlink_metadata(path).at_stage("network invitation metadata")?;
    if !before.file_type().is_file()
        || before.len() == 0
        || before.len() > u64::try_from(maximum).map_err(|_| stage("network invitation bound"))?
    {
        return Err(stage("network invitation file"));
    }

    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let file = options.open(path).at_stage("network invitation read")?;
    let after = file.metadata().at_stage("network invitation metadata")?;
    if !after.file_type().is_file()
        || after.len() != before.len()
        || after.len() == 0
        || after.len() > u64::try_from(maximum).map_err(|_| stage("network invitation bound"))?
    {
        return Err(stage("network invitation file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if before.dev() != after.dev() || before.ino() != after.ino() {
            return Err(stage("network invitation file"));
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        if before.file_attributes() & 0x400 != 0 || after.file_attributes() & 0x400 != 0 {
            return Err(stage("network invitation file"));
        }
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invitation_folder_survives_independent_hosts_and_cancel() {
        let temp = test_private_dir::PrivateDir::new().unwrap();
        let folder = temp.path().join("Session Chat Invitations");
        let copy = temp.path().join("download.v2");
        let first = with_chat_invitation(temp.path(), b"first", |a| {
            assert_eq!(a.parent(), Some(folder.as_path()));
            fs::copy(a, &copy).unwrap();
            let result: Result<(), _> = with_chat_invitation(temp.path(), b"second", |b| {
                assert_ne!(a, b);
                assert_eq!(fs::read(a).unwrap(), b"first");
                assert_eq!(fs::read(b).unwrap(), b"second");
                Err(stage("cancelled"))
            });
            assert_eq!(result, Err(stage("cancelled")));
            assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);
            assert!(a.is_file());
            Ok(a.to_owned())
        })
        .unwrap();
        assert!(!first.exists());
        assert_eq!(fs::read(copy).unwrap(), b"first");
        assert_eq!(fs::read_dir(folder).unwrap().count(), 0);
    }

    #[test]
    fn invitation_cleanup_preserves_a_replacement_and_other_files() {
        let temp = test_private_dir::PrivateDir::new().unwrap();
        let other = temp.path().join("other");
        let path = with_chat_invitation(temp.path(), b"first", |path| {
            fs::rename(path, &other).unwrap();
            fs::write(path, b"replacement").unwrap();
            Ok(path.to_owned())
        })
        .unwrap();
        assert_eq!(fs::read(path).unwrap(), b"replacement");
        assert_eq!(fs::read(other).unwrap(), b"first");
    }

    #[test]
    fn invitation_folder_must_be_a_directory() {
        let temp = test_private_dir::PrivateDir::new().unwrap();
        let path = temp.path().join("Session Chat Invitations");
        fs::write(&path, b"keep").unwrap();
        assert!(with_chat_invitation(temp.path(), b"bytes", |_| Ok(())).is_err());
        assert_eq!(fs::read(path).unwrap(), b"keep");
    }

    #[test]
    fn authority_identity_failure_happens_before_publication() {
        let directory = test_private_dir::PrivateDir::new().unwrap();
        let path = directory.path().join("authority.v2");
        let temporary = validate_new_handoff_paths(&path).expect("valid handoff paths");

        let result =
            FastAdapterAuthorityFileGuard::create_with_identity(path.clone(), b"authority", |_| {
                Err(std::io::Error::other("injected identity failure"))
            });

        assert!(result.is_err());
        assert!(fs::symlink_metadata(path).is_err());
        assert!(fs::symlink_metadata(temporary).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn reject_non_disk_paths_and_alternate_streams_before_open() {
        for value in [r"\\server\share\file", r"\\.\pipe\file", r"C:\file:stream"] {
            assert!(validate_path(Path::new(value)).is_err());
        }
    }
}
