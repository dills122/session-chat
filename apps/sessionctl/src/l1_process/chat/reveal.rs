//! Best-effort file selection for a waiting menu host. Never open a document.

use std::{
    path::Path,
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
};

pub(super) fn request(path: &Path) {
    let _ = spawn(path, launch);
}

fn launch(mut command: Command) {
    // Only contact a local desktop session bus. Never fall back to xdg-open,
    // which could launch a handler for the invitation.
    #[cfg(target_os = "linux")]
    if (std::env::var_os("WAYLAND_DISPLAY").is_none() && std::env::var_os("DISPLAY").is_none())
        || !std::env::var("DBUS_SESSION_BUS_ADDRESS")
            .is_ok_and(|bus| bus.starts_with("unix:") && !bus.contains(';'))
    {
        return;
    }
    let _ = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

pub(super) fn spawn(
    path: &Path,
    launch: impl FnOnce(Command) + Send + 'static,
) -> Option<std::thread::JoinHandle<()>> {
    // Never queue desktop work behind a slow file manager, including across
    // /new. One worker owns and reaps the child without holding up acceptance.
    static BUSY: AtomicBool = AtomicBool::new(false);
    if !path.is_absolute() || BUSY.swap(true, Ordering::Relaxed) {
        return None;
    }
    let path = path.to_owned();
    let worker = std::thread::Builder::new().spawn(move || {
        if path.symlink_metadata().is_ok_and(|entry| entry.is_file())
            && let Some(command) = selection(&path)
        {
            launch(command);
        }
        BUSY.store(false, Ordering::Relaxed);
    });
    if worker.is_err() {
        BUSY.store(false, Ordering::Relaxed);
    }
    worker.ok()
}

#[cfg(windows)]
fn selection(path: &Path) -> Option<Command> {
    use std::path::{Component, PathBuf, Prefix};
    let root = PathBuf::from(std::env::var_os("SystemRoot")?);
    if !root.is_absolute()
        || !matches!(root.components().next(), Some(Component::Prefix(p))
            if matches!(p.kind(), Prefix::Disk(_)))
    {
        return None;
    }
    let mut command = Command::new(root.join("explorer.exe"));
    command.arg("/select,").arg(path);
    Some(command)
}

#[cfg(target_os = "macos")]
fn selection(path: &Path) -> Option<Command> {
    let mut command = Command::new("/usr/bin/open");
    command.arg("-R").arg(path);
    Some(command)
}

#[cfg(target_os = "linux")]
fn selection(path: &Path) -> Option<Command> {
    Some(show_items(path))
}

#[cfg(any(target_os = "linux", test))]
fn show_items(path: &Path) -> Command {
    use std::fmt::Write as _;
    let mut item = String::from("array:string:file://");
    for &byte in path.as_os_str().as_encoded_bytes() {
        if byte.is_ascii_alphanumeric() || b"/-._~".contains(&byte) {
            item.push(char::from(byte));
        } else {
            write!(item, "%{byte:02X}").expect("writing to a String");
        }
    }
    let mut command = Command::new("/usr/bin/dbus-send");
    command.args([
        "--session",
        "--print-reply",
        "--reply-timeout=2000",
        "--dest=org.freedesktop.FileManager1",
        "/org/freedesktop/FileManager1",
        "org.freedesktop.FileManager1.ShowItems",
        &item,
        "string:",
    ]);
    command
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
fn selection(_: &Path) -> Option<Command> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_busy_or_missing_helper_never_queues_another_launch() {
        let dir = test_private_dir::PrivateDir::new().unwrap();
        let file = dir.path().join("invitation.v2");
        std::fs::write(&file, b"fixture").unwrap();
        assert!(spawn(Path::new("relative"), launch).is_none());
        for _ in 0..2 {
            let path = file.clone();
            spawn(&file, move |_| {
                assert!(spawn(&path, |_| {}).is_none());
                launch(Command::new(path.with_file_name("missing-helper")));
            })
            .unwrap()
            .join()
            .unwrap();
        }
        std::fs::remove_file(&file).unwrap();
        spawn(&file, |_| panic!("removed file"))
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    #[cfg(any(windows, target_os = "macos"))]
    fn selection_keeps_the_path_as_one_argument() {
        let path = std::env::temp_dir().join("Session Chat Invitations/invitation-123.v2");
        let command = selection(&path).unwrap();
        assert!(Path::new(command.get_program()).is_absolute());
        let action = if cfg!(windows) { "/select," } else { "-R" };
        assert!(
            command
                .get_args()
                .eq([std::ffi::OsStr::new(action), path.as_os_str()])
        );
    }

    #[test]
    fn show_items_sends_one_escaped_file_uri() {
        let command = show_items(Path::new("/tmp/a b,#%$é/invitation.v2"));
        assert_eq!(command.get_program(), "/usr/bin/dbus-send");
        let args: Vec<_> = command.get_args().collect();
        assert_eq!(args[5], "org.freedesktop.FileManager1.ShowItems");
        assert_eq!(
            args[6],
            "array:string:file:///tmp/a%20b%2C%23%25%24%C3%A9/invitation.v2"
        );
        assert_eq!(args[7], "string:");
    }
}
