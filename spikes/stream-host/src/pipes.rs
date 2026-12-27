//! The three standard streams, accepted only as anonymous pipes.

use crate::{Result, quiet, require, run::Streams};
use std::{
    fs::File,
    io::{stderr, stdin, stdout},
};

/// Takes standard input as the peer, standard output as the only output and
/// standard error as the read-only control input.
pub fn standard() -> Result<Streams<File, File, File>> {
    let streams = Streams {
        peer: duplicate(&stdin())?,
        output: duplicate(&stdout())?,
        control: duplicate(&stderr())?,
    };
    for file in [&streams.peer, &streams.output, &streams.control] {
        require(is_anonymous_pipe(file)?)?;
    }
    Ok(streams)
}

#[cfg(unix)]
fn duplicate(stream: &impl std::os::fd::AsFd) -> Result<File> {
    quiet(stream.as_fd().try_clone_to_owned()).map(File::from)
}

/// A pipe that no path leads to. Linux reports one link for every anonymous
/// pipe, so there the name of the open descriptor decides.
#[cfg(unix)]
fn is_anonymous_pipe(file: &File) -> Result<bool> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let metadata = quiet(file.metadata())?;
    if !metadata.file_type().is_fifo() {
        return Ok(false);
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;
        let link = quiet(std::fs::read_link(format!(
            "/proc/self/fd/{}",
            file.as_raw_fd()
        )))?;
        Ok(link.to_str() == Some(&format!("pipe:[{}]", metadata.ino())))
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    Ok(metadata.nlink() == 0)
}

#[cfg(windows)]
fn duplicate(stream: &impl std::os::windows::io::AsHandle) -> Result<File> {
    quiet(stream.as_handle().try_clone_to_owned()).map(File::from)
}

/// Windows can say that this is a pipe but not whether it has a name.
#[cfg(windows)]
fn is_anonymous_pipe(file: &File) -> Result<bool> {
    Ok(quiet(winapi_util::file::typ(file))?.is_pipe())
}
