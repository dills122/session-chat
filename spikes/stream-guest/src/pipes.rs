//! The three inherited pipes. Peer frames and private control never share a
//! reader, and nothing here creates, names or opens a file.

use crate::{Refused, Result, clock::Clock};
use std::{
    fs::File,
    io::{self, Read, Write},
    sync::mpsc::{Receiver, RecvTimeoutError, TryRecvError, sync_channel},
    thread,
    time::Duration,
};
use zeroize::Zeroizing;

const CHUNK: usize = 4_096;
const TICK: Duration = Duration::from_millis(20);

pub struct Inherited {
    pub peer: File,
    pub output: File,
    pub control: File,
}

impl Inherited {
    pub fn take() -> Result<Self> {
        let inherited = Self {
            peer: duplicate(&io::stdin())?,
            output: duplicate(&io::stdout())?,
            control: duplicate(&io::stderr())?,
        };
        for stream in [&inherited.peer, &inherited.output, &inherited.control] {
            if !is_private_pipe(stream) {
                return Err(Refused);
            }
        }
        Ok(inherited)
    }
}

#[cfg(unix)]
fn duplicate(stream: &impl std::os::fd::AsFd) -> Result<File> {
    let owned = stream.as_fd().try_clone_to_owned().map_err(|_| Refused)?;
    Ok(File::from(owned))
}

#[cfg(windows)]
fn duplicate(stream: &impl std::os::windows::io::AsHandle) -> Result<File> {
    let owned = stream
        .as_handle()
        .try_clone_to_owned()
        .map_err(|_| Refused)?;
    Ok(File::from(owned))
}

/// Refuses terminals, regular files, sockets and FIFOs that have a name.
#[cfg(unix)]
fn is_private_pipe(stream: &File) -> bool {
    use std::os::unix::fs::FileTypeExt;
    stream
        .metadata()
        .is_ok_and(|data| data.file_type().is_fifo() && is_unnamed(stream, &data))
}

#[cfg(target_os = "linux")]
fn is_unnamed(stream: &File, _: &std::fs::Metadata) -> bool {
    use std::os::fd::AsRawFd;
    std::fs::read_link(format!("/proc/self/fd/{}", stream.as_raw_fd()))
        .is_ok_and(|target| target.as_os_str().as_encoded_bytes().starts_with(b"pipe:["))
}

#[cfg(all(unix, not(target_os = "linux")))]
fn is_unnamed(_: &File, data: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    data.nlink() == 0
}

/// Windows cannot tell an anonymous pipe from a named one here.
#[cfg(windows)]
fn is_private_pipe(stream: &File) -> bool {
    winapi_util::file::typ(stream).is_ok_and(|kind| kind.is_pipe())
}

enum Event {
    Data(Zeroizing<Vec<u8>>),
    End,
    /// The pipe reported an error, which is a real refusal.
    Error,
}

/// This program lost a reader or could not start it. That says nothing about the
/// peer, so crash the run, which `supervise` reports without a phase.
fn reader_lost() -> ! {
    panic!("a local reader was lost")
}

pub fn started<T>(reader: io::Result<T>) -> T {
    reader.unwrap_or_else(|_| reader_lost())
}

/// Reads one pipe on its own thread, so that a blocked write cannot stop
/// reading. At most a few chunks wait in memory.
pub struct Inbox {
    events: Receiver<Event>,
    held: Zeroizing<Vec<u8>>,
    used: usize,
    ended: bool,
}

impl Inbox {
    pub fn open(mut pipe: impl Read + Send + 'static) -> Self {
        let (sender, events) = sync_channel(4);
        started(thread::Builder::new().spawn(move || {
            let mut chunk = Zeroizing::new([0; CHUNK]);
            loop {
                let event = match pipe.read(chunk.as_mut_slice()) {
                    Ok(0) => Event::End,
                    Ok(length) => Event::Data(Zeroizing::new(chunk[..length].to_vec())),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => Event::Error,
                };
                let last = !matches!(event, Event::Data(_));
                if sender.send(event).is_err() || last {
                    return;
                }
            }
        }));
        Self {
            events,
            held: Zeroizing::default(),
            used: 0,
            ended: false,
        }
    }

    /// Exactly `length` bytes, before `end`.
    pub fn exact(
        &mut self,
        length: usize,
        clock: &mut Clock,
        end: u64,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(length));
        loop {
            let waiting = &self.held[self.used..];
            let taken = waiting.len().min(length - bytes.len());
            bytes.extend_from_slice(&waiting[..taken]);
            self.used += taken;
            clock.before(end)?;
            if bytes.len() == length {
                return Ok(bytes);
            }
            self.wait(clock, end)?;
        }
    }

    /// One frame of 1 to `limit` bytes. The length is checked before allocating.
    pub fn frame(
        &mut self,
        limit: usize,
        clock: &mut Clock,
        end: u64,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let header = self.exact(4, clock, end)?;
        let length = header
            .iter()
            .fold(0_u32, |length, byte| length << 8 | u32::from(*byte));
        let length = usize::try_from(length).map_err(|_| Refused)?;
        if length == 0 || length > limit {
            return Err(Refused);
        }
        self.exact(length, clock, end)
    }

    /// The actual end of input, with nothing before it.
    pub fn end(&mut self, clock: &mut Clock, end: u64) -> Result<()> {
        while !self.ended {
            if self.used < self.held.len() {
                return Err(Refused);
            }
            self.wait(clock, end)?;
        }
        clock.before(end).map(|_| ())
    }

    /// Refuses anything that is already waiting, including an end of input.
    pub fn quiet(&mut self) -> Result<()> {
        if self.used < self.held.len() || self.ended {
            return Err(Refused);
        }
        match self.events.try_recv() {
            Err(TryRecvError::Empty) => Ok(()),
            Err(TryRecvError::Disconnected) => reader_lost(),
            Ok(_) => Err(Refused),
        }
    }

    /// Replaces the spent chunk with the next one.
    fn wait(&mut self, clock: &mut Clock, end: u64) -> Result<()> {
        if self.ended {
            return Err(Refused);
        }
        loop {
            clock.before(end)?;
            match self.events.recv_timeout(TICK) {
                Ok(Event::Data(chunk)) => {
                    self.held = chunk;
                    self.used = 0;
                    return Ok(());
                }
                Ok(Event::End) => {
                    self.held = Zeroizing::default();
                    self.used = 0;
                    self.ended = true;
                    return Ok(());
                }
                Ok(Event::Error) => return Err(Refused),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => reader_lost(),
            }
        }
    }
}

pub fn send_frame(output: &mut impl Write, object: &[u8], limit: usize) -> Result<()> {
    if object.is_empty() || object.len() > limit {
        return Err(Refused);
    }
    let length = u32::try_from(object.len()).map_err(|_| Refused)?;
    let mut frame = Vec::with_capacity(object.len() + 4);
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(object);
    send(output, &frame)
}

pub fn send(output: &mut impl Write, bytes: &[u8]) -> Result<()> {
    output
        .write_all(bytes)
        .and_then(|()| output.flush())
        .map_err(|_| Refused)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reader that gives one byte at a time, to exercise short reads.
    struct Trickle(Vec<u8>);

    impl Read for Trickle {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if self.0.is_empty() {
                return Ok(0);
            }
            buffer[0] = self.0.remove(0);
            Ok(1)
        }
    }

    fn inbox(bytes: &[u8]) -> (Inbox, Clock, u64) {
        let mut clock = Clock::start().unwrap();
        let end = clock.read().unwrap().unix + 5;
        (Inbox::open(Trickle(bytes.to_vec())), clock, end)
    }

    #[test]
    fn frames_survive_short_reads_and_refuse_bad_lengths() {
        let (mut good, mut clock, end) = inbox(&[0, 0, 0, 2, 7, 8, 0, 0, 0, 1, 9]);
        assert_eq!(*good.frame(2, &mut clock, end).unwrap(), [7, 8]);
        assert_eq!(*good.frame(2, &mut clock, end).unwrap(), [9]);
        assert_eq!(good.end(&mut clock, end), Ok(()));

        for bad in [
            &[0, 0, 0, 0][..],
            &[0, 0, 0, 3, 1, 2, 3],
            &[0, 0, 0, 2, 1],
            &[0, 0],
            &[255; 8],
        ] {
            let (mut inbox, mut clock, end) = inbox(bad);
            assert!(inbox.frame(2, &mut clock, end).is_err());
        }
    }

    #[test]
    fn trailing_bytes_and_a_passed_end_are_refused() {
        let (mut trailing, mut clock, end) = inbox(&[1, 2]);
        trailing.exact(1, &mut clock, end).unwrap();
        assert_eq!(trailing.end(&mut clock, end), Err(Refused));

        let (mut late, mut clock, _) = inbox(&[1]);
        let now = clock.read().unwrap().now;
        assert!(late.exact(1, &mut clock, now).is_err());
    }

    #[test]
    fn an_open_silent_pipe_times_out() {
        let (reader, _writer) = io::pipe().unwrap();
        let mut inbox = Inbox::open(reader);
        let mut clock = Clock::start().unwrap();
        let end = clock.read().unwrap().unix + 1;
        assert_eq!(inbox.quiet(), Ok(()));
        assert!(inbox.exact(1, &mut clock, end).is_err());
    }
}
