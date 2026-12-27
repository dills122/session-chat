//! Bounded pipe input and output on their own threads.
//!
//! The reader never stops for the rest of the program, so a blocked write
//! cannot deadlock two full pipes. Every wait asks the caller whether time is left.

use crate::{Refused, Result, quiet, require};
use std::{
    io::{Read, Write},
    sync::{
        Arc, Condvar, Mutex,
        mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel},
    },
    thread,
    time::Duration,
};
use zeroize::{Zeroize, Zeroizing};

const TICK: Duration = Duration::from_millis(20);

/// Asked before and after each wait. It refuses once time has run out.
pub type Live<'a> = &'a mut dyn FnMut() -> Result<()>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Open,
    Ended,
    Failed,
}

struct Shared {
    waiting: Mutex<(Vec<u8>, State)>,
    changed: Condvar,
}

pub struct Input(Arc<Shared>);

impl Input {
    /// Reads until the end, an error or more than `limit` bytes in total.
    /// Panics if the thread cannot start, which is not a refusal.
    pub fn start(mut source: impl Read + Send + 'static, limit: usize) -> Self {
        let shared = Arc::new(Shared {
            waiting: Mutex::new((Vec::new(), State::Open)),
            changed: Condvar::new(),
        });
        let reader = shared.clone();
        thread::spawn(move || {
            let mut chunk = [0; 4096];
            let mut total = 0usize;
            loop {
                let state = match source.read(&mut chunk) {
                    Ok(0) => State::Ended,
                    Ok(count) => {
                        total = total.saturating_add(count);
                        if total > limit {
                            State::Failed
                        } else {
                            let Ok(mut waiting) = reader.waiting.lock() else {
                                return;
                            };
                            waiting.0.extend_from_slice(&chunk[..count]);
                            chunk.zeroize();
                            State::Open
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => State::Failed,
                };
                let Ok(mut waiting) = reader.waiting.lock() else {
                    return;
                };
                waiting.1 = state;
                reader.changed.notify_all();
                if state != State::Open {
                    return;
                }
            }
        });
        Self(shared)
    }

    /// Repeats `attempt` on the waiting bytes until it decides or time ends.
    fn wait<T>(
        &self,
        live: Live<'_>,
        mut attempt: impl FnMut(&mut Vec<u8>, State) -> Result<Option<T>>,
    ) -> Result<T> {
        loop {
            live()?;
            let mut waiting = quiet(self.0.waiting.lock())?;
            let (bytes, state) = &mut *waiting;
            if let Some(done) = attempt(bytes, *state)? {
                drop(waiting);
                live()?;
                return Ok(done);
            }
            drop(quiet(self.0.changed.wait_timeout(waiting, TICK))?);
        }
    }

    pub fn exact(&self, count: usize, live: Live<'_>) -> Result<Zeroizing<Vec<u8>>> {
        self.wait(live, |bytes, state| {
            require(state != State::Failed)?;
            if bytes.len() >= count {
                let taken = Zeroizing::new(bytes[..count].to_vec());
                bytes.drain(..count);
                return Ok(Some(taken));
            }
            require(state == State::Open)?;
            Ok(None)
        })
    }

    /// One length-prefixed object. The length is checked before the bytes.
    pub fn frame(&self, most: usize, live: Live<'_>) -> Result<Zeroizing<Vec<u8>>> {
        let header: [u8; 4] = quiet(self.exact(4, live)?.as_slice().try_into())?;
        let length = quiet(usize::try_from(u32::from_be_bytes(header)))?;
        require((1..=most).contains(&length))?;
        self.exact(length, live)
    }

    /// The real end of input, with nothing before it.
    pub fn ended(&self, live: Live<'_>) -> Result<()> {
        self.wait(live, |bytes, state| {
            require(bytes.is_empty() && state != State::Failed)?;
            Ok((state == State::Ended).then_some(()))
        })
    }

    /// Whether nothing is waiting and the stream is still open. A pipe carries
    /// no send time, so this sees only what has already arrived.
    pub fn is_silent(&self) -> bool {
        self.0
            .waiting
            .lock()
            .is_ok_and(|waiting| waiting.0.is_empty() && waiting.1 == State::Open)
    }
}

pub struct Output {
    jobs: SyncSender<Zeroizing<Vec<u8>>>,
    done: Receiver<()>,
}

impl Output {
    /// The writer is dropped when this value is dropped or a write fails.
    /// Panics if the thread cannot start, which is not a refusal.
    pub fn start(mut sink: impl Write + Send + 'static) -> Self {
        let (jobs, next) = sync_channel::<Zeroizing<Vec<u8>>>(1);
        let (finished, done) = sync_channel(1);
        thread::spawn(move || {
            for bytes in next {
                let written = sink.write_all(&bytes).and_then(|()| sink.flush());
                if written.is_err() || finished.send(()).is_err() {
                    return;
                }
            }
        });
        Self { jobs, done }
    }

    /// Checks time right before the write and until it completes.
    pub fn send(&self, bytes: Zeroizing<Vec<u8>>, live: Live<'_>) -> Result<()> {
        live()?;
        quiet(self.jobs.send(bytes))?;
        loop {
            match self.done.recv_timeout(TICK) {
                Ok(()) => return Ok(()),
                Err(RecvTimeoutError::Timeout) => live()?,
                Err(RecvTimeoutError::Disconnected) => return Err(Refused),
            }
        }
    }
}
