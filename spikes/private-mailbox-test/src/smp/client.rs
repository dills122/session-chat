//! The conversation with one server.

use super::{
    Received, SmpDropOff, SmpMailbox, SmpServer, new_secret, tls,
    wire::{self, BLOCK_BYTES, Content, ID_BYTES, Kind},
    x25519,
};
use crate::{
    TestError,
    object::LockedObject,
    path::{Duplex, Path},
};
use crypto_box::{
    SalsaBox,
    aead::{AeadCore, OsRng},
};
use ed25519_dalek::SigningKey;
use rustls::pki_types::ServerName;
use std::{io, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};
use tokio_rustls::{TlsConnector, client::TlsStream};

/// For the TLS and SimpleX greetings together, and then for each command.
pub const ANSWER_LIMIT: Duration = Duration::from_secs(60);

type Stream = TlsStream<Box<dyn Duplex>>;

/// One connection for one mailbox. Keep the `Path` that opened it.
pub struct SmpConnection {
    /// Taken for each command, and put back only after a readable answer. So a late
    /// answer can never be taken for the answer to another command.
    stream: Option<Stream>,
    server: SmpServer,
    session: Vec<u8>,
    /// The IDs of the mailbox that this connection serves, once it has one.
    mailbox: Vec<Vec<u8>>,
    /// The visitors' ID of the mailbox, if this connection made it.
    made: Option<Vec<u8>>,
    /// The message at the front of the mailbox, if it is not one of ours.
    refused: Option<[u8; ID_BYTES]>,
}

/// A command that has not been sent.
struct Ready {
    stream: Stream,
    block: Vec<u8>,
    correlation: [u8; ID_BYTES],
    queue: Vec<u8>,
}

impl SmpConnection {
    /// Opens a connection to a server with the expected identity, or fails within
    /// `OPEN_LIMIT` and `ANSWER_LIMIT` together.
    ///
    /// Not checked: SimpleX also wants the client to compare the server's session ID
    /// with a value from TLS. See L6 in `docs/MAILBOX_LESSONS.md`.
    pub async fn connect(path: &Path, server: &SmpServer) -> Result<Self, TestError> {
        let settings = tls::settings(server.identity)?;
        let stream = path.open(&server.address).await?;
        let greet = async {
            // rustls asks for a name. We do not send it, and we do not check it.
            let name = ServerName::try_from("unused.invalid")
                .map_err(|_| TestError::Protocol("our TLS settings are wrong"))?;
            let mut stream = TlsConnector::from(Arc::new(settings))
                .connect(name, stream)
                .await
                .map_err(|error| tls::why_no_tls(&error))?;
            if stream.get_ref().1.alpn_protocol() != Some(tls::ALPN) {
                return Err(TestError::Protocol("the server did not agree to smp/1"));
            }
            let hello = read_block(&mut stream).await?;
            let session = wire::read_hello(&hello)?;
            write_block(&mut stream, &wire::client_hello(&server.identity)?)
                .await
                .map_err(|_| TestError::Closed)?;
            Ok((stream, session))
        };
        let (stream, session) = timeout(ANSWER_LIMIT, greet)
            .await
            .map_err(|_| TestError::Closed)??;
        Ok(Self {
            stream: Some(stream),
            server: server.clone(),
            session,
            mailbox: Vec::new(),
            made: None,
            refused: None,
        })
    }

    /// Makes a mailbox that anyone can write to and only the owner can read. After an
    /// error, also `Closed`, the server may have made one that nobody has the keys to.
    pub async fn create(&mut self) -> Result<(SmpMailbox, SmpDropOff), TestError> {
        self.create_kind(Kind::Contact).await
    }

    /// The kind that a visitor can lock.
    #[cfg(feature = "test-commands")]
    pub async fn create_messaging_for_test(
        &mut self,
    ) -> Result<(SmpMailbox, SmpDropOff), TestError> {
        self.create_kind(Kind::Messaging).await
    }

    async fn create_kind(&mut self, kind: Kind) -> Result<(SmpMailbox, SmpDropOff), TestError> {
        if !self.mailbox.is_empty() {
            return Err(SECOND_MAILBOX);
        }
        let sign = SigningKey::from_bytes(&new_secret());
        let (delivery, reader) = (new_secret(), new_secret());

        let command = wire::new_command_for(
            sign.verifying_key().as_bytes(),
            x25519(&delivery).public_key().as_bytes(),
            kind,
        );
        let ready = self.prepare(b"", Some(&sign), &command)?;
        let answer = self.send(ready).await?;
        said_no(&answer)?;
        let ids = wire::read_ids(&answer, kind)?;
        self.mailbox = vec![ids.recipient.clone(), ids.sender.clone()];
        self.made = Some(ids.sender.clone());
        let drop_off = SmpDropOff {
            server: self.server.clone(),
            sender_id: ids.sender,
            queue_key: x25519(&reader).public_key().to_bytes(),
        };
        let mailbox = SmpMailbox {
            server: self.server.clone(),
            recipient_id: ids.recipient,
            sign,
            delivery,
            server_delivery: ids.delivery,
            reader,
        };
        Ok((mailbox, drop_off))
    }

    /// Leaves one message. `Ok` means that the server said OK to this very message,
    /// and `Full` or `Refused` that it said no to it. After any other end of a send,
    /// also a fault inside the server, the message may or may not have arrived, and the
    /// answer is `Uncertain`. Any other error means that nothing was sent.
    pub async fn drop_off(
        &mut self,
        to: &SmpDropOff,
        object: &LockedObject,
    ) -> Result<(), TestError> {
        self.serve(&to.server, &to.sender_id)?;
        self.leave(&to.sender_id, &wire::lock_drop_off(&to.queue_key, object)?)
            .await
    }

    /// For measuring what a server takes: like `drop_off`, but it leaves `size` bytes
    /// that mean nothing. The owner has to skip them with `skip_refused`. It works only
    /// on the connection that made the mailbox, so nobody can fill the mailbox of a card
    /// with it.
    pub async fn drop_off_size(&mut self, size: usize) -> Result<(), TestError> {
        let made = self.made.clone().ok_or(TestError::Protocol(
            "only the connection that made a mailbox can measure with it",
        ))?;
        self.leave(&made, &vec![0; size]).await
    }

    async fn leave(&mut self, sender_id: &[u8], body: &[u8]) -> Result<(), TestError> {
        // No signature: a card's mailbox takes messages from anyone.
        let ready = self.prepare(sender_id, None, &wire::send_command(body))?;
        // Nothing has left so far. From here on, any failure is uncertain.
        let answer = self.send(ready).await.map_err(|_| TestError::Uncertain)?;
        // A server can fail after it stored the message.
        if answer == b"ERR INTERNAL" || answer.starts_with(b"ERR STORE") {
            return Err(TestError::Uncertain);
        }
        said_no(&answer)?;
        (answer == b"OK").then_some(()).ok_or(TestError::Uncertain)
    }

    /// The first message, or `None` if the server says that there is none. The
    /// server keeps the message until `confirm`. A message that is not one of ours is
    /// an error, and stays in front until `skip_refused`.
    pub async fn collect(&mut self, from: &SmpMailbox) -> Result<Option<Received>, TestError> {
        self.serve(&from.server, &from.recipient_id)?;
        self.refused = None;
        // `SUB` would not do: our server answers it the same way with and without a
        // message, and sends the message as a separate notice. `GET` has one definite
        // answer.
        // The second round is for after the server's own note, which comes behind the
        // last message that fit. Nothing can be behind it but new messages.
        for _ in 0..2 {
            let answer = self.ask(from, b"GET").await?;
            if answer == b"OK" {
                return Ok(None);
            }
            let delivery = from.open_delivery(&answer)?;
            let object = match delivery.content {
                Content::WasFull => {
                    self.delete(from, &delivery.id).await?;
                    continue;
                }
                Content::Message(body) => from.unlock_drop_off(&body),
                Content::NotOurs => Err(wire::NOT_OURS),
            };
            if object.is_err() {
                self.refused = Some(delivery.id);
            }
            return Ok(Some(Received {
                id: delivery.id.to_vec(),
                object: object?,
            }));
        }
        Err(UNEXPECTED)
    }

    /// Tells the server to delete the message that was just collected on this
    /// connection. Save the message first. Gives the next one, if there is one. After
    /// an error, also `Closed`, the message may or may not be deleted. Collecting again
    /// is safe.
    pub async fn confirm(
        &mut self,
        from: &SmpMailbox,
        id: &[u8],
    ) -> Result<Option<Received>, TestError> {
        self.serve(&from.server, &from.recipient_id)?;
        self.delete(from, id).await?;
        self.collect(from).await
    }

    /// Whether the last `collect` or `confirm` failed because the message at the front is
    /// not one of ours. Then `skip_refused` helps. After any other error it does not.
    pub fn has_refused(&self) -> bool {
        self.refused.is_some()
    }

    /// Deletes a message that `collect` or `confirm` has just refused, because it is
    /// not one of ours. Without this, one such message would block the mailbox. Gives
    /// the next one, if there is one.
    pub async fn skip_refused(&mut self, from: &SmpMailbox) -> Result<Option<Received>, TestError> {
        self.serve(&from.server, &from.recipient_id)?;
        let id = self
            .refused
            .take()
            .ok_or(TestError::Protocol("no message was refused"))?;
        self.confirm(from, &id).await
    }

    /// Deletes the mailbox and everything in it. After an error, also `Closed`, it may
    /// or may not be gone. Closing it again is safe, and then `AUTH` is the server's
    /// answer if it is gone.
    pub async fn close_mailbox(&mut self, from: &SmpMailbox) -> Result<(), TestError> {
        self.serve(&from.server, &from.recipient_id)?;
        let answer = self.ask(from, b"DEL").await?;
        (answer == b"OK").then_some(()).ok_or(UNEXPECTED)
    }

    /// For tests of the server's own rules: any command, and the server's answer. It
    /// does not keep the connection to one mailbox.
    #[cfg(feature = "test-commands")]
    pub async fn ask_for_test(
        &mut self,
        queue: &[u8],
        key: Option<&SigningKey>,
        command: &[u8],
    ) -> Result<Vec<u8>, TestError> {
        let ready = self.prepare(queue, key, command)?;
        self.send(ready).await
    }

    /// One command of the owner. A "no" becomes an error.
    async fn ask(&mut self, from: &SmpMailbox, command: &[u8]) -> Result<Vec<u8>, TestError> {
        let ready = self.prepare(&from.recipient_id, Some(&from.sign), command)?;
        let answer = self.send(ready).await?;
        said_no(&answer)?;
        Ok(answer)
    }

    async fn delete(&mut self, from: &SmpMailbox, id: &[u8]) -> Result<(), TestError> {
        let mut command = b"ACK ".to_vec();
        wire::push_short(&mut command, id)?;
        let answer = self.ask(from, &command).await?;
        (answer == b"OK").then_some(()).ok_or(UNEXPECTED)
    }

    /// Keeps a connection to one mailbox of its own server. Two on one connection
    /// would tell the operator that they belong together.
    fn serve(&mut self, server: &SmpServer, id: &[u8]) -> Result<(), TestError> {
        if server.identity != self.server.identity {
            return Err(TestError::Protocol("this mailbox is on another server"));
        }
        if self.mailbox.is_empty() {
            self.mailbox.push(id.to_vec());
        }
        let ours = self.mailbox.iter().any(|known| known == id);
        ours.then_some(()).ok_or(SECOND_MAILBOX)
    }

    /// Everything that can fail before a byte is sent.
    fn prepare(
        &mut self,
        queue: &[u8],
        key: Option<&SigningKey>,
        command: &[u8],
    ) -> Result<Ready, TestError> {
        let correlation = SalsaBox::generate_nonce(&mut OsRng).into();
        let block = wire::command_block(&self.session, &correlation, queue, command, key)?;
        Ok(Ready {
            stream: self.stream.take().ok_or(TestError::Closed)?,
            block,
            correlation,
            queue: queue.to_vec(),
        })
    }

    /// Sends one command and gives the server's answer to it, which can be a "no".
    /// After an error the command may or may not have arrived, and the connection is
    /// gone.
    async fn send(&mut self, ready: Ready) -> Result<Vec<u8>, TestError> {
        let Ready {
            mut stream,
            block,
            correlation,
            queue,
        } = ready;
        let ask = async {
            write_block(&mut stream, &block)
                .await
                .map_err(|_| TestError::Closed)?;
            loop {
                for answer in wire::answers(&read_block(&mut stream).await?)? {
                    if answer.correlation.is_empty() {
                        // It answers no particular command. Ours is the only one, so
                        // an error ends the wait. A notice does not.
                        said_no(&answer.body)?;
                        continue;
                    }
                    if answer.correlation != correlation || answer.queue != queue {
                        return Err(TestError::Protocol("the server answered something else"));
                    }
                    return Ok(answer.body);
                }
            }
        };
        let answer = timeout(ANSWER_LIMIT, ask)
            .await
            .map_err(|_| TestError::Closed)??;
        self.stream = Some(stream);
        Ok(answer)
    }
}

/// For the text of a refusal, which the server chooses.
const LONGEST_REASON: usize = 200;
const SECOND_MAILBOX: TestError = TestError::Protocol("one connection serves one mailbox");
const UNEXPECTED: TestError = TestError::Protocol("the server gave an unexpected answer");

/// The one place that reads a "no".
fn said_no(answer: &[u8]) -> Result<(), TestError> {
    match answer.strip_prefix(b"ERR ") {
        None => Ok(()),
        Some(b"QUOTA") => Err(TestError::Full),
        Some(reason) => {
            let reason = &reason[..reason.len().min(LONGEST_REASON)];
            Err(TestError::Refused(
                String::from_utf8_lossy(reason).into_owned(),
            ))
        }
    }
}

async fn write_block(stream: &mut Stream, block: &[u8]) -> io::Result<()> {
    stream.write_all(block).await?;
    stream.flush().await
}

async fn read_block(stream: &mut Stream) -> Result<Vec<u8>, TestError> {
    let mut block = vec![0; BLOCK_BYTES];
    stream
        .read_exact(&mut block)
        .await
        .map_err(|_| TestError::Closed)?;
    Ok(block)
}
