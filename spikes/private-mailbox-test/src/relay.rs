//! A small Nostr client: one mailbox key on one relay, and locked messages for it.
//!
//! Written from the published rules (NIP-01, 09, 40, 42, 44, 59 and 62) and from what
//! our own relay answers. A mailbox here is only a key. The relay does not know it
//! before the first message, and nobody creates or closes it.

use crate::{
    TestError,
    object::LockedObject,
    path::{Address, Duplex, Path},
};
use base64ct::{Base64, Encoding};
use futures_util::{SinkExt, StreamExt};
use nostr::{
    event::{Event, EventBuilder, EventId, FinalizeEvent, IntoEventBuilder, Kind, Tag},
    filter::Filter,
    key::{Keys, PublicKey, SecretKey},
    message::{ClientMessage, RelayMessage, SubscriptionId},
    nips::{
        nip09::EventDeletionRequest,
        nip42::ClientAuthentication,
        nip44::{self, Version},
        nip62::{VanishRequest, VanishTarget},
    },
    types::{RelayUrl, Timestamp},
};
use std::{fmt, time::Duration};
use tokio::time::timeout;
use tokio_tungstenite::{
    WebSocketStream, client_async_with_config,
    tungstenite::{Error as SocketError, Message, error::ProtocolError, protocol::WebSocketConfig},
};
use zeroize::Zeroizing;

/// For the WebSocket greeting, and then for each message, login, request or question.
/// One `collect` can need two questions and a login.
pub const ANSWER_LIMIT: Duration = Duration::from_secs(60);
/// The most events that one `collect` takes, ours or not.
pub const MOST_EVENTS: usize = 200;
/// The longest answer that we take. It is far more than one of our messages, because
/// anyone can leave a long event in a mailbox. If that were too long for us, it would
/// end every `collect`. The relays in `docs/MAILBOX_LESSONS.md` take events of up to
/// 1 MB. Do not use a relay that takes longer ones than this.
pub const LARGEST_ANSWER: usize = 2 * 1024 * 1024;

/// The longest login challenge that we sign. Those of our relay have 36 characters.
pub const LONGEST_CHALLENGE: usize = 1024;

type Stream = WebSocketStream<Box<dyn Duplex>>;

/// What a visitor needs to leave a message. All of it is public. It does not have the
/// relay's own name for itself, because a visitor never logs in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayDropOff {
    pub relay: Address,
    pub mailbox: PublicKey,
}

impl RelayDropOff {
    pub fn to_bytes(&self) -> Result<Vec<u8>, TestError> {
        let mut bytes = vec![DROP_OFF];
        save_address(&mut bytes, &self.relay)?;
        bytes.extend(self.mailbox.as_bytes());
        Ok(bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TestError> {
        let read = || {
            let (relay, key) = read_address(bytes.strip_prefix(&[DROP_OFF])?)?;
            let mailbox = PublicKey::from_byte_array(key.try_into().ok()?);
            // Checks that it is a point on the curve.
            mailbox.xonly().ok()?;
            Some(Self { relay, mailbox })
        };
        read().ok_or(BROKEN)
    }
}

/// What the owner of a mailbox keeps. It holds the secret key.
///
/// `nostr` 0.45.12 overwrites both of its copies of the key in `Keys` on drop. We read
/// the memory to check it. Two things are not overwritten: copies that a function or a
/// move leaves on the stack, and the keys that NIP-44 makes from this one for each
/// message. The second we only read in the source of the library.
pub struct RelayMailbox {
    /// Where we connect to.
    pub relay: Address,
    /// The address that the relay believes it has. A login and a request to erase the
    /// mailbox must name it, and only the owner sends those. It can be another one than
    /// `relay`: a relay behind an onion address may know only its public name.
    ///
    /// Nobody checks it, so a relay can claim the name of another one. Then it could pass
    /// that relay's challenge on to us, and log in there with our answer. So a mailbox key
    /// must never serve two relays.
    pub login: RelayUrl,
    pub keys: Keys,
}

impl RelayMailbox {
    /// A new key. This sends nothing.
    pub fn new(relay: Address, login: RelayUrl) -> Self {
        let keys = Keys::generate();
        Self { relay, login, keys }
    }

    pub fn drop_off(&self) -> RelayDropOff {
        RelayDropOff {
            relay: self.relay.clone(),
            mailbox: self.keys.public_key(),
        }
    }

    /// SECRET: whoever has these bytes can read the mailbox.
    pub fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>, TestError> {
        // Room for everything, so that no copy is left behind by growing.
        let mut bytes = Zeroizing::new(Vec::with_capacity(MOST_SAVED));
        bytes.push(SECRET_MAILBOX);
        save_address(&mut bytes, &self.relay)?;
        save_text(&mut bytes, self.login.as_str())?;
        bytes.extend(self.keys.secret_key().as_secret_bytes());
        Ok(bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TestError> {
        let read = || {
            let (relay, rest) = read_address(bytes.strip_prefix(&[SECRET_MAILBOX])?)?;
            let (login, key) = read_text(rest)?;
            let login = RelayUrl::parse(login).ok()?;
            // Checks the length too.
            let keys = Keys::new(SecretKey::from_slice(key).ok()?);
            Some(Self { relay, login, keys })
        };
        read().ok_or(BROKEN)
    }
}

impl fmt::Debug for RelayMailbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RelayMailbox(hidden)")
    }
}

/// The first byte of a saved form. Without it, a secret key could be read as a public
/// one, and then we would send it to the relay.
const DROP_OFF: u8 = 1;
const SECRET_MAILBOX: u8 = 2;
/// The first byte, the port, two texts with a byte for their length, and the key.
const MOST_SAVED: usize = 1 + 2 + 2 * (1 + u8::MAX as usize) + 32;

fn save_address(to: &mut Vec<u8>, address: &Address) -> Result<(), TestError> {
    to.extend(address.port.to_be_bytes());
    save_text(to, &address.host)
}

fn save_text(to: &mut Vec<u8>, text: &str) -> Result<(), TestError> {
    let size = u8::try_from(text.len())
        .map_err(|_| TestError::Protocol("an address of a relay is too long"))?;
    to.push(size);
    to.extend(text.as_bytes());
    Ok(())
}

fn read_address(bytes: &[u8]) -> Option<(Address, &[u8])> {
    let (port, rest) = bytes.split_first_chunk()?;
    let (host, rest) = read_text(rest)?;
    let address = Address {
        host: host.to_owned(),
        port: u16::from_be_bytes(*port),
    };
    Some((address, rest))
}

fn read_text(bytes: &[u8]) -> Option<(&str, &[u8])> {
    let (size, rest) = bytes.split_first()?;
    let (text, rest) = rest.split_at_checked(usize::from(*size))?;
    Some((str::from_utf8(text).ok()?, rest))
}

/// One message as it goes on the wire, signed with a key that serves only this message
/// and is then dropped. Copies of that key can stay on the stack for a while. Sending the
/// message again is safe: the relay keeps one.
///
/// Anyone who can read it on the relay sees the mailbox key, the hour, and the hour when
/// it expires.
pub struct Prepared {
    to: PublicKey,
    id: EventId,
    text: String,
}

impl Prepared {
    /// `expires` is in seconds since 1970, and everybody who sees the message sees it. It
    /// is rounded up to the full hour, because a fixed time after now would give away the
    /// moment that `created_at` hides. A relay does not have to obey it.
    pub fn new(to: &PublicKey, object: &LockedObject, expires: u64) -> Result<Self, TestError> {
        Self::wrap(to, object.as_bytes(), expires)
    }

    /// For measuring how large a locked message could be: like `new`, around `size` bytes
    /// that mean nothing. It needs the secret mailbox, as `of_size` does.
    pub fn around(owner: &RelayMailbox, size: usize, expires: u64) -> Result<Self, TestError> {
        Self::wrap(&owner.keys.public_key(), &vec![0; size], expires)
    }

    fn wrap(to: &PublicKey, bytes: &[u8], expires: u64) -> Result<Self, TestError> {
        let once = Keys::generate();
        // NIP-44 encrypts text, so the object goes in as base64. A relay still sees that
        // this is one of ours: the size is always the same, and both times are full hours.
        let text = Base64::encode_string(bytes);
        let content = nip44::encrypt(once.secret_key(), to, text, Version::V2)
            .map_err(|_| TestError::Protocol("nobody can lock a message to this key"))?;
        Self::sign(&once, to, content, expires)
    }

    /// For measuring what a relay takes: `size` bytes on the wire that mean nothing. It
    /// needs the secret mailbox, so nobody can fill the mailbox of a card with it.
    pub fn of_size(owner: &RelayMailbox, size: usize, expires: u64) -> Result<Self, TestError> {
        let (once, to) = (Keys::generate(), &owner.keys.public_key());
        let empty = Self::sign(&once, to, String::new(), expires)?;
        let room = size
            .checked_sub(empty.text.len())
            .ok_or(TestError::Protocol("no message is that small"))?;
        Self::sign(&once, to, "0".repeat(room), expires)
    }

    /// The one place that sets the times, so that no caller can give away the exact one.
    fn sign(once: &Keys, to: &PublicKey, content: String, expires: u64) -> Result<Self, TestError> {
        let expires = expires
            .checked_next_multiple_of(HOUR)
            .ok_or(TestError::Protocol("no message lasts that long"))?;
        let event = EventBuilder::new(Kind::GiftWrap, content)
            .tag(Tag::public_key(*to))
            .tag(Tag::expiration(Timestamp::from_secs(expires)));
        let event = sign_for_this_hour(event, once)?;
        Ok(Self {
            to: *to,
            id: event.id,
            text: ClientMessage::event(event).as_json(),
        })
    }

    pub fn id(&self) -> EventId {
        self.id
    }

    /// The whole text for the relay: `["EVENT",{...}]`.
    pub fn as_text(&self) -> &str {
        &self.text
    }
}

/// In seconds. Every time in an event that a relay stores is a multiple of it.
const HOUR: u64 = 3600;

/// Rounds the time down to the hour, so it is never in the future.
fn sign_for_this_hour(event: EventBuilder, key: &Keys) -> Result<Event, TestError> {
    let now = Timestamp::now().as_secs();
    event
        .custom_created_at(Timestamp::from_secs(now - now % HOUR))
        .finalize(key)
        .map_err(|_| CANNOT_SIGN)
}

/// The relay's answer to a request, and nothing more. A request asks. It does not
/// delete, and a relay may say yes and keep everything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Asked {
    /// The relay took the request. This does NOT mean that anything is deleted, and it
    /// must never be shown as "deleted". Our test relay says yes to both requests and
    /// goes on serving every message.
    Accepted,
    /// The relay said no. The text is the relay's own, so do not trust it.
    Refused(String),
    /// The relay may or may not have got the request.
    NoAnswer,
}

/// What a connection is for. The operator sees that everything on one connection
/// belongs together, so it has one purpose.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Purpose {
    /// A visitor leaves messages in this mailbox. There is never a login.
    Leave(PublicKey),
    /// Somebody reads a mailbox, with this key or without a login.
    Read {
        mailbox: PublicKey,
        as_key: Option<PublicKey>,
    },
}

/// The relay's definite answer to one event.
enum Answer {
    Yes,
    No(String),
}

/// One connection with one purpose: to leave messages in one mailbox, or to read one.
/// Keep the `Path` that opened it.
pub struct RelayConnection {
    /// Taken for each call, and put back only after a definite answer. So a late answer
    /// can never be taken for the answer to another call.
    stream: Option<Stream>,
    purpose: Option<Purpose>,
    logged_in: bool,
    /// The last one that the relay sent. It can come at any time.
    challenge: Option<String>,
    notice: Option<String>,
    questions: usize,
    ignored: usize,
}

impl RelayConnection {
    /// Opens a connection, or fails within `OPEN_LIMIT` and `ANSWER_LIMIT` together. It
    /// does not log in.
    ///
    /// Not checked: whether this is the right relay. Over Tor the onion address does
    /// that. On loopback nothing does.
    pub async fn connect(path: &Path, relay: &Address) -> Result<Self, TestError> {
        let stream = path.open(relay).await?;
        let Address { host, port } = relay;
        let limits = WebSocketConfig::default()
            .max_message_size(Some(LARGEST_ANSWER))
            .max_frame_size(Some(LARGEST_ANSWER));
        let greeting =
            client_async_with_config(format!("ws://{host}:{port}/"), stream, Some(limits));
        let (stream, _) = timeout(ANSWER_LIMIT, greeting)
            .await
            .map_err(|_| TestError::Closed)?
            .map_err(|error| match error {
                SocketError::Io(_) | SocketError::Protocol(ProtocolError::HandshakeIncomplete) => {
                    TestError::Closed
                }
                _ => TestError::Protocol("this server is not a relay"),
            })?;
        Ok(Self {
            stream: Some(stream),
            purpose: None,
            logged_in: false,
            challenge: None,
            notice: None,
            questions: 0,
            ignored: 0,
        })
    }

    /// Prepares a new message and sends it. For a message that must arrive, use
    /// `Prepared::new` and `send`: after `Uncertain`, only the very same message can be
    /// sent again without leaving two.
    pub async fn drop_off(
        &mut self,
        to: &PublicKey,
        object: &LockedObject,
        expires: u64,
    ) -> Result<EventId, TestError> {
        let message = Prepared::new(to, object, expires)?;
        self.send(&message).await?;
        Ok(message.id)
    }

    /// Leaves one message, without a login. `Ok` means that the relay said yes to this
    /// very message, and `Refused` that it said no to it. After any other end of a send
    /// the message may or may not have arrived, and the answer is `Uncertain`. Any
    /// other error means that nothing was sent.
    ///
    /// `Refused` can start with "auth-required:". Then this relay cannot be used, since
    /// a visitor never logs in. A "no" that starts with "duplicate:" is `Uncertain`: the
    /// relay may have this message already.
    pub async fn send(&mut self, message: &Prepared) -> Result<(), TestError> {
        self.serve(Purpose::Leave(message.to))?;
        let mut stream = self.stream.take().ok_or(TestError::Closed)?;
        // Nothing has left so far. From here on, any failure is uncertain.
        let answer = self
            .publish(&mut stream, message.text.clone(), message.id)
            .await
            .map_err(|_| TestError::Uncertain)?;
        self.stream = Some(stream);
        match answer {
            Answer::Yes => Ok(()),
            Answer::No(reason) if reason.starts_with("duplicate:") => Err(TestError::Uncertain),
            Answer::No(reason) => Err(TestError::Refused(reason)),
        }
    }

    /// Every message in the mailbox that is really for it, after the relay has said that
    /// it sent all it has. The relay keeps them. See `ignored` for the rest.
    ///
    /// It logs in as `as_owner` if the relay asks for a login, and with `None` never.
    /// Only the mailbox's own key opens a message.
    ///
    /// An empty list is what the relay says, not the truth: a relay can hide or lose
    /// messages. Ours hides them from everybody but the owner without saying so. See
    /// `logged_in` before you tell a person that there is nothing. A message that has
    /// expired is not taken, whatever the relay does with it.
    ///
    /// Any stranger who knows the mailbox can make every `collect` fail, and on our relay
    /// the owner cannot delete those messages. More than `MOST_EVENTS` messages end as
    /// `TooMany`. Fewer but very long ones can take more than `ANSWER_LIMIT`, and that
    /// ends as `Closed`. The real messages are still on the relay, and this client has no
    /// way to reach them.
    ///
    /// Our relay sometimes gives no answer at all when several connections ask it at once.
    /// We measured only that, not why. It ends as `Closed` after `ANSWER_LIMIT`. Asking
    /// again on a new connection is safe, because it changes nothing.
    pub async fn collect(
        &mut self,
        as_owner: Option<&RelayMailbox>,
        mailbox: &PublicKey,
    ) -> Result<Vec<(EventId, LockedObject)>, TestError> {
        let as_key = as_owner.map(|owner| &owner.keys);
        self.serve(Purpose::Read {
            mailbox: *mailbox,
            as_key: as_key.map(Keys::public_key),
        })?;
        let mut stream = self.stream.take().ok_or(TestError::Closed)?;
        let first = self.read(&mut stream, as_key, mailbox).await;
        // Only now do we know whether this relay wants a login. If it does, its first
        // answer does not count, also if it looks complete.
        let answered = matches!(first, Ok(_) | Err(TestError::Refused(_)));
        let found = match (as_owner, self.challenge.clone()) {
            (Some(owner), Some(challenge)) if answered && !self.logged_in => {
                self.log_in(&mut stream, owner, challenge).await?;
                self.read(&mut stream, as_key, mailbox).await?
            }
            _ => first?,
        };
        self.stream = Some(stream);
        Ok(found)
    }

    /// How many answers the last `collect` did not take: messages for others, changed or
    /// expired ones, second copies, and what we could not read.
    pub fn ignored(&self) -> usize {
        self.ignored
    }

    /// Whether the relay has accepted a login on this connection. Without one, "empty" can
    /// be wrong: some relays, and ours too, hide a mailbox from everybody but its owner
    /// and do not say so. A relay that asks for no login gives us none to make.
    pub fn logged_in(&self) -> bool {
        self.logged_in
    }

    /// The last notice of the relay. It belongs to nothing that we sent, so it is no
    /// answer. The text is the relay's own, so do not trust it.
    pub fn notice(&self) -> Option<&str> {
        self.notice.as_deref()
    }

    /// Asks the relay to delete messages of this mailbox.
    ///
    /// The request is public and stays on the relay. It shows the mailbox key and the
    /// IDs to everybody, also on a relay that hides the messages. An error means that
    /// nothing was sent.
    pub async fn ask_to_delete(
        &mut self,
        mailbox: &RelayMailbox,
        ids: &[EventId],
    ) -> Result<Asked, TestError> {
        if ids.is_empty() {
            return Err(TestError::Protocol("no message to delete was named"));
        }
        let kind = Tag::custom("k", [Kind::GiftWrap.as_u16().to_string()]);
        let request = EventDeletionRequest::new().ids(ids.iter().copied());
        self.ask(&mailbox.keys, request.into_event_builder().tag(kind))
            .await
    }

    /// Asks the relay to delete everything for and from the mailbox's key. It is public
    /// too, and it covers only messages dated up to the start of this hour, because that is
    /// the date that we give it. An error means that nothing was sent.
    pub async fn ask_to_erase_mailbox(
        &mut self,
        mailbox: &RelayMailbox,
    ) -> Result<Asked, TestError> {
        let request = VanishRequest::new(VanishTarget::relay(mailbox.login.clone()));
        self.ask(&mailbox.keys, request.into_event_builder()).await
    }

    async fn ask(&mut self, as_key: &Keys, request: EventBuilder) -> Result<Asked, TestError> {
        let public = as_key.public_key();
        self.serve(Purpose::Read {
            mailbox: public,
            as_key: Some(public),
        })?;
        let event = sign_for_this_hour(request, as_key)?;
        let id = event.id;
        let mut stream = self.stream.take().ok_or(TestError::Closed)?;
        let text = ClientMessage::event(event).as_json();
        let Ok(answer) = self.publish(&mut stream, text, id).await else {
            return Ok(Asked::NoAnswer);
        };
        self.stream = Some(stream);
        Ok(match answer {
            Answer::Yes => Asked::Accepted,
            Answer::No(reason) => Asked::Refused(reason),
        })
    }

    fn serve(&mut self, purpose: Purpose) -> Result<(), TestError> {
        (*self.purpose.get_or_insert(purpose) == purpose)
            .then_some(())
            .ok_or(TestError::Protocol("one connection has one purpose"))
    }

    async fn log_in(
        &mut self,
        stream: &mut Stream,
        owner: &RelayMailbox,
        challenge: String,
    ) -> Result<(), TestError> {
        if challenge.len() > LONGEST_CHALLENGE {
            return Err(TestError::Protocol(
                "the relay's login challenge is too long",
            ));
        }
        // With the exact time, because relays refuse an old login. It is not stored.
        let event = ClientAuthentication::new(challenge, owner.login.clone())
            .finalize(&owner.keys)
            .map_err(|_| CANNOT_SIGN)?;
        let id = event.id;
        let text = ClientMessage::auth(event).as_json();
        match self.publish(stream, text, id).await? {
            Answer::Yes => {
                self.logged_in = true;
                Ok(())
            }
            Answer::No(reason) => Err(TestError::Refused(reason)),
        }
    }

    /// Sends one signed event and waits for the relay's answer to that very event. After
    /// an error the relay may or may not have it, and the connection is gone.
    async fn publish(
        &mut self,
        stream: &mut Stream,
        text: String,
        id: EventId,
    ) -> Result<Answer, TestError> {
        let exchange = async {
            say(stream, text).await?;
            loop {
                match self.hear(stream).await? {
                    Some(RelayMessage::Ok {
                        event_id,
                        status,
                        message,
                    }) if event_id == id => {
                        return Ok(if status {
                            Answer::Yes
                        } else {
                            Answer::No(clean(&message))
                        });
                    }
                    _ => {}
                }
            }
        };
        timeout(ANSWER_LIMIT, exchange)
            .await
            .map_err(|_| TestError::Closed)?
    }

    /// Asks once for everything in the mailbox.
    async fn read(
        &mut self,
        stream: &mut Stream,
        as_key: Option<&Keys>,
        mailbox: &PublicKey,
    ) -> Result<Vec<(EventId, LockedObject)>, TestError> {
        self.ignored = 0;
        // Each question has a name of its own, so that a late answer cannot count for
        // another one. Our relay also gives no answer to a question that is still open
        // under the same name.
        self.questions += 1;
        let name = SubscriptionId::new(self.questions.to_string());
        // One more than we take, to notice that there are more.
        let filter = Filter::new()
            .kind(Kind::GiftWrap)
            .pubkey(*mailbox)
            .limit(MOST_EVENTS + 1);
        let exchange = async {
            say(stream, ClientMessage::req(name.clone(), filter).as_json()).await?;
            let mut found: Vec<(EventId, LockedObject)> = Vec::new();
            loop {
                let event = match self.hear(stream).await? {
                    Some(RelayMessage::EndOfStoredEvents(ended)) if *ended == name => break,
                    Some(RelayMessage::Closed {
                        subscription_id,
                        message,
                    }) if *subscription_id == name => {
                        return Err(TestError::Refused(clean(&message)));
                    }
                    Some(RelayMessage::Event {
                        subscription_id,
                        event,
                    }) => (*subscription_id == name).then_some(event),
                    None => None,
                    Some(_) => continue,
                };
                let taken = event
                    .filter(|event| found.iter().all(|(id, _)| *id != event.id))
                    .and_then(|event| Some((event.id, open(as_key?, mailbox, &event)?)));
                match taken {
                    Some(message) => found.push(message),
                    None => self.ignored += 1,
                }
                if found.len() + self.ignored > MOST_EVENTS {
                    return Err(TestError::TooMany {
                        most: MOST_EVENTS,
                        opened: found.len(),
                    });
                }
            }
            // We want no new messages later. The list is complete also if this fails.
            let _ = say(stream, ClientMessage::close(name).as_json()).await;
            Ok(found)
        };
        timeout(ANSWER_LIMIT, exchange)
            .await
            .map_err(|_| TestError::Closed)?
    }

    /// The relay's next message, or `None` for one that we cannot read. A challenge or a
    /// notice can come at any time, so they are kept here.
    async fn hear(
        &mut self,
        stream: &mut Stream,
    ) -> Result<Option<RelayMessage<'static>>, TestError> {
        let text = loop {
            match stream.next().await {
                Some(Ok(Message::Text(text))) => break text,
                // The library answers a ping.
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                Some(Ok(Message::Binary(_) | Message::Frame(_))) => return Ok(None),
                Some(Err(SocketError::Capacity(_))) => {
                    return Err(TestError::Protocol("the relay sent too much at once"));
                }
                Some(Ok(Message::Close(_)) | Err(_)) | None => return Err(TestError::Closed),
            }
        };
        let message = RelayMessage::from_json(text.as_bytes()).ok();
        match &message {
            Some(RelayMessage::Auth { challenge }) => {
                self.challenge = Some(challenge.clone().into_owned());
            }
            Some(RelayMessage::Notice(text)) => self.notice = Some(clean(text)),
            _ => {}
        }
        Ok(message)
    }
}

/// `send` also flushes.
async fn say(stream: &mut Stream, text: String) -> Result<(), TestError> {
    let sent = stream.send(Message::text(text)).await;
    sent.map_err(|_| TestError::Closed)
}

/// The one place that decides whether an event is a message for this mailbox. The relay
/// chose the event, so nothing about it is true before these checks.
fn open(key: &Keys, mailbox: &PublicKey, event: &Event) -> Option<LockedObject> {
    let mut named = event.tags.iter().filter(|tag| tag.kind() == "p");
    let for_us = named.next()?.content() == Some(mailbox.to_hex().as_str());
    let for_others = named.next().is_some();
    // `verify` computes the ID again and checks the signature on it.
    let ours = event.kind == Kind::GiftWrap && for_us && !for_others && event.verify().is_ok();
    if !ours || event.is_expired() {
        return None;
    }
    let text = nip44::decrypt(key.secret_key(), &event.pubkey, &event.content).ok()?;
    LockedObject::from_bytes(&Base64::decode_vec(&text).ok()?).ok()
}

/// For the text of a refusal or a notice, which the relay chooses.
const LONGEST_REASON: usize = 200;
const BROKEN: TestError = TestError::Protocol("this is not a saved mailbox of a relay");
const CANNOT_SIGN: TestError = TestError::Protocol("the signature could not be made");

fn clean(text: &str) -> String {
    // Letters that nobody sees, and that can turn the direction of the text around them.
    let hidden = |letter: &char| {
        matches!(letter,
            '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{feff}')
    };
    let shown = text
        .chars()
        .filter(|letter| !letter.is_control() && !hidden(letter));
    shown.take(LONGEST_REASON).collect()
}
