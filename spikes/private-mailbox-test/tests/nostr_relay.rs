//! The rules of a real Nostr relay: our own, on this computer. Start it with
//! `servers/up.sh`. What it cannot play, a relay in this file plays.

use base64ct::{Base64, Encoding};
use futures_util::{SinkExt, StreamExt};
use nostr::{
    event::{Event, EventBuilder, FinalizeEvent, Kind, Tag},
    key::{Keys, PublicKey},
    nips::{
        nip42::ClientAuthentication,
        nip44::{self, Version},
    },
    types::{RelayUrl, Timestamp},
};
use private_mailbox_test::{
    TestError,
    object::{LockedObject, ReaderSecretKey, lock, unlock},
    path::{Address, Duplex, Path},
    relay::{
        ANSWER_LIMIT, Asked, LARGEST_ANSWER, LONGEST_CHALLENGE, MOST_EVENTS, Prepared,
        RelayConnection, RelayDropOff, RelayMailbox,
    },
    servers,
};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Mutex as Turn, watch},
    task::JoinHandle,
    time::{sleep, timeout},
};
use tokio_tungstenite::{WebSocketStream, accept_async, client_async, tungstenite::Message};

/// Our relay takes no longer message, and says so in `servers/relay.toml`.
const RELAY_LIMIT: usize = 131_072;
/// The size of one of our messages on the wire, in every case.
const MESSAGE_BYTES: usize = 27_851;

/// Our relay sometimes gives no answer to a question when several connections ask at
/// once. With one connection alone we never saw it. So each test that asks our relay
/// something waits for its turn.
static OUR_RELAY: Turn<()> = Turn::const_new(());

fn now() -> u64 {
    Timestamp::now().as_secs()
}

fn in_an_hour() -> u64 {
    now() + 3600
}

fn new_mailbox() -> RelayMailbox {
    let relay = servers::relay_loopback().unwrap();
    RelayMailbox::new(relay, servers::relay_login().unwrap())
}

/// For a relay that we play. Our calls take only the login and the key from it.
fn fake_mailbox() -> RelayMailbox {
    RelayMailbox {
        login: RelayUrl::parse("ws://fake.example/").unwrap(),
        ..new_mailbox()
    }
}

/// Any bytes of the right size. The relay cannot tell the difference.
fn object(byte: u8) -> LockedObject {
    LockedObject::from_bytes(&[byte; 15_000]).unwrap()
}

async fn connect() -> RelayConnection {
    connect_to(&servers::relay_loopback().unwrap())
        .await
        .unwrap()
}

async fn connect_to(relay: &Address) -> Result<RelayConnection, TestError> {
    RelayConnection::connect(&Path::Loopback, relay).await
}

/// Each visitor has a connection of its own, as in real use.
async fn leave(to: &RelayMailbox, byte: u8) -> nostr::event::EventId {
    connect()
        .await
        .drop_off(&to.keys.public_key(), &object(byte), in_an_hour())
        .await
        .unwrap()
}

/// The first bytes of what the owner finds, in order, and how much was ignored.
async fn found(mailbox: &RelayMailbox) -> (Vec<u8>, usize) {
    let mut owner = connect().await;
    let mut bytes: Vec<_> = owner
        .collect(Some(mailbox), &mailbox.keys.public_key())
        .await
        .unwrap()
        .iter()
        .map(|(_, object)| object.as_bytes()[0])
        .collect();
    bytes.sort_unstable();
    (bytes, owner.ignored())
}

fn is_refused<T>(result: Result<T, TestError>, reason: &str) -> bool {
    matches!(result, Err(TestError::Refused(text)) if text == reason)
}

fn is_protocol<T>(result: Result<T, TestError>) -> bool {
    matches!(result, Err(TestError::Protocol(_)))
}

/// Another program: a WebSocket and nothing else. It asks what our client never
/// would.
struct Raw {
    socket: WebSocketStream<Box<dyn Duplex>>,
    asked: usize,
}

impl Raw {
    async fn connect(login: Option<&Keys>) -> Self {
        let relay = servers::relay_loopback().unwrap();
        let stream = Path::Loopback.open(&relay).await.unwrap();
        let (socket, _) = client_async("ws://127.0.0.1/", stream).await.unwrap();
        let mut raw = Self { socket, asked: 0 };
        let challenge = raw.hear().await;
        assert_eq!(challenge[0], "AUTH");
        if let Some(keys) = login {
            let challenge = challenge[1].as_str().unwrap();
            let event = ClientAuthentication::new(challenge, servers::relay_login().unwrap())
                .finalize(keys)
                .unwrap();
            raw.say(&json!(["AUTH", event])).await;
            assert_eq!(raw.hear().await, json!(["OK", event.id, true, ""]));
        }
        raw
    }

    async fn say(&mut self, message: &Value) {
        let message = Message::text(message.to_string());
        self.socket.send(message).await.unwrap();
    }

    async fn hear(&mut self) -> Value {
        let limit = Duration::from_secs(10);
        let message = timeout(limit, self.socket.next()).await.unwrap();
        serde_json::from_str(message.unwrap().unwrap().to_text().unwrap()).unwrap()
    }

    /// Starts a question and gives everything that the relay had, for any question.
    async fn ask(&mut self, filter: &Value) -> Vec<Value> {
        self.asked += 1;
        let name = self.asked.to_string();
        self.say(&json!(["REQ", name, filter])).await;
        let mut events = Vec::new();
        loop {
            let answer = self.hear().await;
            if answer == json!(["EOSE", name]) {
                return events;
            }
            assert_eq!(answer[0], "EVENT", "{answer}");
            events.push(answer[2].clone());
        }
    }
}

type Socket = WebSocketStream<TcpStream>;

/// A relay that we play. `play` gets the socket of its only visitor, and the
/// connection ends when it returns.
async fn fake<F>(play: impl FnOnce(Socket) -> F) -> (Address, impl Future<Output = F::Output>)
where
    F: Future,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = Address {
        host: "127.0.0.1".to_owned(),
        port: listener.local_addr().unwrap().port(),
    };
    let task = async move {
        let (stream, _) = listener.accept().await.unwrap();
        play(accept_async(stream).await.unwrap()).await
    };
    (relay, task)
}

/// The next message of the visitor, or `None` at the end.
async fn next(socket: &mut Socket) -> Option<Value> {
    match socket.next().await? {
        Ok(Message::Text(text)) => Some(serde_json::from_str(&text).unwrap()),
        _ => None,
    }
}

async fn tell(socket: &mut Socket, message: Value) {
    socket.send(Message::text(message.to_string())).await.ok();
}

/// Waits until the visitor leaves. If the visitor should run out of time, the clock
/// jumps ahead. It must not jump in the other cases: an answer can still be on its way.
async fn say_nothing<T>(socket: &mut Socket, outcome: &Result<T, TestError>) {
    let out_of_time = matches!(outcome, Err(TestError::Closed | TestError::Uncertain));
    if out_of_time {
        tokio::time::pause();
    }
    while next(socket).await.is_some() {}
    if out_of_time {
        tokio::time::resume();
    }
}

#[tokio::test]
async fn round_trip() {
    let _turn = OUR_RELAY.lock().await;
    let reader = ReaderSecretKey::generate();
    let sent = lock(&reader.public(), b"invented text").unwrap();

    // Each step uses only what another process could have saved.
    let mailbox = new_mailbox();
    let saved = mailbox.to_bytes().unwrap();
    let card = mailbox.drop_off().to_bytes().unwrap();
    assert_eq!(found(&mailbox).await, (vec![], 0));
    drop(mailbox);

    let to = RelayDropOff::from_bytes(&card).unwrap();
    let mut visitor = connect_to(&to.relay).await.unwrap();
    let id = visitor
        .drop_off(&to.mailbox, &sent, in_an_hour())
        .await
        .unwrap();
    drop(visitor);

    let mailbox = RelayMailbox::from_bytes(&saved).unwrap();
    assert_eq!(mailbox.keys.public_key(), to.mailbox);
    // It stays after it was collected, also for a later connection.
    for _ in 0..2 {
        let mut owner = connect_to(&mailbox.relay).await.unwrap();
        for _ in 0..2 {
            let received = owner.collect(Some(&mailbox), &to.mailbox).await.unwrap();
            assert_eq!(received.len(), 1);
            assert_eq!(received[0].0, id);
            assert_eq!(received[0].1.as_bytes(), sent.as_bytes());
            assert_eq!(unlock(&reader, &received[0].1).unwrap(), b"invented text");
            assert_eq!(owner.ignored(), 0);
        }
    }
}

#[tokio::test]
async fn strangers_see_nothing() {
    let _turn = OUR_RELAY.lock().await;
    let mailbox = new_mailbox();
    let public = mailbox.keys.public_key();
    let message = Prepared::new(&public, &object(1), in_an_hour()).unwrap();
    let sent = event_of(&message);
    connect().await.send(&message).await.unwrap();

    let questions = [
        ("mailbox", json!({"#p": [public]})),
        ("kind", json!({"kinds": [1059]})),
        ("both", json!({"kinds": [1059], "#p": [public]})),
        ("event ID", json!({"ids": [sent.id]})),
        ("one-time key", json!({"authors": [sent.pubkey]})),
        ("anything", json!({})),
    ];
    let wrapped = |events: Vec<Value>| -> Vec<Value> {
        let kind = |event: &Value| event["kind"] == 1059;
        events.into_iter().filter(kind).collect()
    };
    let stranger = new_mailbox();
    for login in [None, Some(&stranger.keys)] {
        let mut raw = Raw::connect(login).await;
        // Our relay does not know this request, so it gives no number.
        raw.say(&json!(["COUNT", "count", questions[2].1])).await;
        let answer = raw.hear().await;
        assert_eq!(answer, json!(["NOTICE", "could not parse command"]));
        for (name, question) in &questions {
            let seen = wrapped(raw.ask(question).await);
            assert_eq!(seen, Vec::<Value>::new(), "{name}");
        }
    }
    // Each question does find the message if its owner asks. And the owner sees
    // nobody else's.
    let mut raw = Raw::connect(Some(&mailbox.keys)).await;
    for (name, question) in &questions {
        let seen = wrapped(raw.ask(question).await);
        assert_eq!(seen, [json!(sent)], "{name}");
    }

    // The same through our client. `ignored` shows that nothing came at all.
    let mut nobody = connect().await;
    assert!(nobody.collect(None, &public).await.unwrap().is_empty());
    assert_eq!(nobody.ignored(), 0);
    let mut other = connect().await;
    let seen = other.collect(Some(&stranger), &public).await.unwrap();
    assert!(seen.is_empty());
    assert_eq!(other.ignored(), 0);
}

#[tokio::test]
async fn a_waiting_stranger_sees_no_new_message() {
    let _turn = OUR_RELAY.lock().await;
    let mailbox = new_mailbox();
    let filter = json!({"kinds": [1059], "#p": [mailbox.keys.public_key()]});
    let mut waiting = Vec::new();
    for login in [None, Some(&Keys::generate()), Some(&mailbox.keys)] {
        let mut raw = Raw::connect(login).await;
        assert!(raw.ask(&filter).await.is_empty());
        waiting.push(raw);
    }
    let id = leave(&mailbox, 1).await;
    // The relay tells the owner, so it had the time to tell the strangers.
    let mut owner = waiting.pop().unwrap();
    assert_eq!(owner.hear().await[2]["id"], json!(id));
    let nothing = json!({"ids": ["00".repeat(32)]});
    for mut stranger in waiting {
        // `ask` would give the new message too.
        assert!(stranger.ask(&nothing).await.is_empty());
    }
}

/// The relay gives a definite "no" to a message that has expired already.
#[tokio::test]
async fn refusal_is_reported() {
    let _turn = OUR_RELAY.lock().await;
    let mailbox = new_mailbox();
    let public = mailbox.keys.public_key();
    let mut visitor = connect().await;
    // Rounded up to the full hour, this is still over.
    let result = visitor.drop_off(&public, &object(1), now() - 3600).await;
    assert!(is_refused(result, "invalid: The event has already expired"));
    // A "no" is an answer, so the connection still works.
    visitor
        .drop_off(&public, &object(2), in_an_hour())
        .await
        .unwrap();
    assert_eq!(found(&mailbox).await, (vec![2], 0));
}

/// This is not `Refused`, because our relay does not answer "no" to a message that is
/// too long. It sends a notice that names no message, and cuts the connection.
#[tokio::test]
async fn a_message_over_the_limit_is_uncertain() {
    let _turn = OUR_RELAY.lock().await;
    let mailbox = new_mailbox();
    let mut visitor = connect().await;
    let longest = Prepared::of_size(&mailbox, RELAY_LIMIT, in_an_hour()).unwrap();
    assert_eq!(longest.as_text().len(), RELAY_LIMIT);
    visitor.send(&longest).await.unwrap();
    assert_eq!(visitor.notice(), None);

    let longer = Prepared::of_size(&mailbox, RELAY_LIMIT + 1, in_an_hour()).unwrap();
    assert_eq!(visitor.send(&longer).await, Err(TestError::Uncertain));
    let notice = visitor.notice().unwrap();
    assert_eq!(notice, "message too large (131073 > 131072)");

    // Anyone can leave the longest one. It must not block the messages beside it.
    leave(&mailbox, 3).await;
    assert_eq!(found(&mailbox).await, (vec![3], 1));
}

#[tokio::test]
async fn a_message_disappears_when_it_expires() {
    let _turn = OUR_RELAY.lock().await;
    let mailbox = new_mailbox();
    let public = mailbox.keys.public_key();
    leave(&mailbox, 1).await;
    let soon = now() + 4;
    // Our client asks for a full hour only, so another program sends this one.
    let signer = Keys::generate();
    let tags = json!([["p", public], ["expiration", soon.to_string()]]);
    let locked = content(&signer, &public, &[2; 15_000]);
    let short_lived = event(&signer, 1059, tags, &locked);
    let mut visitor = Raw::connect(None).await;
    visitor.say(&json!(["EVENT", short_lived])).await;
    assert_eq!(visitor.hear().await[2], true);
    assert_eq!(found(&mailbox).await, (vec![1, 2], 0));
    while now() <= soon + 1 {
        sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(found(&mailbox).await, (vec![1], 0));
}

#[tokio::test]
async fn a_message_says_no_more_than_it_must() {
    let mailbox = new_mailbox();
    let public = mailbox.keys.public_key();
    let before = now();
    // Always a full hour, and never earlier than we asked for. The exact time would
    // show when the message was made.
    let hour = before - before % 3600;
    let asked = [
        (hour, hour),
        (hour + 1, hour + 3600),
        (hour + 3599, hour + 3600),
    ];
    let messages = asked.map(|(expires, _)| Prepared::new(&public, &object(1), expires).unwrap());
    let measured = Prepared::of_size(&mailbox, 600, hour + 1).unwrap();
    let tags = json!([["p", public], ["expiration", (hour + 3600).to_string()]]);
    assert_eq!(json!(event_of(&measured).tags), tags);
    assert!(is_protocol(Prepared::new(&public, &object(1), u64::MAX)));

    let events: Vec<_> = messages.iter().map(event_of).collect();
    for ((message, event), (_, expires)) in messages.iter().zip(&events).zip(asked) {
        event.verify().unwrap();
        assert_eq!(message.id(), event.id);
        assert_eq!(message.as_text().len(), MESSAGE_BYTES);
        assert_eq!(event.kind, Kind::GiftWrap);
        assert_eq!(
            json!(event.tags),
            json!([["p", public], ["expiration", expires.to_string()]])
        );
        let created = event.created_at.as_secs();
        assert_eq!(created % 3600, 0);
        assert!(created <= now() && created + 3600 > before);
    }
    // Two messages with the same content have nothing else in common.
    assert_ne!(events[0].pubkey, events[1].pubkey);
    assert_ne!(events[0].content, events[1].content);
}

fn event_of(message: &Prepared) -> Event {
    let text: Value = serde_json::from_str(message.as_text()).unwrap();
    assert_eq!(text[0], "EVENT");
    serde_json::from_value(text[1].clone()).unwrap()
}

/// Any event that a stranger can make.
fn event(signer: &Keys, kind: u16, tags: Value, content: &str) -> Event {
    let tags: Vec<Vec<String>> = serde_json::from_value(tags).unwrap();
    EventBuilder::new(Kind::from(kind), content)
        .tags(tags.into_iter().map(|tag| Tag::parse(tag).unwrap()))
        .finalize(signer)
        .unwrap()
}

fn content(signer: &Keys, to: &PublicKey, bytes: &[u8]) -> String {
    let text = Base64::encode_string(bytes);
    nip44::encrypt(signer.secret_key(), to, text, Version::V2).unwrap()
}

/// A lying relay. Every line is one that a check of ours has to stop alone.
#[tokio::test]
async fn foreign_or_changed_messages_are_ignored() {
    let mailbox = fake_mailbox();
    let (public, other, signer) = (
        mailbox.keys.public_key(),
        Keys::generate().public_key(),
        Keys::generate(),
    );
    let good = |byte: u8| content(&signer, &public, &[byte; 15_000]);
    let ours = json!([["p", public], ["expiration", "9999999999"]]);
    let valid = event(&signer, 1059, ours.clone(), &good(1));
    let changed = |field: &str, value: Value| {
        let mut event = json!(event(&signer, 1059, ours.clone(), &good(2)));
        event[field] = value;
        event
    };
    let mut wrong_byte = good(3);
    wrong_byte.replace_range(
        100..101,
        if &wrong_byte[100..101] == "A" {
            "B"
        } else {
            "A"
        },
    );
    let elsewhere = event(&signer, 1059, json!([["p", other]]), &good(4));
    let twice = json!([["p", public], ["p", other]]);

    let lies = [
        ("for another mailbox", json!(elsewhere)),
        ("a changed byte", changed("content", json!(wrong_byte))),
        ("another's ID", changed("id", json!(valid.id))),
        ("another's signature", changed("sig", json!(valid.sig))),
        ("another signer", changed("pubkey", json!(other))),
        ("another time", changed("created_at", json!(1))),
        ("our name put on it", {
            let mut event = json!(elsewhere);
            event["tags"] = ours.clone();
            event
        }),
        (
            "for us and another",
            json!(event(&signer, 1059, twice, &good(5))),
        ),
        (
            "for nobody",
            json!(event(&signer, 1059, json!([]), &good(6))),
        ),
        (
            "another kind",
            json!(event(&signer, 1060, ours.clone(), &good(7))),
        ),
        ("for another reader", {
            let locked = content(&signer, &other, &[8; 15_000]);
            json!(event(&signer, 1059, ours.clone(), &locked))
        }),
        ("too short", {
            let short = content(&signer, &public, &[9; 14_999]);
            json!(event(&signer, 1059, ours.clone(), &short))
        }),
        ("two of them", {
            let two = content(&signer, &public, &[10; 30_000]);
            json!(event(&signer, 1059, ours.clone(), &two))
        }),
        (
            "not locked",
            json!(event(&signer, 1059, ours.clone(), "hello")),
        ),
        ("no event at all", json!({"id": 5})),
        ("expired", {
            let past = (now() - 1).to_string();
            let tags = json!([["p", public], ["expiration", past]]);
            json!(event(&signer, 1059, tags, &good(11)))
        }),
        ("the good one again", json!(valid)),
    ];
    let valid = json!(valid);
    let (mailbox, valid) = (&mailbox, &valid);
    let collect = async |events: &[&Value]| {
        let (relay, play) = fake(|mut socket| async move {
            let asked = next(&mut socket).await.unwrap();
            for event in events {
                tell(&mut socket, json!(["EVENT", asked[1], event])).await;
            }
            // This one does not belong to the question.
            tell(&mut socket, json!(["EVENT", "another", valid])).await;
            tell(&mut socket, json!(["EOSE", asked[1]])).await;
            while next(&mut socket).await.is_some() {}
        })
        .await;
        let visit = async {
            let mut owner = connect_to(&relay).await.unwrap();
            let found = owner.collect(Some(mailbox), &public).await.unwrap();
            (found, owner.ignored())
        };
        tokio::join!(play, visit).1
    };
    for (name, lie) in &lies[..lies.len() - 1] {
        let (found, ignored) = collect(&[lie]).await;
        assert!(found.is_empty(), "{name}");
        assert_eq!(ignored, 2, "{name}");
    }
    // The good one is found among them, and once.
    let mut all = vec![valid];
    all.extend(lies.iter().map(|(_, lie)| lie));
    let (found, ignored) = collect(&all).await;
    assert_eq!(found.len(), 1);
    assert_eq!(json!(found[0].0), valid["id"]);
    assert_eq!(found[0].1.as_bytes(), &[1; 15_000]);
    assert_eq!(ignored, lies.len() + 1);
}

/// "Nothing there" needs the relay's own word that this was all.
#[tokio::test]
async fn only_the_end_of_the_list_means_empty() {
    type Lie = fn(&Value) -> Vec<Value>;
    let closed = Err(TestError::Closed);
    let refused = |text: &str| Err(TestError::Refused(text.to_owned()));
    let cases: [(&str, Lie, Result<usize, TestError>); 7] = [
        ("the end", |id| vec![json!(["EOSE", id])], Ok(0)),
        ("silence", |_| vec![], closed.clone()),
        (
            "another end",
            |_| vec![json!(["EOSE", "x"])],
            closed.clone(),
        ),
        (
            "a notice",
            |_| vec![json!(["NOTICE", "nothing here"])],
            closed.clone(),
        ),
        (
            "an OK",
            |_| vec![json!(["OK", "00".repeat(32), true, ""])],
            closed,
        ),
        (
            "closed",
            |id| {
                // The last ones turn the direction of the text around, or are not seen.
                let text =
                    "error: \u{1b}[31mno\n\u{202e}, \u{2066}\u{200f}\u{61c}\u{200b}really\u{feff}";
                vec![json!(["CLOSED", id, text])]
            },
            refused("error: [31mno, really"),
        ),
        (
            "closed for want of a login",
            |id| vec![json!(["CLOSED", id, "auth-required: log in"])],
            refused("auth-required: log in"),
        ),
    ];
    let mailbox = fake_mailbox();
    let public = mailbox.keys.public_key();
    for (name, lie, outcome) in &cases {
        for ends in [false, true] {
            let (relay, play) = fake(|mut socket| async move {
                let asked = next(&mut socket).await.unwrap();
                for answer in lie(&asked[1]) {
                    tell(&mut socket, answer).await;
                }
                if !ends {
                    say_nothing(&mut socket, outcome).await;
                }
            })
            .await;
            let visit = async {
                let mut owner = connect_to(&relay).await.unwrap();
                let result = owner.collect(Some(&mailbox), &public).await;
                result.map(|found| found.len())
            };
            let result = tokio::join!(play, visit).1;
            assert_eq!(result, *outcome, "{name}, connection ends: {ends}");
        }
    }
}

/// Neither many messages, nor a huge one, nor endless talk can hold the client.
#[tokio::test]
async fn a_relay_cannot_send_without_end() {
    #[derive(Clone, Copy, Debug)]
    enum Flood {
        AsManyAsAllowed,
        OneMore,
        HugeMessage,
        EndlessTalk,
    }
    let mailbox = fake_mailbox();
    let public = mailbox.keys.public_key();
    let junk = event(&mailbox.keys, 1, json!([]), "junk");
    for (flood, outcome) in [
        (Flood::AsManyAsAllowed, Ok(MOST_EVENTS)),
        (
            Flood::OneMore,
            Err(TestError::TooMany {
                most: MOST_EVENTS,
                opened: 0,
            }),
        ),
        (
            Flood::HugeMessage,
            Err(TestError::Protocol("the relay sent too much at once")),
        ),
        (Flood::EndlessTalk, Err(TestError::Closed)),
    ] {
        let junk = &junk;
        let (relay, play) = fake(|mut socket| async move {
            let asked = next(&mut socket).await.unwrap();
            // The relay need not send more than we would take.
            assert_eq!(asked[2]["limit"], MOST_EVENTS + 1);
            match flood {
                Flood::AsManyAsAllowed | Flood::OneMore => {
                    let more = usize::from(matches!(flood, Flood::OneMore));
                    for _ in 0..MOST_EVENTS + more {
                        tell(&mut socket, json!(["EVENT", asked[1], junk])).await;
                    }
                }
                Flood::HugeMessage => {
                    tell(&mut socket, json!(["NOTICE", "x".repeat(LARGEST_ANSWER)])).await;
                }
                Flood::EndlessTalk => {
                    tokio::time::pause();
                    for _ in 0..2 * ANSWER_LIMIT.as_secs() {
                        sleep(Duration::from_secs(1)).await;
                        tell(&mut socket, json!(["NOTICE", "wait"])).await;
                    }
                }
            }
            tell(&mut socket, json!(["EOSE", asked[1]])).await;
            while next(&mut socket).await.is_some() {}
        })
        .await;
        let visit = async {
            let mut owner = connect_to(&relay).await.unwrap();
            let result = owner.collect(Some(&mailbox), &public).await;
            result.map(|found| found.len() + owner.ignored())
        };
        let result = tokio::join!(play, visit).1;
        assert_eq!(result, outcome, "{flood:?}");
    }
}

/// Real messages on our own relay. Everybody with the card can do this, and the owner
/// must be able to tell it from a broken relay and from an empty mailbox.
#[tokio::test]
async fn a_stranger_can_fill_a_mailbox() {
    let _turn = OUR_RELAY.lock().await;
    let mailbox = new_mailbox();
    let public = mailbox.keys.public_key();
    leave(&mailbox, 1).await;
    let mut stranger = connect().await;
    for _ in 1..MOST_EVENTS {
        let junk = Prepared::of_size(&mailbox, 600, in_an_hour()).unwrap();
        stranger.send(&junk).await.unwrap();
    }
    assert_eq!(found(&mailbox).await, (vec![1], MOST_EVENTS - 1));

    let junk = Prepared::of_size(&mailbox, 600, in_an_hour()).unwrap();
    stranger.send(&junk).await.unwrap();
    let mut owner = connect().await;
    let result = owner.collect(Some(&mailbox), &public).await;
    let too_many = TestError::TooMany {
        most: MOST_EVENTS,
        opened: 1,
    };
    assert_eq!(result.err(), Some(too_many));
    // The rest can still be on its way, so the connection is not used again.
    let result = owner.collect(Some(&mailbox), &public).await;
    assert_eq!(result.err(), Some(TestError::Closed));
}

/// "Sent" needs the relay's own OK for this very message, and so does a "no".
/// Everything else is uncertain.
#[tokio::test]
async fn only_the_right_answer_counts() {
    type Lie = fn(&Value) -> Vec<Value>;
    let other = "00".repeat(32);
    let ok = Ok(());
    let unsure = Err(TestError::Uncertain);
    let long = format!("blocked: {}", "x".repeat(191));
    let cases: [(&str, Lie, &Result<(), TestError>); 14] = [
        ("yes", |id| vec![json!(["OK", id, true, ""])], &ok),
        (
            "yes again",
            |id| vec![json!(["OK", id, true, "duplicate: have it"])],
            &ok,
        ),
        (
            "talk and then yes",
            |id| {
                vec![
                    json!(["AUTH", "invented challenge"]),
                    json!(["NOTICE", "wait"]),
                    json!(["OK", "00".repeat(32), false, "error: other"]),
                    json!(["OK", id, true, ""]),
                ]
            },
            &ok,
        ),
        (
            "no",
            |id| vec![json!(["OK", id, false, "blocked: go\u{7} away\r\n"])],
            &Err(TestError::Refused("blocked: go away".to_owned())),
        ),
        (
            "a long no",
            |id| {
                let long = "x".repeat(100_000);
                vec![json!(["OK", id, false, format!("blocked: {long}")])]
            },
            &Err(TestError::Refused(long)),
        ),
        (
            // The relay may have the message already, so this is not a "no" to it.
            "no, because it is there",
            |id| vec![json!(["OK", id, false, "duplicate: have it"])],
            &unsure,
        ),
        (
            "yes to another",
            |_| vec![json!(["OK", "00".repeat(32), true, ""])],
            &unsure,
        ),
        (
            "no to another",
            |_| vec![json!(["OK", "00".repeat(32), false, "blocked: no"])],
            &unsure,
        ),
        ("a notice", |_| vec![json!(["NOTICE", "OK"])], &unsure),
        (
            "neither yes nor no",
            |id| vec![json!(["OK", id, "true", ""])],
            &unsure,
        ),
        ("another word", |id| vec![json!(["YES", id, true])], &unsure),
        ("the end of a list", |id| vec![json!(["EOSE", id])], &unsure),
        (
            "closed",
            |id| vec![json!(["CLOSED", id, "error: no"])],
            &unsure,
        ),
        ("silence", |_| vec![], &unsure),
    ];
    assert_eq!(other.len(), 64);
    let to = Keys::generate().public_key();
    let message = Prepared::new(&to, &object(1), in_an_hour()).unwrap();
    for (name, lie, outcome) in cases {
        for ends in [false, true] {
            let (relay, play) = fake(|mut socket| async move {
                let sent = next(&mut socket).await.unwrap();
                for answer in lie(&sent[1]["id"]) {
                    tell(&mut socket, answer).await;
                }
                if !ends {
                    say_nothing(&mut socket, outcome).await;
                }
            })
            .await;
            let visit = async {
                let mut visitor = connect_to(&relay).await.unwrap();
                visitor.send(&message).await
            };
            let result = tokio::join!(play, visit).1;
            assert_eq!(result, *outcome, "{name}, connection ends: {ends}");
        }
    }
}

/// A login would show the relay who the visitor is. NIP-59 suggests one with the
/// visitor's real key. We never do it.
#[tokio::test]
async fn a_visitor_never_logs_in() {
    let to = Keys::generate().public_key();
    let (relay, play) = fake(|mut socket| async move {
        tell(&mut socket, json!(["AUTH", "invented challenge"])).await;
        let sent = next(&mut socket).await.unwrap();
        let no = json!(["OK", sent[1]["id"], false, "auth-required: log in"]);
        tell(&mut socket, no).await;
        let mut heard = vec![sent[0].clone()];
        while let Some(more) = next(&mut socket).await {
            heard.push(more[0].clone());
        }
        heard
    })
    .await;
    let visit = async {
        let mut visitor = connect_to(&relay).await.unwrap();
        visitor.drop_off(&to, &object(1), in_an_hour()).await
    };
    let (heard, result) = tokio::join!(play, visit);
    assert!(is_refused(result, "auth-required: log in"));
    assert_eq!(heard, ["EVENT"]);
}

/// The common flow of NIP-42, and what is in the login.
#[tokio::test]
async fn the_owner_logs_in_only_with_the_given_key() {
    let mailbox = fake_mailbox();
    let public = mailbox.keys.public_key();
    let sent = event_of(&Prepared::new(&public, &object(1), in_an_hour()).unwrap());
    for (as_owner, says_yes) in [
        (None, true),
        (Some(&mailbox), true),
        (Some(&mailbox), false),
    ] {
        let sent = &sent;
        let (relay, play) = fake(|mut socket| async move {
            let (mut logins, mut names) = (Vec::new(), HashSet::new());
            while let Some(heard) = next(&mut socket).await {
                if heard[0] == "REQ" {
                    // Or a late answer could count for the next question.
                    assert!(names.insert(heard[1].to_string()));
                }
                match heard[0].as_str().unwrap() {
                    "REQ" if logins.is_empty() => {
                        tell(&mut socket, json!(["AUTH", "invented challenge"])).await;
                        let no = json!(["CLOSED", heard[1], "auth-required: log in"]);
                        tell(&mut socket, no).await;
                    }
                    "REQ" => {
                        tell(&mut socket, json!(["EVENT", heard[1], sent])).await;
                        tell(&mut socket, json!(["EOSE", heard[1]])).await;
                    }
                    "AUTH" => {
                        let id = heard[1]["id"].clone();
                        tell(&mut socket, json!(["OK", id, says_yes, "restricted: no"])).await;
                        logins.push(heard[1].clone());
                    }
                    word => assert_eq!(word, "CLOSE"),
                }
            }
            logins
        })
        .await;
        let visit = async {
            let mut owner = connect_to(&relay).await.unwrap();
            let result = owner.collect(as_owner, &public).await;
            result.map(|found| found.len())
        };
        let (logins, result) = tokio::join!(play, visit);
        let Some(mailbox) = as_owner else {
            assert!(is_refused(result, "auth-required: log in"));
            assert!(logins.is_empty());
            continue;
        };
        if says_yes {
            assert_eq!(result, Ok(1));
        } else {
            assert!(is_refused(result, "restricted: no"));
        }
        assert_eq!(logins.len(), 1);
        let login: Event = serde_json::from_value(logins[0].clone()).unwrap();
        login.verify().unwrap();
        assert_eq!(login.pubkey, mailbox.keys.public_key());
        assert_eq!(login.kind, Kind::Authentication);
        // The setting of this mailbox, and not the address that we connected to.
        assert_eq!(
            json!(login.tags),
            json!([
                ["challenge", "invented challenge"],
                ["relay", "ws://fake.example/"]
            ])
        );
        assert!(now() - login.created_at.as_secs() < 60);
    }
}

/// A relay can give an empty list and never ask for a login. Then the list may be wrong,
/// and the caller must be able to see that.
#[tokio::test]
async fn an_empty_list_without_a_login_can_be_told_apart() {
    let mailbox = fake_mailbox();
    let (relay, play) = fake(|mut socket| async move {
        let asked = next(&mut socket).await.unwrap();
        tell(&mut socket, json!(["EOSE", asked[1]])).await;
        while next(&mut socket).await.is_some() {}
    })
    .await;
    let public = mailbox.keys.public_key();
    let visit = async {
        let mut owner = connect_to(&relay).await.unwrap();
        assert!(!owner.logged_in());
        let found = owner.collect(Some(&mailbox), &public).await.unwrap();
        assert!(found.is_empty() && !owner.logged_in());
    };
    tokio::join!(play, visit);

    let _turn = OUR_RELAY.lock().await;
    let ours = new_mailbox();
    let public = ours.keys.public_key();
    for (as_owner, logged_in) in [(Some(&ours), true), (None, false)] {
        let mut owner = connect().await;
        let found = owner.collect(as_owner, &public).await.unwrap();
        assert!(found.is_empty());
        assert_eq!(owner.logged_in(), logged_in);
    }
}

/// We sign a challenge with the mailbox key, and the relay chooses it.
#[tokio::test]
async fn a_huge_challenge_is_not_signed() {
    for (size, signed) in [(LONGEST_CHALLENGE, true), (LONGEST_CHALLENGE + 1, false)] {
        let mailbox = fake_mailbox();
        let public = mailbox.keys.public_key();
        let (relay, play) = fake(|mut socket| async move {
            let asked = next(&mut socket).await.unwrap();
            tell(&mut socket, json!(["AUTH", "x".repeat(size)])).await;
            tell(&mut socket, json!(["EOSE", asked[1]])).await;
            let mut logins = 0;
            while let Some(heard) = next(&mut socket).await {
                match heard[0].as_str().unwrap() {
                    "AUTH" => {
                        logins += 1;
                        tell(&mut socket, json!(["OK", heard[1]["id"], true, ""])).await;
                    }
                    "REQ" => tell(&mut socket, json!(["EOSE", heard[1]])).await,
                    word => assert_eq!(word, "CLOSE"),
                }
            }
            logins
        })
        .await;
        let visit = async {
            let mut owner = connect_to(&relay).await.unwrap();
            owner.collect(Some(&mailbox), &public).await
        };
        let (logins, result) = tokio::join!(play, visit);
        assert_eq!(logins, usize::from(signed), "{size}");
        assert_eq!(result.is_ok(), signed, "{size}");
        assert!(signed || is_protocol(result));
    }

    // A visitor never logs in, so for a visitor it changes nothing.
    let to = Keys::generate().public_key();
    let (relay, play) = fake(|mut socket| async move {
        tell(
            &mut socket,
            json!(["AUTH", "x".repeat(LONGEST_CHALLENGE + 1)]),
        )
        .await;
        let sent = next(&mut socket).await.unwrap();
        tell(&mut socket, json!(["OK", sent[1]["id"], true, ""])).await;
    })
    .await;
    let visit = async {
        let mut visitor = connect_to(&relay).await.unwrap();
        visitor.drop_off(&to, &object(1), in_an_hour()).await
    };
    assert_eq!(tokio::join!(play, visit).1.err(), None);
}

/// Our relay hides a mailbox without saying so. So a login that fails must not look
/// like an empty mailbox.
#[tokio::test]
async fn a_failed_login_is_not_an_empty_mailbox() {
    let _turn = OUR_RELAY.lock().await;
    let mut mailbox = new_mailbox();
    leave(&mailbox, 1).await;
    // The address that we really connect to, which this relay does not accept.
    mailbox.login = RelayUrl::parse("ws://127.0.0.1:18080/").unwrap();
    let mut owner = connect_to(&mailbox.relay).await.unwrap();
    let result = owner
        .collect(Some(&mailbox), &mailbox.keys.public_key())
        .await;
    assert!(is_refused(
        result,
        "restricted: authentication error: Invalid AUTH message"
    ));
    mailbox.login = servers::relay_login().unwrap();
    assert_eq!(found(&mailbox).await, (vec![1], 0));
}

#[tokio::test]
async fn one_connection_has_one_purpose() {
    let _turn = OUR_RELAY.lock().await;
    let (first, second) = (new_mailbox(), new_mailbox());
    let (a, b) = (first.keys.public_key(), second.keys.public_key());

    let mut visitor = connect().await;
    visitor
        .drop_off(&a, &object(1), in_an_hour())
        .await
        .unwrap();
    let other = visitor.drop_off(&b, &object(1), in_an_hour()).await;
    assert!(is_protocol(other));
    // A login here would tell the relay that the visitor is the owner.
    assert!(is_protocol(visitor.collect(Some(&first), &a).await));
    assert!(is_protocol(visitor.ask_to_erase_mailbox(&first).await));
    visitor
        .drop_off(&a, &object(2), in_an_hour())
        .await
        .unwrap();

    let mut owner = connect().await;
    owner.collect(Some(&first), &a).await.unwrap();
    assert!(is_protocol(owner.collect(Some(&second), &b).await));
    assert!(is_protocol(owner.collect(Some(&second), &a).await));
    // It would still be logged in.
    assert!(is_protocol(owner.collect(None, &a).await));
    assert!(is_protocol(owner.drop_off(&a, &object(3), 1).await));
    assert!(is_protocol(owner.ask_to_erase_mailbox(&second).await));
    assert!(is_protocol(owner.ask_to_delete(&first, &[]).await));
    assert_eq!(owner.collect(Some(&first), &a).await.unwrap().len(), 2);
    assert_eq!(found(&first).await, (vec![1, 2], 0));
    assert_eq!(found(&second).await, (vec![], 0));
}

/// What the proxy does with the bytes of a visitor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Proxy {
    Passes,
    /// The relay gets the message, and its answer is lost.
    LosesTheAnswer,
    /// The relay gets only the start of the message.
    CutsTheMessage,
    /// The connection ends at the first byte. The relay gets nothing.
    LosesTheMessage,
    /// Nothing passes, and the connection stays open.
    SaysNothing,
}

struct Proxied {
    relay: Address,
    mode: watch::Sender<Proxy>,
    /// Everything that the relay said, as it was on the wire.
    said: Arc<Mutex<Vec<u8>>>,
    _task: JoinHandle<()>,
}

impl Proxied {
    /// Connects, and lets the relay's first words pass before the proxy changes. The
    /// relay sends them by itself.
    async fn connect_and_then(&self, mode: Proxy) -> RelayConnection {
        let visitor = connect_to(&self.relay).await.unwrap();
        let greeted = || {
            let said = self.said.lock().unwrap();
            String::from_utf8_lossy(&said).contains(r#"["AUTH","#)
        };
        while !greeted() {
            sleep(Duration::from_millis(5)).await;
        }
        self.mode.send(mode).unwrap();
        visitor
    }
}

/// One connection to our real relay through a proxy that can cut it.
async fn proxy() -> Proxied {
    let mut relay = servers::relay_loopback().unwrap();
    let real = relay.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    relay.port = listener.local_addr().unwrap().port();
    let (mode, current) = watch::channel(Proxy::Passes);
    let said = Arc::new(Mutex::new(Vec::new()));
    let record = said.clone();
    let task = tokio::spawn(async move {
        let (mut visitor, _) = listener.accept().await.unwrap();
        let mut server = TcpStream::connect((real.host.as_str(), real.port))
            .await
            .unwrap();
        let (mut up, mut down) = ([0; 4096], [0; 4096]);
        loop {
            tokio::select! {
                size = visitor.read(&mut up) => {
                    let size = size.unwrap_or(0);
                    let mode = *current.borrow();
                    match mode {
                        _ if size == 0 => return,
                        Proxy::LosesTheMessage => return,
                        Proxy::SaysNothing => {}
                        Proxy::Passes | Proxy::LosesTheAnswer | Proxy::CutsTheMessage => {
                            server.write_all(&up[..size]).await.unwrap();
                        }
                    }
                    if mode == Proxy::CutsTheMessage {
                        return;
                    }
                }
                size = server.read(&mut down) => {
                    let size = size.unwrap_or(0);
                    if size == 0 || *current.borrow() != Proxy::Passes {
                        return;
                    }
                    record.lock().unwrap().extend(&down[..size]);
                    visitor.write_all(&down[..size]).await.unwrap();
                }
            }
        }
    });
    Proxied {
        relay,
        mode,
        said,
        _task: task,
    }
}

/// After "uncertain" the same bytes can go again, and one message is there.
#[tokio::test]
async fn lost_connection_is_uncertain() {
    let _turn = OUR_RELAY.lock().await;
    for (mode, arrives) in [
        (Proxy::LosesTheAnswer, true),
        (Proxy::CutsTheMessage, false),
        (Proxy::LosesTheMessage, false),
    ] {
        let mailbox = new_mailbox();
        let public = mailbox.keys.public_key();
        let message = Prepared::new(&public, &object(1), in_an_hour()).unwrap();
        let proxy = proxy().await;
        let mut visitor = proxy.connect_and_then(mode).await;
        let result = visitor.send(&message).await;
        assert_eq!(result, Err(TestError::Uncertain), "{mode:?}");
        // The connection is not used again, so now nothing is sent.
        let result = visitor.send(&message).await;
        assert_eq!(result, Err(TestError::Closed), "{mode:?}");

        // This is why the program must not say more than "uncertain".
        let there = found(&mailbox).await.0.len();
        assert_eq!(there, usize::from(arrives), "{mode:?}");
        connect().await.send(&message).await.unwrap();
        assert_eq!(found(&mailbox).await, (vec![1], 0), "{mode:?}");
    }
}

#[tokio::test]
async fn a_silent_relay_is_uncertain_too() {
    let to = Keys::generate().public_key();
    let proxy = proxy().await;
    let mut visitor = proxy.connect_and_then(Proxy::SaysNothing).await;
    // From here on the clock jumps ahead whenever everybody waits.
    tokio::time::pause();
    let result = visitor.drop_off(&to, &object(1), in_an_hour()).await;
    assert_eq!(result, Err(TestError::Uncertain));
}

#[tokio::test]
async fn the_same_event_twice_leaves_one_message() {
    let _turn = OUR_RELAY.lock().await;
    let mailbox = new_mailbox();
    let public = mailbox.keys.public_key();
    let message = Prepared::new(&public, &object(1), in_an_hour()).unwrap();
    let mut visitor = connect().await;
    visitor.send(&message).await.unwrap();
    visitor.send(&message).await.unwrap();
    connect().await.send(&message).await.unwrap();
    assert_eq!(found(&mailbox).await, (vec![1], 0));
    // `drop_off` makes a new event each time, so it is not a retry.
    leave(&mailbox, 1).await;
    leave(&mailbox, 1).await;
    assert_eq!(found(&mailbox).await, (vec![1, 1, 1], 0));
}

/// A late answer must not be taken for the answer to the next request.
#[tokio::test]
async fn a_cancelled_call_ends_the_connection() {
    let mailbox = fake_mailbox();
    let (relay, play) = fake(|mut socket| async move {
        let mut heard = 0;
        while next(&mut socket).await.is_some() {
            heard += 1;
        }
        heard
    })
    .await;
    let visit = async {
        let mut owner = connect_to(&relay).await.unwrap();
        let public = mailbox.keys.public_key();
        let collect = owner.collect(Some(&mailbox), &public);
        assert!(timeout(Duration::from_millis(100), collect).await.is_err());
        let again = owner.collect(Some(&mailbox), &public).await;
        assert_eq!(again.err(), Some(TestError::Closed));
        let asked = owner.ask_to_erase_mailbox(&mailbox).await;
        assert_eq!(asked, Err(TestError::Closed));
    };
    assert_eq!(tokio::join!(play, visit).0, 1);
}

/// It prints what our relay did with the two requests. It fails only if we report
/// another answer than the relay gave. Whether a message is gone is not its answer.
#[tokio::test]
#[allow(clippy::print_stdout)]
async fn delete_requests_are_reported_honestly() {
    let _turn = OUR_RELAY.lock().await;
    let mailbox = new_mailbox();
    let public = mailbox.keys.public_key();
    let id = leave(&mailbox, 1).await;
    leave(&mailbox, 2).await;

    let proxy = proxy().await;
    let mut owner = connect_to(&proxy.relay).await.unwrap();
    // The last OK that was on the wire.
    let answer = || {
        let said = proxy.said.lock().unwrap().clone();
        let said = String::from_utf8_lossy(&said).into_owned();
        let answer = &said[said.rfind(r#"["OK","#).unwrap()..];
        let mut answers = serde_json::Deserializer::from_str(answer).into_iter::<Value>();
        answers.next().unwrap().unwrap()
    };
    let agrees = |asked: &Asked| match (asked, answer()[2].as_bool().unwrap()) {
        (Asked::Accepted, yes) => yes,
        (Asked::Refused(reason), yes) => !yes && answer()[3] == json!(reason),
        (Asked::NoAnswer, _) => false,
    };

    let asked = owner.ask_to_delete(&mailbox, &[id]).await.unwrap();
    assert!(agrees(&asked), "{asked:?}, but {}", answer());
    let left = found(&mailbox).await.0;
    println!("asked to delete message 1: {asked:?}. Still served: {left:?}");

    let asked = owner.ask_to_erase_mailbox(&mailbox).await.unwrap();
    assert!(agrees(&asked), "{asked:?}, but {}", answer());
    let left = found(&mailbox).await.0;
    println!("asked to erase the mailbox: {asked:?}. Still served: {left:?}");

    let mut stranger = Raw::connect(None).await;
    let public = stranger.ask(&json!({"authors": [public]})).await;
    println!(
        "a stranger who knows the mailbox key sees {} requests:",
        public.len()
    );
    for request in public {
        println!("  kind {}, tags {}", request["kind"], request["tags"]);
    }
}

#[tokio::test]
async fn a_request_is_what_the_relay_answered() {
    type Lie = fn(&Value) -> Vec<Value>;
    let cases: [(&str, Lie, Asked); 4] = [
        (
            "yes",
            |id| vec![json!(["OK", id, true, ""])],
            Asked::Accepted,
        ),
        (
            "no",
            |id| vec![json!(["OK", id, false, "blocked: \u{1b}no"])],
            Asked::Refused("blocked: no".to_owned()),
        ),
        (
            "yes to another",
            |_| vec![json!(["OK", "00".repeat(32), true, ""])],
            Asked::NoAnswer,
        ),
        ("silence", |_| vec![], Asked::NoAnswer),
    ];
    let mailbox = fake_mailbox();
    let public = mailbox.keys.public_key();
    let id = Prepared::new(&public, &object(1), 1).unwrap().id();
    for (name, lie, outcome) in cases {
        for erase in [false, true] {
            let (relay, play) = fake(|mut socket| async move {
                let asked = next(&mut socket).await.unwrap();
                for answer in lie(&asked[1]["id"]) {
                    tell(&mut socket, answer).await;
                }
                asked
            })
            .await;
            let visit = async {
                let mut owner = connect_to(&relay).await.unwrap();
                if erase {
                    owner.ask_to_erase_mailbox(&mailbox).await.unwrap()
                } else {
                    owner.ask_to_delete(&mailbox, &[id]).await.unwrap()
                }
            };
            let (request, asked) = tokio::join!(play, visit);
            assert_eq!(asked, outcome, "{name}");
            assert_eq!(request[0], "EVENT");
            let request: Event = serde_json::from_value(request[1].clone()).unwrap();
            request.verify().unwrap();
            assert_eq!(request.pubkey, public);
            assert_eq!(request.created_at.as_secs() % 3600, 0);
            let (kind, tags) = if erase {
                (62, json!([["relay", "ws://fake.example/"]]))
            } else {
                (5, json!([["e", id], ["k", "1059"]]))
            };
            assert_eq!(request.kind.as_u16(), kind);
            assert_eq!(json!(request.tags), tags);
        }
    }
}

/// Nothing was sent, so nothing is uncertain.
#[tokio::test]
async fn a_relay_that_is_not_there_is_closed() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut relay = servers::relay_loopback().unwrap();
    relay.port = listener.local_addr().unwrap().port();
    let accepts = tokio::spawn(async move {
        drop(listener.accept().await.unwrap());
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.read_exact(&mut [0; 16]).await.unwrap();
        let no = b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n";
        stream.write_all(no).await.unwrap();
        let (_silent, _) = listener.accept().await.unwrap();
        tokio::time::pause();
        sleep(2 * ANSWER_LIMIT).await;
    });
    // It ends the connection at once.
    assert_eq!(connect_to(&relay).await.err(), Some(TestError::Closed));
    // It speaks, but it is no relay.
    assert!(is_protocol(connect_to(&relay).await));
    // It says nothing.
    assert_eq!(connect_to(&relay).await.err(), Some(TestError::Closed));
    accepts.abort();
    let _ = accepts.await;
    assert_eq!(connect_to(&relay).await.err(), Some(TestError::Closed));
}

#[test]
fn saved_forms() {
    let relay = Address {
        host: "invented.onion".to_owned(),
        port: 80,
    };
    let login = RelayUrl::parse("wss://relay.example/path").unwrap();
    let mailbox = RelayMailbox::new(relay.clone(), login.clone());
    let drop_off = mailbox.drop_off();
    let card = drop_off.to_bytes().unwrap();
    let saved = mailbox.to_bytes().unwrap();
    assert_eq!(RelayDropOff::from_bytes(&card).unwrap(), drop_off);
    let again = RelayMailbox::from_bytes(&saved).unwrap();
    assert_eq!((&again.relay, &again.login), (&relay, &login));
    assert_eq!(again.drop_off(), drop_off);
    assert_eq!(again.to_bytes().unwrap(), saved);

    // Taking one for the other would send the secret key to a relay.
    assert!(is_protocol(RelayDropOff::from_bytes(&saved)));
    assert!(is_protocol(RelayMailbox::from_bytes(&card)));

    // The card is public. The address in it is the one to connect to, and it does not
    // say which other name the relay has.
    let public = mailbox.keys.public_key();
    let host = b"invented.onion".as_slice();
    let parts = [&[1, 0, 80, 14], host, public.as_bytes()];
    assert_eq!(card, parts.concat());

    // The card has no secret, and nothing prints one.
    let secret = mailbox.keys.secret_key().to_secret_bytes();
    let contains = |bytes: &[u8]| bytes.windows(32).any(|part| part == secret);
    assert!(contains(&saved) && !contains(&card));
    let hex = mailbox.keys.secret_key().to_secret_hex();
    let numbers = format!("{:?}", &secret[..4]);
    let numbers = numbers.trim_matches(['[', ']']);
    for printed in [
        format!("{mailbox:?}"),
        format!("{:?}", mailbox.keys),
        format!("{drop_off:?}"),
    ] {
        assert!(!printed.contains(&hex) && !printed.contains(numbers));
    }

    for form in [card.as_slice(), &saved] {
        for size in 0..form.len() {
            assert!(is_protocol(RelayDropOff::from_bytes(&form[..size])));
            assert!(is_protocol(RelayMailbox::from_bytes(&form[..size])));
        }
        let longer = [form, b"/"].concat();
        assert!(is_protocol(RelayDropOff::from_bytes(&longer)));
        assert!(is_protocol(RelayMailbox::from_bytes(&longer)));
    }
    // Not a point on the curve, and not a secret key.
    let bad = [&card[..card.len() - 32], &[0xff; 32]].concat();
    assert!(is_protocol(RelayDropOff::from_bytes(&bad)));
    let bad = [&saved[..saved.len() - 32], &[0; 32]].concat();
    assert!(is_protocol(RelayMailbox::from_bytes(&bad)));
}
