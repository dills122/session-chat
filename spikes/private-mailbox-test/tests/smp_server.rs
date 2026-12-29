//! The rules of a real SimpleX server: our own, on this computer. Start it with
//! `servers/up.sh`. Only the connection that gets lost goes through a stand-in, a
//! proxy in front of that server.

use ed25519_dalek::SigningKey;
use private_mailbox_test::{
    TestError,
    object::{LockedObject, ReaderSecretKey, lock, unlock},
    path::{Address, Path},
    servers,
    smp::{SmpConnection, SmpDropOff, SmpMailbox, SmpServer},
};
use std::sync::Arc;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinHandle,
};

/// Our server takes this many, with the settings that it makes for itself.
const FITS: usize = 128;
const MOST_MESSAGES: usize = 200;

async fn connect() -> SmpConnection {
    connect_to(&servers::smp_loopback().unwrap()).await.unwrap()
}

async fn connect_to(server: &SmpServer) -> Result<SmpConnection, TestError> {
    SmpConnection::connect(&Path::Loopback, server).await
}

async fn new_mailbox() -> (SmpMailbox, SmpDropOff) {
    connect().await.create().await.unwrap()
}

/// Each visitor has a connection of its own, as in real use.
async fn leave(to: &SmpDropOff, object: &LockedObject) -> Result<(), TestError> {
    connect().await.drop_off(to, object).await
}

/// Any bytes of the right size. The server cannot tell the difference.
fn object(byte: u8) -> LockedObject {
    LockedObject::from_bytes(&[byte; 15_000]).unwrap()
}

fn first_byte(received: &private_mailbox_test::smp::Received) -> u8 {
    received.object.as_bytes()[0]
}

fn is_refused<T>(result: Result<T, TestError>, reason: &str) -> bool {
    matches!(result, Err(TestError::Refused(text)) if text == reason)
}

fn is_protocol<T>(result: Result<T, TestError>) -> bool {
    matches!(result, Err(TestError::Protocol(_)))
}

#[tokio::test]
async fn round_trip() {
    let reader = ReaderSecretKey::generate();
    let sent = lock(&reader.public(), b"invented text").unwrap();

    // Each step uses only what another process could have saved.
    let mut owner = connect().await;
    let (mailbox, drop_off) = owner.create().await.unwrap();
    assert!(owner.collect(&mailbox).await.unwrap().is_none());
    drop(owner);
    let saved = mailbox.to_bytes().unwrap();
    let card = drop_off.to_bytes().unwrap();

    leave(&SmpDropOff::from_bytes(&card).unwrap(), &sent)
        .await
        .unwrap();

    let mailbox = SmpMailbox::from_bytes(&saved).unwrap();
    let mut owner = connect().await;
    let received = owner.collect(&mailbox).await.unwrap().unwrap();
    assert_eq!(received.object.as_bytes(), sent.as_bytes());
    let text = unlock(&reader, &received.object).unwrap();
    assert_eq!(text, b"invented text");

    // It stays until it is confirmed, also for a later connection.
    let again = owner.collect(&mailbox).await.unwrap().unwrap();
    assert_eq!(again.id, received.id);
    drop(owner);
    let mut owner = connect().await;
    let again = owner.collect(&mailbox).await.unwrap().unwrap();
    assert_eq!(again.id, received.id);
    assert_eq!(again.object.as_bytes(), sent.as_bytes());

    let next = owner.confirm(&mailbox, &again.id).await.unwrap();
    assert!(next.is_none());
    assert!(owner.collect(&mailbox).await.unwrap().is_none());
    assert!(connect().await.collect(&mailbox).await.unwrap().is_none());
    owner.close_mailbox(&mailbox).await.unwrap();
}

#[tokio::test]
async fn confirming_gives_the_next_message() {
    let (mailbox, drop_off) = new_mailbox().await;
    for number in 1..=3 {
        leave(&drop_off, &object(number)).await.unwrap();
    }
    let mut owner = connect().await;
    let mut received = owner.collect(&mailbox).await.unwrap();
    for number in 1..=3 {
        let message = received.unwrap();
        assert_eq!(first_byte(&message), number);
        received = owner.confirm(&mailbox, &message.id).await.unwrap();
    }
    assert!(received.is_none());

    // Confirming what was not just collected deletes nothing.
    leave(&drop_off, &object(4)).await.unwrap();
    let wrong = owner.confirm(&mailbox, &[1; 24]).await;
    assert!(is_refused(wrong, "NO_MSG"));
    let message = owner.collect(&mailbox).await.unwrap().unwrap();
    let wrong = owner.confirm(&mailbox, &[1; 24]).await;
    assert!(is_refused(wrong, "NO_MSG"));
    let again = owner.collect(&mailbox).await.unwrap().unwrap();
    assert_eq!((again.id, first_byte(&message)), (message.id, 4));
    owner.close_mailbox(&mailbox).await.unwrap();
}

#[tokio::test]
async fn wrong_identity_is_refused() {
    for position in [0, 31] {
        let mut server = servers::smp_loopback().unwrap();
        server.identity[position] ^= 1;
        let result = connect_to(&server).await;
        assert_eq!(result.err(), Some(TestError::Identity));
    }
}

#[tokio::test]
async fn stranger_cannot_collect() {
    let (mailbox, drop_off) = new_mailbox().await;
    leave(&drop_off, &object(1)).await.unwrap();

    // The same mailbox with another signing key.
    let mut bytes = mailbox.to_bytes().unwrap();
    let signing_key = bytes.len() - 4 * 32;
    bytes[signing_key] ^= 1;
    let stranger = SmpMailbox::from_bytes(&bytes).unwrap();
    let mut other = connect().await;
    assert!(is_refused(other.collect(&stranger).await, "AUTH"));
    assert!(is_refused(other.confirm(&stranger, &[1; 24]).await, "AUTH"));
    assert!(is_refused(other.close_mailbox(&stranger).await, "AUTH"));

    let mut owner = connect().await;
    let received = owner.collect(&mailbox).await.unwrap().unwrap();
    assert_eq!(first_byte(&received), 1);
    owner.close_mailbox(&mailbox).await.unwrap();
}

#[tokio::test]
async fn visitor_cannot_lock_the_card_mailbox() {
    let visitor = SigningKey::from_bytes(&[7; 32]);
    let public = visitor.verifying_key().to_bytes();
    let lock_command = [
        b"SKEY \x2c\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00".as_slice(),
        &public,
    ]
    .concat();

    let (mailbox, drop_off) = new_mailbox().await;
    let answer = connect()
        .await
        .ask_for_test(&drop_off.sender_id, Some(&visitor), &lock_command)
        .await;
    assert_eq!(answer.unwrap(), b"ERR AUTH");
    leave(&drop_off, &object(1)).await.unwrap();
    let mut owner = connect().await;
    assert!(owner.collect(&mailbox).await.unwrap().is_some());
    owner.close_mailbox(&mailbox).await.unwrap();

    // The same command does lock the other kind of mailbox. So it was the kind
    // that protected ours, and not a mistake in the command.
    let (mailbox, drop_off) = connect().await.create_messaging_for_test().await.unwrap();
    let answer = connect()
        .await
        .ask_for_test(&drop_off.sender_id, Some(&visitor), &lock_command)
        .await;
    assert_eq!(answer.unwrap(), b"OK");
    assert!(is_refused(leave(&drop_off, &object(2)).await, "AUTH"));
    connect().await.close_mailbox(&mailbox).await.unwrap();
}

#[tokio::test]
async fn full_mailbox_says_full() {
    let (mailbox, drop_off) = new_mailbox().await;
    let mut visitor = connect().await;
    let mut accepted = 0;
    let error = loop {
        match visitor.drop_off(&drop_off, &object(accepted as u8)).await {
            Ok(()) => accepted += 1,
            Err(error) => break error,
        }
        assert!(accepted < MOST_MESSAGES, "never full");
    };
    assert_eq!(error, TestError::Full);
    assert_eq!(accepted, FITS);

    // It stays full for everybody until the owner has collected everything, and
    // confirmed the server's own note behind the last message.
    let mut owner = connect().await;
    let mut received = owner.collect(&mailbox).await.unwrap();
    for number in 0..accepted {
        assert_eq!(leave(&drop_off, &object(0)).await, Err(TestError::Full));
        let message = received.expect("a message is missing");
        assert_eq!(first_byte(&message), number as u8);
        received = owner.confirm(&mailbox, &message.id).await.unwrap();
    }
    assert!(received.is_none());
    leave(&drop_off, &object(201)).await.unwrap();
    let message = owner.collect(&mailbox).await.unwrap().unwrap();
    assert_eq!(first_byte(&message), 201);
    owner.close_mailbox(&mailbox).await.unwrap();
}

#[tokio::test]
async fn the_largest_message_is_measured() {
    let mut owner = connect().await;
    let (mailbox, _) = owner.create().await.unwrap();
    owner.drop_off_size(16_048).await.unwrap();
    let refused = owner.drop_off_size(16_049).await;
    assert!(is_refused(refused, "LARGE_MSG"));

    // The owner can skip what arrived, and it was one message.
    assert!(is_protocol(owner.collect(&mailbox).await));
    assert!(owner.skip_refused(&mailbox).await.unwrap().is_none());
    owner.close_mailbox(&mailbox).await.unwrap();
}

/// Nobody can leave junk in the mailbox of a card by mistake.
#[tokio::test]
async fn only_the_connection_that_made_a_mailbox_measures_with_it() {
    let (mailbox, drop_off) = new_mailbox().await;
    let mut fresh = connect().await;
    assert!(is_protocol(fresh.drop_off_size(1).await));
    let mut visitor = connect().await;
    visitor.drop_off(&drop_off, &object(1)).await.unwrap();
    assert!(is_protocol(visitor.drop_off_size(1).await));

    let mut owner = connect().await;
    let received = owner.collect(&mailbox).await.unwrap().unwrap();
    assert!(is_protocol(owner.drop_off_size(1).await));
    assert_eq!(first_byte(&received), 1);
    let next = owner.confirm(&mailbox, &received.id).await.unwrap();
    assert!(next.is_none());
    owner.close_mailbox(&mailbox).await.unwrap();
}

#[tokio::test]
async fn closed_mailbox_is_gone() {
    let (mailbox, drop_off) = new_mailbox().await;
    leave(&drop_off, &object(1)).await.unwrap();
    let mut owner = connect().await;
    owner.close_mailbox(&mailbox).await.unwrap();
    assert!(is_refused(leave(&drop_off, &object(2)).await, "AUTH"));
    assert!(is_refused(connect().await.collect(&mailbox).await, "AUTH"));
}

/// Anyone can write to a card's mailbox with another program. A message that is
/// not ours must not block the ones behind it.
#[tokio::test]
async fn junk_does_not_block_a_mailbox() {
    let (mailbox, drop_off) = new_mailbox().await;
    for junk in [b"SEND F junk".to_vec(), b"SEND T ".to_vec()] {
        let answer = connect()
            .await
            .ask_for_test(&drop_off.sender_id, None, &junk)
            .await;
        assert_eq!(answer.unwrap(), b"OK");
    }
    leave(&drop_off, &object(1)).await.unwrap();

    let mut owner = connect().await;
    assert!(is_protocol(owner.collect(&mailbox).await));
    assert!(is_protocol(owner.collect(&mailbox).await));
    assert!(is_protocol(owner.skip_refused(&mailbox).await));
    let message = owner.skip_refused(&mailbox).await.unwrap().unwrap();
    assert_eq!(first_byte(&message), 1);
    // A good message is not skipped.
    assert!(is_protocol(owner.skip_refused(&mailbox).await));
    let again = owner.collect(&mailbox).await.unwrap().unwrap();
    assert_eq!(again.id, message.id);
    owner.close_mailbox(&mailbox).await.unwrap();
}

#[tokio::test]
async fn one_connection_serves_one_mailbox() {
    let (first, first_drop_off) = new_mailbox().await;
    let mut owner = connect().await;
    let (second, second_drop_off) = owner.create().await.unwrap();
    assert!(is_protocol(owner.create().await));
    assert!(is_protocol(owner.collect(&first).await));
    assert!(is_protocol(owner.confirm(&first, &[1; 24]).await));
    assert!(is_protocol(owner.close_mailbox(&first).await));
    let refused = owner.drop_off(&first_drop_off, &object(1)).await;
    assert!(is_protocol(refused));
    // Its own mailbox still works, and nothing arrived in the other one.
    assert!(owner.collect(&second).await.unwrap().is_none());
    assert!(connect().await.collect(&first).await.unwrap().is_none());

    let mut visitor = connect().await;
    visitor.drop_off(&first_drop_off, &object(1)).await.unwrap();
    let refused = visitor.drop_off(&second_drop_off, &object(1)).await;
    assert!(is_protocol(refused));

    // A mailbox of another server is refused before anything is sent.
    let mut elsewhere = first_drop_off.clone();
    elsewhere.server.identity[0] ^= 1;
    let refused = connect().await.drop_off(&elsewhere, &object(1)).await;
    assert!(is_protocol(refused));

    connect().await.close_mailbox(&first).await.unwrap();
    owner.close_mailbox(&second).await.unwrap();
}

/// What the proxy does with the bytes of a visitor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Proxy {
    Passes,
    /// The server gets the message, and its answer is lost.
    LosesTheAnswer,
    /// The connection ends at the first byte. The server gets nothing.
    LosesTheMessage,
    /// Nothing passes, and the connection stays open.
    SaysNothing,
}

/// One connection to our real server through a proxy that can cut it.
async fn proxy() -> (SmpServer, watch::Sender<Proxy>, JoinHandle<()>) {
    let mut server = servers::smp_loopback().unwrap();
    let real = server.address.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    server.address = Address {
        host: "127.0.0.1".to_owned(),
        port: listener.local_addr().unwrap().port(),
    };
    let (mode, now) = watch::channel(Proxy::Passes);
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
                    let mode = *now.borrow();
                    match mode {
                        _ if size == 0 => return,
                        Proxy::LosesTheMessage => return,
                        Proxy::SaysNothing => {}
                        Proxy::Passes | Proxy::LosesTheAnswer => {
                            server.write_all(&up[..size]).await.unwrap();
                        }
                    }
                }
                size = server.read(&mut down) => {
                    let size = size.unwrap_or(0);
                    if size == 0 || *now.borrow() != Proxy::Passes {
                        return;
                    }
                    visitor.write_all(&down[..size]).await.unwrap();
                }
            }
        }
    });
    (server, mode, task)
}

#[tokio::test]
async fn lost_connection_is_uncertain() {
    let (mailbox, drop_off) = new_mailbox().await;
    for (mode, arrives) in [
        (Proxy::LosesTheAnswer, true),
        (Proxy::LosesTheMessage, false),
    ] {
        let (server, set, _proxy) = proxy().await;
        let mut visitor = connect_to(&server).await.unwrap();
        set.send(mode).unwrap();
        let result = visitor.drop_off(&drop_off, &object(1)).await;
        assert_eq!(result, Err(TestError::Uncertain), "{mode:?}");
        // The connection is not used again, so now nothing is sent.
        let result = visitor.drop_off(&drop_off, &object(1)).await;
        assert_eq!(result, Err(TestError::Closed), "{mode:?}");

        // This is why the program must not say more than "uncertain".
        let mut owner = connect().await;
        let received = owner.collect(&mailbox).await.unwrap();
        assert_eq!(received.is_some(), arrives, "{mode:?}");
        if let Some(message) = received {
            let next = owner.confirm(&mailbox, &message.id).await.unwrap();
            assert!(next.is_none());
        }
    }
    connect().await.close_mailbox(&mailbox).await.unwrap();
}

/// `Closed` does not say that nothing happened. The owner can find out.
#[tokio::test]
async fn a_command_can_work_although_its_answer_is_lost() {
    let (mailbox, drop_off) = new_mailbox().await;
    leave(&drop_off, &object(1)).await.unwrap();

    let (server, set, _proxy) = proxy().await;
    let mut owner = connect_to(&server).await.unwrap();
    let message = owner.collect(&mailbox).await.unwrap().unwrap();
    set.send(Proxy::LosesTheAnswer).unwrap();
    let result = owner.confirm(&mailbox, &message.id).await;
    assert_eq!(result.err(), Some(TestError::Closed));
    assert!(connect().await.collect(&mailbox).await.unwrap().is_none());

    let (server, set, _proxy) = proxy().await;
    let mut owner = connect_to(&server).await.unwrap();
    set.send(Proxy::LosesTheAnswer).unwrap();
    let result = owner.close_mailbox(&mailbox).await;
    assert_eq!(result, Err(TestError::Closed));
    let again = connect().await.close_mailbox(&mailbox).await;
    assert!(is_refused(again, "AUTH"));
}

#[tokio::test]
async fn a_silent_server_is_uncertain_too() {
    let (mailbox, drop_off) = new_mailbox().await;
    let (server, set, _proxy) = proxy().await;
    let mut visitor = connect_to(&server).await.unwrap();
    set.send(Proxy::SaysNothing).unwrap();
    // From here on the clock jumps ahead whenever everybody waits.
    tokio::time::pause();
    let result = visitor.drop_off(&drop_off, &object(1)).await;
    assert_eq!(result, Err(TestError::Uncertain));
    tokio::time::resume();
    connect().await.close_mailbox(&mailbox).await.unwrap();
}

/// Nothing was sent, so nothing is uncertain.
#[tokio::test]
async fn a_server_that_is_not_there_is_closed() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut server = servers::smp_loopback().unwrap();
    server.address.port = listener.local_addr().unwrap().port();
    let accepts = tokio::spawn(async move { drop(listener.accept().await.unwrap()) });
    // It ends the connection at once, and then nobody listens.
    assert_eq!(connect_to(&server).await.err(), Some(TestError::Closed));
    accepts.await.unwrap();
    assert_eq!(connect_to(&server).await.err(), Some(TestError::Closed));
}

#[tokio::test]
async fn many_visitors_at_once() {
    let (mailbox, drop_off) = new_mailbox().await;
    let drop_off = Arc::new(drop_off);
    let visitors: Vec<_> = (1..=8)
        .map(|number| {
            let drop_off = drop_off.clone();
            tokio::spawn(async move { leave(&drop_off, &object(number)).await })
        })
        .collect();
    for visitor in visitors {
        visitor.await.unwrap().unwrap();
    }
    let mut owner = connect().await;
    let mut seen = Vec::new();
    let mut received = owner.collect(&mailbox).await.unwrap();
    while let Some(message) = received {
        seen.push(first_byte(&message));
        received = owner.confirm(&mailbox, &message.id).await.unwrap();
    }
    seen.sort_unstable();
    assert_eq!(seen, [1, 2, 3, 4, 5, 6, 7, 8]);
    owner.close_mailbox(&mailbox).await.unwrap();
}
