//! Servers that our real server cannot play: one that is not the expected one, and
//! one that lies. The impostor in this file shows any certificates, signs with any
//! key and sends any answer.

use private_mailbox_test::{
    TestError,
    object::LockedObject,
    path::{Address, Path},
    smp::{
        ANSWER_LIMIT, SmpConnection, SmpDropOff, SmpServer,
        wire::{self, BLOCK_BYTES},
    },
};
use rcgen::{
    BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, PKCS_ED25519, date_time_ymd,
};
use rustls::{
    ServerConfig,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
    sign::{CertifiedKey, SingleCertAndKey},
};
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

/// A certificate and its key.
struct Holder {
    params: CertificateParams,
    key: KeyPair,
    certificate: CertificateDer<'static>,
}

impl Holder {
    fn params(may_sign: bool) -> CertificateParams {
        let mut params = CertificateParams::new(["mailbox.invalid".to_owned()]).unwrap();
        if may_sign {
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        }
        params
    }

    /// Valid only from the start of one year to the start of the next.
    fn only_in(year: i32, may_sign: bool) -> CertificateParams {
        let mut params = Self::params(may_sign);
        params.not_before = date_time_ymd(year, 1, 1);
        params.not_after = date_time_ymd(year + 1, 1, 1);
        params
    }

    /// Signed by itself.
    fn root() -> Self {
        Self::root_with(Self::params(true))
    }

    fn root_with(params: CertificateParams) -> Self {
        let key = new_key();
        let certificate = params.self_signed(&key).unwrap().der().clone();
        Self {
            params,
            key,
            certificate,
        }
    }

    fn sign(&self, may_sign: bool) -> Self {
        self.sign_with(Self::params(may_sign))
    }

    fn sign_with(&self, params: CertificateParams) -> Self {
        let key = new_key();
        let issuer = Issuer::from_params(&self.params, &self.key);
        let certificate = params.signed_by(&key, &issuer).unwrap().der().clone();
        Self {
            params,
            key,
            certificate,
        }
    }
}

fn new_key() -> KeyPair {
    KeyPair::generate_for(&PKCS_ED25519).unwrap()
}

/// An impostor that waits for one connection, and what a client is told about it.
struct Impostor {
    listener: TcpListener,
    tls: TlsAcceptor,
    server: SmpServer,
}

/// It shows `chain` and signs with `key`. Clients expect `expected`.
async fn impostor(
    expected: &Holder,
    chain: &[&Holder],
    key: &KeyPair,
    protocols: &[&[u8]],
) -> Impostor {
    let key = PrivatePkcs8KeyDer::from(key.serialize_der());
    let shown = CertifiedKey::new(
        chain
            .iter()
            .map(|holder| holder.certificate.clone())
            .collect(),
        aws_lc_rs::sign::any_eddsa_type(&key).unwrap(),
    );
    let mut settings = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(shown)));
    settings.alpn_protocols = protocols.iter().map(|name| name.to_vec()).collect();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = SmpServer {
        address: Address {
            host: "127.0.0.1".to_owned(),
            port: listener.local_addr().unwrap().port(),
        },
        identity: Sha256::digest(&expected.certificate).into(),
    };
    Impostor {
        listener,
        tls: TlsAcceptor::from(Arc::new(settings)),
        server,
    }
}

/// The impostor ends the connection after the TLS greeting. So connecting fails with
/// `Closed` if the client accepted it.
async fn meet(
    expected: &Holder,
    chain: &[&Holder],
    key: &KeyPair,
    protocols: &[&[u8]],
) -> Option<TestError> {
    let Impostor {
        listener,
        tls,
        server,
    } = impostor(expected, chain, key, protocols).await;
    let play = async {
        let (stream, _) = listener.accept().await.unwrap();
        let _ = tls.accept(stream).await;
    };
    let (result, ()) = tokio::join!(SmpConnection::connect(&Path::Loopback, &server), play);
    result.err()
}

#[tokio::test]
async fn only_a_complete_chain_with_the_identity_is_accepted() {
    let operator = Holder::root();
    let below_operator = operator.sign(true);
    let offline = Holder::root();
    let online = offline.sign(true);
    let session = online.sign(false);
    let direct = offline.sign(false);
    let four_online = below_operator.sign(true);
    let four_session = four_online.sign(false);

    let stranger = Holder::root();
    let strange_online = stranger.sign(true);
    let strange_session = strange_online.sign(false);
    let strange_leaf = stranger.sign(false);

    let good = Some(TestError::Closed);
    let bad = Some(TestError::Identity);
    let four = [&four_session, &four_online, &below_operator, &operator];
    let cases: [(&str, &Holder, &[&Holder], &Option<TestError>); 18] = [
        ("two", &offline, &[&direct, &offline], &good),
        ("three", &offline, &[&session, &online, &offline], &good),
        ("four", &below_operator, &four, &good),
        ("one", &offline, &[&offline], &bad),
        ("one leaf", &direct, &[&direct], &bad),
        (
            "five",
            &below_operator,
            &[four[0], four[1], four[2], four[3], &operator],
            &bad,
        ),
        // Anyone can copy the real offline certificate.
        ("copied root", &offline, &[&strange_leaf, &offline], &bad),
        (
            "copied root and online",
            &offline,
            &[&strange_session, &online, &offline],
            &bad,
        ),
        (
            "copied root above a stranger",
            &offline,
            &[&strange_session, &strange_online, &offline],
            &bad,
        ),
        // The library alone would accept this one, because it needs no middle.
        (
            "unrelated middle",
            &offline,
            &[&direct, &strange_online, &offline],
            &bad,
        ),
        (
            "wrong order",
            &offline,
            &[&session, &offline, &online],
            &bad,
        ),
        (
            "four, unrelated operator",
            &below_operator,
            &[four[0], four[1], four[2], &stranger],
            &bad,
        ),
        // A good chain, but another certificate in it has the identity.
        ("another server", &stranger, &[&direct, &offline], &bad),
        ("identity of the leaf", &direct, &[&direct, &offline], &bad),
        (
            "identity of the online one",
            &online,
            &[&session, &online, &offline],
            &bad,
        ),
        ("identity of the operator", &operator, &four, &bad),
        (
            "a leaf cannot sign",
            &offline,
            &[&direct.sign(false), &direct, &offline],
            &bad,
        ),
        ("a leaf that may sign", &offline, &[&online, &offline], &bad),
    ];
    for (name, expected, chain, outcome) in cases {
        let result = meet(expected, chain, &chain[0].key, &[b"smp/1"]).await;
        assert_eq!(result, *outcome, "{name}");
    }
}

/// A wrong date is not called a wrong server, because the clock of this computer can
/// be the reason. The connection is refused all the same.
#[tokio::test]
async fn certificates_with_other_dates_are_refused_except_the_last_one() {
    let (past, future) = (2001, 2090);
    let offline = Holder::root();
    let online = offline.sign(true);
    let old_leaf = offline.sign_with(Holder::only_in(past, false));
    let new_leaf = offline.sign_with(Holder::only_in(future, false));
    let old_online = offline.sign_with(Holder::only_in(past, true));
    let below_old_online = old_online.sign(false);
    let stranger = Holder::root();
    let strange_old_leaf = stranger.sign_with(Holder::only_in(past, false));

    let old_offline = Holder::root_with(Holder::only_in(past, true));
    let below_old_offline = old_offline.sign(false);
    let operator = Holder::root();
    let old_below_operator = operator.sign_with(Holder::only_in(past, true));
    let four_online = old_below_operator.sign(true);
    let four_session = four_online.sign(false);
    let four = [&four_session, &four_online, &old_below_operator, &operator];

    let good = Some(TestError::Closed);
    let bad = Some(TestError::Identity);
    let old = Some(TestError::Protocol(
        "a certificate has expired, or this computer's clock is wrong, \
         so we cannot tell whether this is the expected server",
    ));
    let new = Some(TestError::Protocol(
        "a certificate is not valid yet, or this computer's clock is wrong, \
         so we cannot tell whether this is the expected server",
    ));
    let cases: [(&str, &Holder, &[&Holder], &Option<TestError>); 8] = [
        ("old leaf", &offline, &[&old_leaf, &offline], &old),
        ("new leaf", &offline, &[&new_leaf, &offline], &new),
        (
            "old middle",
            &offline,
            &[&below_old_online, &old_online, &offline],
            &old,
        ),
        // The dates are read before the signature. So an impostor can get this answer
        // too, and it must not say that the server is the right one.
        (
            "old leaf of a stranger",
            &offline,
            &[&strange_old_leaf, &offline],
            &old,
        ),
        // Without the identity, the dates do not matter.
        ("another server", &online, &[&old_leaf, &offline], &bad),
        // On record: the dates of the last certificate are not checked. A server that
        // keeps an expired offline certificate still works, and so does a card that
        // names it.
        (
            "old offline certificate, last",
            &old_offline,
            &[&below_old_offline, &old_offline],
            &good,
        ),
        // Below an operator's certificate it is not the last one.
        (
            "old offline certificate, third of four",
            &old_below_operator,
            &four,
            &old,
        ),
        (
            "a good one",
            &offline,
            &[&online.sign(false), &online, &offline],
            &good,
        ),
    ];
    for (name, expected, chain, outcome) in cases {
        let result = meet(expected, chain, &chain[0].key, &[b"smp/1"]).await;
        assert_eq!(result, *outcome, "{name}");
    }
}

/// The whole real chain can be copied too. Only the real server can sign with it.
#[tokio::test]
async fn a_copied_chain_without_its_key_is_refused() {
    let offline = Holder::root();
    let online = offline.sign(false);
    let stranger = new_key();
    let result = meet(&offline, &[&online, &offline], &stranger, &[b"smp/1"]).await;
    assert_eq!(result, Some(TestError::Identity));
}

#[tokio::test]
async fn another_protocol_is_refused() {
    let offline = Holder::root();
    let online = offline.sign(false);
    // The first server agrees to another one, and the second names none.
    for protocols in [[b"h2".as_slice()].as_slice(), &[]] {
        let result = meet(&offline, &[&online, &offline], &online.key, protocols).await;
        assert!(matches!(result, Some(TestError::Protocol(_))));
    }
}

/// A greeting with a session ID and nothing after it.
fn hello(oldest: u16, newest: u16) -> Vec<u8> {
    let content = [
        oldest.to_be_bytes().as_slice(),
        &newest.to_be_bytes(),
        b"\x20",
        &[1; 32],
    ]
    .concat();
    wire::pad(&content, BLOCK_BYTES).unwrap()
}

/// Leaves a message with an impostor. `lie` makes its answer from the correlation ID
/// and the mailbox ID of the command. After that it says nothing more.
async fn leave_with(lie: impl Fn(&[u8], &[u8]) -> Vec<u8>) -> Result<(), TestError> {
    let offline = Holder::root();
    let online = offline.sign(false);
    let Impostor {
        listener,
        tls,
        server,
    } = impostor(&offline, &[&online, &offline], &online.key, &[b"smp/1"]).await;
    let play = async {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = tls.accept(stream).await.unwrap();
        stream.write_all(&hello(15, 23)).await.unwrap();
        stream.flush().await.unwrap();
        let mut blocks = vec![0; 2 * BLOCK_BYTES];
        stream.read_exact(&mut blocks).await.unwrap();
        // The second block: one command without a signature.
        let command = wire::unpad(&blocks[BLOCK_BYTES..]).unwrap();
        let (correlation, queue) = (&command[5..29], &command[30..54]);
        let lie = lie(correlation, queue);
        stream.write_all(&lie).await.unwrap();
        stream.flush().await.unwrap();
        if lie.len() < BLOCK_BYTES {
            // The client can only wait now. The clock jumps ahead to its limit.
            tokio::time::pause();
        }
        stream
    };
    let visit = async {
        let mut visitor = SmpConnection::connect(&Path::Loopback, &server)
            .await
            .unwrap();
        let to = SmpDropOff {
            server: server.clone(),
            sender_id: vec![5; 24],
            queue_key: [9; 32],
        };
        let object = LockedObject::from_bytes(&[1; 15_000]).unwrap();
        let limit = ANSWER_LIMIT + Duration::from_secs(5);
        timeout(limit, visitor.drop_off(&to, &object))
            .await
            .expect("it must end by itself")
    };
    let (stream, result) = tokio::join!(play, visit);
    drop(stream);
    result
}

fn answer(correlation: &[u8], queue: &[u8], body: &[u8]) -> Vec<u8> {
    let mut part = vec![0, correlation.len() as u8];
    part.extend(correlation);
    part.push(queue.len() as u8);
    part.extend(queue);
    part.extend(body);
    let content = [&[1], (part.len() as u16).to_be_bytes().as_slice(), &part].concat();
    wire::pad(&content, BLOCK_BYTES).unwrap()
}

/// "Sent" needs the server's own OK for this very message. A definite "no" also
/// needs that. Everything else is uncertain.
#[tokio::test]
async fn only_the_right_answer_counts() {
    let ok = leave_with(|correlation, queue| answer(correlation, queue, b"OK")).await;
    assert_eq!(ok, Ok(()));
    let full = leave_with(|correlation, queue| answer(correlation, queue, b"ERR QUOTA")).await;
    assert_eq!(full, Err(TestError::Full));
    let no = leave_with(|correlation, queue| answer(correlation, queue, b"ERR AUTH")).await;
    assert_eq!(no, Err(TestError::Refused("AUTH".to_owned())));

    type Lie = fn(&[u8], &[u8]) -> Vec<u8>;
    let lies: [(&str, Lie); 11] = [
        ("another command", |_, queue| answer(&[2; 24], queue, b"OK")),
        ("another mailbox", |id, _| answer(id, &[6; 24], b"OK")),
        ("almost OK", |id, queue| answer(id, queue, b"OK ")),
        ("another word", |id, queue| answer(id, queue, b"PONG")),
        // A fault inside the server can come after it stored the message.
        ("a fault", |id, queue| answer(id, queue, b"ERR INTERNAL")),
        ("a fault of its storage", |id, queue| {
            answer(id, queue, b"ERR STORE invented reason")
        }),
        ("an error for nobody", |_, queue| {
            answer(b"", queue, b"ERR BLOCK")
        }),
        ("full for nobody", |_, queue| {
            answer(b"", queue, b"ERR QUOTA")
        }),
        ("full for another", |_, queue| {
            answer(&[2; 24], queue, b"ERR QUOTA")
        }),
        ("not a block", |_, _| vec![0xff; BLOCK_BYTES]),
        ("half a block and then silence", |id, queue| {
            answer(id, queue, b"OK")[..BLOCK_BYTES / 2].to_vec()
        }),
    ];
    for (name, lie) in lies {
        assert_eq!(leave_with(lie).await, Err(TestError::Uncertain), "{name}");
    }
}

#[tokio::test]
async fn a_server_with_other_versions_is_refused() {
    let offline = Holder::root();
    let online = offline.sign(false);
    let Impostor {
        listener,
        tls,
        server,
    } = impostor(&offline, &[&online, &offline], &online.key, &[b"smp/1"]).await;
    let play = async {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = tls.accept(stream).await.unwrap();
        stream.write_all(&hello(20, 30)).await.unwrap();
        stream.flush().await.unwrap();
        stream
    };
    let (result, _stream) = tokio::join!(SmpConnection::connect(&Path::Loopback, &server), play);
    let error = result.err().unwrap();
    assert_eq!(
        error,
        TestError::Version {
            oldest: 20,
            newest: 30
        }
    );
    assert!(error.to_string().ends_with("20 to 30"));
}
