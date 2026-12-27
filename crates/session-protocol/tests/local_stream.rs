#[path = "../../../fuzz/replay.rs"]
mod replay;
#[path = "support/local_stream.rs"]
mod scenario;

use session_protocol::{
    OpaqueEnvelope,
    local_stream::{Clock, Frame, Message, Messages, Reading, StreamError, session_end},
};
use std::time::Duration;

const READY: &[u8] = &[0x87, 1, 6, 2, 2, 0, 1, 0x40];
const HI: &[u8] = &[0x87, 1, 6, 2, 2, 1, 2, 0x42, b'h', b'i'];
const CLOSE: &[u8] = &[0x87, 1, 6, 2, 2, 2, 3, 0x40];

#[test]
fn every_parser_accepts_and_refuses_its_synthetic_controls() {
    use scenario::Outcome::*;
    let seeds = replay::seeds(include_str!("../../../fuzz/seeds/local_stream.hex"));
    let outcomes: Vec<_> = seeds.iter().flat_map(|s| scenario::check(s)).collect();
    assert_eq!(
        outcomes,
        [
            Ready,
            Text,
            Close,
            BadBody,
            Frame(true),
            Frame(false),
            Envelope(true),
            Envelope(false),
            Invitation(true),
            Invitation(false),
            Request(true),
            Request(false),
            Endpoint(true),
            Endpoint(false),
        ]
    );
}

#[test]
#[should_panic(expected = "wrong body header")]
fn catches_a_decoder_accepting_a_mixed_pair() {
    let mut mixed = READY.to_vec();
    mixed[4] = 1;
    scenario::verify_body(&mixed, 0, Message::Ready);
}

#[test]
#[ignore = "private local discovery corpus"]
fn replay_local_fuzz_corpus() {
    replay::compare(scenario::LIMIT, scenario::check);
}

fn at(unix: u64) -> Reading {
    Clock::new(Some(unix), Duration::ZERO)
        .unwrap()
        .read(Some(unix), Duration::ZERO)
        .unwrap()
}

#[test]
fn exact_bodies_and_single_faults() {
    for (bytes, seq, message) in [
        (READY, 0, Message::Ready),
        (HI, 1, Message::Text("hi")),
        (CLOSE, 2, Message::Close),
    ] {
        assert_eq!(Message::decode(bytes), Ok((seq, message)));
        assert_eq!(message.encode(seq).unwrap(), bytes);
        for n in 0..bytes.len() {
            assert!(Message::decode(&bytes[..n]).is_err());
        }
        assert!(Message::decode(&[bytes, &[0]].concat()).is_err());
    }
    for (index, byte) in [
        (0, 0x86),
        (0, 0x9f),
        (1, 2),
        (2, 5),
        (3, 1),
        (4, 1),
        (6, 0),
        (6, 1),
        (6, 3),
        (7, 0x62),
        (8, 0xff),
    ] {
        let mut bad = HI.to_vec();
        bad[index] = byte;
        assert!(Message::decode(&bad).is_err());
    }
    for tail in [
        &[0x18, 0, 1, 0x40][..],
        &[0, 1, 0x58, 0],
        &[0, 1, 0x5f, 0xff],
        &[0, 2, 0x40],
        &[1, 1, 0x40],
        &[0x19, 4, 0, 3, 0x40],
    ] {
        assert!(Message::decode(&[&READY[..5], tail].concat()).is_err());
    }
}

#[test]
fn text_limits_are_in_bytes_and_preserve_legal_scalars() {
    let text = " e\u{301} ".repeat(204) + "🦀";
    let body = Message::Text(&text).encode(1022).unwrap();
    assert_eq!(body.len(), 1036);
    assert_eq!(Message::decode(&body), Ok((1022, Message::Text(&text))));
    assert!(Message::decode(&[body.as_slice(), &[0]].concat()).is_err());
    assert!(Message::Text(&(text + "!")).encode(0).is_err());
    assert_eq!(
        format!("{:#?}", Message::Text("synthetic")),
        "Message([REDACTED])"
    );

    for range in [
        0..=31,
        127..=159,
        0x61c..=0x61c,
        0x200e..=0x200f,
        0x2028..=0x202e,
        0x2066..=0x2069,
    ] {
        for scalar in range {
            let bad = format!("a{}b", char::from_u32(scalar).unwrap());
            assert!(Message::Text(&bad).encode(0).is_err());
        }
    }
    let spaces = " \u{a0}\u{1680}\u{2000}\u{2001}\u{2002}\u{2003}\u{2004}\u{2005}\u{2006}\u{2007}\u{2008}\u{2009}\u{200a}\u{202f}\u{205f}\u{3000}";
    assert!(Message::Text(spaces).encode(0).is_err());
    assert!(
        Message::Text(&format!("{spaces}\u{200b}\u{2065}\u{206a}"))
            .encode(0)
            .is_ok()
    );
}

#[test]
fn exact_frame_lengths_and_untrusted_envelopes() {
    for (kind, max) in [
        (Frame::Request, 32768u32),
        (Frame::Welcome, 65536),
        (Frame::Message, 4096),
    ] {
        let bytes = vec![1; max as usize];
        let frame = kind.encode(&bytes).unwrap();
        assert_eq!(&frame[..4], &max.to_be_bytes());
        assert_eq!(kind.decode(&frame), Ok(bytes.as_slice()));
        for bad in [0, max + 1, u32::MAX] {
            assert!(kind.length(bad.to_be_bytes()).is_err());
        }
        assert!(kind.encode(&[]).is_err());
        assert!(kind.encode(&vec![1; bytes.len() + 1]).is_err());
        assert!(kind.decode(&frame[..3]).is_err());
        assert!(kind.decode(&frame[..frame.len() - 1]).is_err());
        assert!(kind.decode(&[frame.as_slice(), &[0]].concat()).is_err());
    }
    let encode = |id, payload| {
        OpaqueEnvelope::new([id; 16], 42, payload)
            .unwrap()
            .encode_canonical()
            .unwrap()
    };
    for kind in [Frame::Welcome, Frame::Message] {
        for data in [vec![1], vec![2]] {
            let object = encode(1, data.clone());
            assert_eq!(kind.envelope(&object, 42).unwrap().ciphertext(), data);
            for expiry in [41, 43] {
                assert!(kind.envelope(&object, expiry).is_err());
            }
            assert!(
                kind.envelope(&[object.as_slice(), &[0]].concat(), 42)
                    .is_err()
            );
        }
        assert!(kind.envelope(&encode(0, vec![1]), 42).is_err());
    }
    assert!(Frame::Request.envelope(&encode(1, vec![1]), 42).is_err());
    assert!(
        Frame::Message
            .envelope(&encode(1, vec![0; 4096]), 42)
            .is_err()
    );
}

fn open_host() -> Messages {
    let mut host = Messages::host(100, 30);
    assert_eq!(host.receive(READY, at(29)), Ok(Message::Ready));
    assert_eq!(host.deadline(), 100);
    host
}

#[test]
fn independent_sequences_crossing_close_and_real_eof() {
    let mut host = open_host();
    let mut guest = Messages::guest(100);
    assert_eq!(guest.send(Message::Ready, at(29)).unwrap(), READY);
    let close = host.send(Message::Close, at(40)).unwrap();
    assert_eq!(host.deadline(), 45);
    assert_eq!(guest.send(Message::Text("hi"), at(41)).unwrap(), HI);
    assert_eq!(host.receive(HI, at(43)), Ok(Message::Text("hi")));
    assert_eq!(guest.receive(&close, at(43)), Ok(Message::Close));
    assert_eq!(guest.send(Message::Close, at(43)).unwrap(), CLOSE);
    assert_eq!(host.receive(CLOSE, at(44)), Ok(Message::Close));
    assert_eq!(host.deadline(), 45);
    for mut side in [host, guest] {
        assert!(side.eof(at(44)).is_ok());
        assert!(side.eof(at(44)).is_err());
    }
}

#[test]
fn refusal_is_terminal_even_if_the_next_body_would_have_worked() {
    assert!(Messages::guest(100).receive(READY, at(1)).is_err());
    assert!(Messages::guest(100).send(Message::Close, at(1)).is_err());
    assert!(
        Messages::host(100, 30)
            .send(Message::Text("hi"), at(1))
            .is_err()
    );
    assert!(Messages::host(100, 30).receive(READY, at(30)).is_err());
    for bad in [READY, CLOSE, &HI[..9]] {
        let mut host = open_host();
        assert!(host.receive(bad, at(30)).is_err());
        assert!(host.receive(HI, at(31)).is_err());
        assert!(host.send(Message::Close, at(31)).is_err());
    }
    let mut host = open_host();
    host.receive(HI, at(30)).unwrap();
    assert!(host.receive(HI, at(31)).is_err());
    assert!(open_host().receive(HI, at(100)).is_err());
    assert!(open_host().eof(at(31)).is_err());
    let mut host = open_host();
    host.send(Message::Close, at(40)).unwrap();
    assert!(host.send(Message::Text("hi"), at(41)).is_err());
}

#[test]
fn neither_close_nor_trailing_input_can_substitute_for_eof() {
    let peer_close = Message::Close.encode(1).unwrap();
    for when in [40, 98] {
        let end = (when + 5).min(100);
        let closing = || {
            let mut host = open_host();
            host.send(Message::Close, at(when)).unwrap();
            host
        };
        assert!(closing().eof(at(when)).is_err());
        assert!(closing().receive(&peer_close, at(end)).is_err());
        let mut host = closing();
        host.receive(&peer_close, at(end - 1)).unwrap();
        assert!(host.eof(at(end)).is_err());
        let mut host = closing();
        host.receive(&peer_close, at(end - 1)).unwrap();
        assert!(host.receive(CLOSE, at(end - 1)).is_err());
        assert!(host.eof(at(end - 1)).is_err());
    }
}

#[test]
fn last_sequence_is_reserved_for_close_in_each_direction() {
    let mut host = open_host();
    let mut guest = Messages::guest(100);
    guest.send(Message::Ready, at(29)).unwrap();
    for seq in 0..=1023 {
        let msg = if seq == 1023 {
            Message::Close
        } else {
            Message::Text("a")
        };
        let from_host = host.send(msg, at(31)).unwrap();
        assert_eq!(guest.receive(&from_host, at(31)), Ok(msg));
        if seq != 0 {
            let from_guest = guest.send(msg, at(31)).unwrap();
            assert_eq!(host.receive(&from_guest, at(31)), Ok(msg));
        }
    }
    assert!(host.eof(at(31)).is_ok());
    assert!(guest.eof(at(31)).is_ok());
    assert!(Message::Text("a").encode(1023).is_err());
    assert!(Message::Close.encode(1024).is_err());
}

#[test]
fn guard_rounds_from_anchor_and_starts_each_wait_from_raw_unix() {
    let mut clock = Clock::new(Some(0), Duration::ZERO).unwrap();
    let r = clock
        .read(Some(100), Duration::from_millis(100400))
        .unwrap();
    assert_eq!((r.unix, r.now), (100, 101));
    assert_eq!(
        (r.approval_end(), r.ready_end(), r.close_end()),
        (Ok(160), Ok(130), Ok(105))
    );
    let mut host = open_host();
    let mut earlier = Clock::new(Some(0), Duration::ZERO).unwrap();
    host.send(
        Message::Close,
        earlier.read(Some(41), Duration::from_secs(43)).unwrap(),
    )
    .unwrap();
    assert_eq!(host.deadline(), 46);
    assert_eq!(
        clock
            .read(Some(160), Duration::from_millis(159900))
            .unwrap()
            .now,
        160
    );
    assert_eq!(
        clock.read(Some(500), Duration::from_secs(200)).unwrap().now,
        500
    );
    assert_eq!(
        clock.read(Some(558), Duration::from_secs(260)).unwrap().now,
        560
    );
    assert!(clock.read(Some(558), Duration::from_secs(261)).is_err());
    assert!(clock.read(Some(600), Duration::from_secs(262)).is_err());
}

#[test]
fn unknown_regressing_and_overflowed_time_refuse() {
    assert!(Clock::new(None, Duration::ZERO).is_err());
    let mut clock = Clock::new(Some(1), Duration::ZERO).unwrap();
    clock.read(Some(2), Duration::from_secs(1)).unwrap();
    assert!(clock.read(Some(3), Duration::ZERO).is_err());
    for (unix, delta) in [
        (None, Duration::ZERO),
        (Some(u64::MAX), Duration::ZERO),
        (Some(0), Duration::MAX),
    ] {
        assert!(
            Clock::new(Some(1), Duration::ZERO)
                .unwrap()
                .read(unix, delta)
                .is_err()
        );
    }
    let near_end = at(u64::MAX - 2);
    assert!(near_end.approval_end().is_err());
    assert!(near_end.ready_end().is_err());
    assert!(near_end.close_end().is_err());
    assert_eq!(session_end(2_000_000_000), Ok(2_000_001_800));
    assert_eq!(session_end(u64::MAX - 1799), Err(StreamError));
}
