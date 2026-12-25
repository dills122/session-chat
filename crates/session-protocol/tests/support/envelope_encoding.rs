use session_protocol::OpaqueEnvelope;

// Expected shortest CBOR argument width, including the initial byte.
fn width(n: u64) -> usize {
    match n {
        0..=23 => 1,
        24..=255 => 2,
        256..=65535 => 3,
        65536..=0xffff_ffff => 5,
        _ => 9,
    }
}

pub fn verify_uint(bytes: &[u8], n: u64) {
    let tag = match width(n) {
        1 => n as u8,
        2 => 24,
        3 => 25,
        5 => 26,
        _ => 27,
    };
    assert!(
        bytes[0] == tag && bytes[1..] == n.to_be_bytes()[9 - width(n)..],
        "wrong expiration encoding"
    );
}

// Generate typed values. Only the encoder's own output enters the decoder.
pub fn check(input: &[u8]) -> [(usize, usize); 1] {
    let mut fields = [0; 26];
    let used = fields.len().min(input.len());
    fields[..used].copy_from_slice(&input[..used]);
    let len = u16::from_be_bytes(fields[..2].try_into().unwrap()).min(61440);
    let expiry = u64::from_be_bytes(fields[2..10].try_into().unwrap());
    let id: [u8; 16] = fields[10..].try_into().unwrap();
    let pattern = input.get(26..).filter(|s| !s.is_empty()).unwrap_or(&[0x5a]);
    let payload: Vec<_> = pattern.iter().copied().cycle().take(len.into()).collect();
    let envelope = OpaqueEnvelope::new(id, expiry, payload.clone()).unwrap();
    let wire = envelope.encode_canonical().expect("valid envelope");
    let time = width(expiry);
    let size = width(len.into());
    let start = 20 + time;
    assert_eq!(wire.len(), start + size + usize::from(len));
    assert!(
        wire[..4] == [0x85, 1, 1, 0x50] && wire[4..20] == id,
        "wrong envelope header"
    );
    verify_uint(&wire[20..start], expiry);
    let length = &wire[start..start + size];
    let correct = match length {
        [short] => *short == 0x40 + len as u8,
        [0x58, n] => *n == len as u8,
        [0x59, hi, lo] => [*hi, *lo] == len.to_be_bytes(),
        _ => false,
    };
    assert!(correct, "wrong byte string length");
    assert!(wire[start + size..] == payload, "payload changed");
    assert!(
        OpaqueEnvelope::decode_canonical(&wire).unwrap() == envelope,
        "round trip changed fields"
    );
    [(time, size)]
}
