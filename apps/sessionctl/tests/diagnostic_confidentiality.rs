//! SEC-005. Exercise selected public diagnostic formats with synthetic data only.
use std::fmt::{Debug, Write};

use session_admission::{AdmissionMethod, ApprovalContext};
use session_crypto::{ApplicationMessage, MessageEvent, ProtectedMessage};
use session_protocol::OpaqueEnvelope;
use session_transport::{DeliveryId, ReceivedEnvelope};

const MARKER: &[u8; 16] = b"test-only-Id#94Z";

fn contains_marker(rendered: &str) -> bool {
    let compact: String = rendered.chars().filter(|c| !c.is_whitespace()).collect();
    let mut hex = String::new();
    for byte in MARKER {
        write!(hex, "{byte:02x}").unwrap();
    }
    let decimal = MARKER
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(",");
    compact.contains(std::str::from_utf8(MARKER).unwrap())
        || compact.to_ascii_lowercase().contains(&hex)
        || compact.contains(&decimal)
}

#[track_caller]
fn check(value: impl Debug) {
    // Do not include the rendered value in an assertion diagnostic.
    for rendered in [format!("{value:?}"), format!("{value:#?}")] {
        assert!(
            !contains_marker(&rendered),
            "synthetic marker in diagnostic"
        );
    }
}

#[test]
fn detector_recognizes_visible_values_including_nested_byte_arrays() {
    for sample in [
        "prefix test-only-Id#94Z suffix".to_owned(),
        "746573742D6F6E6C792D49642339345A".to_owned(),
        format!("{:?}", Some(MARKER)),
        format!("{:#?}", Some(MARKER)),
    ] {
        assert!(contains_marker(&sample));
    }
    assert!(!contains_marker("Some([REDACTED])"));
}

#[test]
fn nested_diagnostics_omit_approval_plaintext_and_delivery_material() {
    let context = ApprovalContext::new(
        AdmissionMethod::SecretCapability,
        *MARKER,
        *MARKER,
        MARKER.repeat(2).try_into().unwrap(),
        123,
    )
    .unwrap();
    check(Some(context));
    let body = ApplicationMessage::from_bytes(MARKER).unwrap();
    check(Some(MessageEvent::Application(body)));
    check(Some(ProtectedMessage::from_bytes(MARKER).unwrap()));

    let envelope = OpaqueEnvelope::new([1; 16], 123, MARKER.repeat(2)).unwrap();
    let id = DeliveryId::from_provider_bytes([2; 16]).unwrap();
    let received = ReceivedEnvelope::new(id, envelope);
    assert!(contains_marker(&format!(
        "{:?}",
        received.envelope().ciphertext()
    )));
    check(Some(received));
}
