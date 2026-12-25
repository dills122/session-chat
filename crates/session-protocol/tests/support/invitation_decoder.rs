//! Shared by portable replay and the isolated local fuzz target.
use std::sync::LazyLock;

use session_protocol::{
    MAX_SIGNED_INVITATION_BYTES, SignedCapabilityInvitation, SignedCapabilityInvitationV2,
    WireError,
};

#[path = "hex.rs"]
mod hex;
pub use hex::decode_hex;

pub static V2: LazyLock<Vec<u8>> =
    LazyLock::new(|| decode_hex(include_str!("../fixtures/signed-invitation-v2.hex")));

pub fn check(bytes: &[u8]) -> Result<(), WireError> {
    check_result(
        bytes,
        SignedCapabilityInvitationV2::decode_and_verify(bytes),
    )
}

pub fn check_result(
    bytes: &[u8],
    result: Result<SignedCapabilityInvitationV2, WireError>,
) -> Result<(), WireError> {
    // Never format wire bytes, credentials or decoded values in assertions.
    if bytes.len() > MAX_SIGNED_INVITATION_BYTES {
        assert!(
            matches!(&result, Err(WireError::WireObjectTooLarge { actual, maximum })
                if *actual == bytes.len() && *maximum == MAX_SIGNED_INVITATION_BYTES),
            "wrong size-limit result"
        );
    } else {
        assert!(
            !matches!(result, Err(WireError::WireObjectTooLarge { .. })),
            "in-limit input reported as oversized"
        );
    }
    if bytes == V2.as_slice() {
        assert!(result.is_ok(), "rejected the published v2 vector");
    }
    let invitation = result?;
    let canonical = invitation
        .encode_canonical()
        .expect("accepted v2 must encode");
    assert!(canonical == bytes, "accepted bytes changed on re-encoding");
    assert!(
        SignedCapabilityInvitation::decode_and_verify(bytes).is_err(),
        "v1 and v2 both accepted"
    );
    Ok(())
}
