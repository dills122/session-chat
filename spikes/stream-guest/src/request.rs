//! Protected join request: canonical inner request, sealed with RFC 9180 PSK
//! mode under the invitation capability.

use crate::{
    Refused, Result,
    cbor::Writer,
    invitation::Invitation,
    member::{KeyPackage, random},
};
use hpke::{
    Deserializable, Kem as KemTrait, OpModeS, PskBundle, Serializable, aead::AesGcm128,
    kdf::HkdfSha256, kem::X25519HkdfSha256, setup_sender,
};

pub const LARGEST: usize = 32 * 1_024;
const LARGEST_INNER: usize = 24 * 1_024;
const LARGEST_PACKAGE: usize = 16 * 1_024;
const LIFE: u64 = 120;

/// Issue and end times. The response endpoint shares the end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    pub issued: u64,
    pub end: u64,
}

impl Window {
    /// `unix` is the raw clock, which may be up to five seconds behind `I`.
    pub fn starting(invitation: &Invitation, unix: u64) -> Result<Self> {
        let issued = unix.max(invitation.issued);
        let end = issued
            .checked_add(LIFE)
            .ok_or(Refused)?
            .min(invitation.expires);
        (issued < end)
            .then_some(Self { issued, end })
            .ok_or(Refused)
    }
}

pub fn seal(invitation: &Invitation, package: &KeyPackage, window: Window) -> Result<Vec<u8>> {
    if package.message.is_empty() || package.message.len() > LARGEST_PACKAGE {
        return Err(Refused);
    }
    // Random values that name no mailbox and open nothing.
    let endpoint = Writer::array(7, 128)
        .uint(1)
        .uint(5)
        .uint(2)
        .bytes(&*random::<16>()?)
        .bytes(&*random::<16>()?)
        .bytes(&*random::<32>()?)
        .uint(window.end)
        .finish();
    let inner = Writer::array(21, package.message.len() + 1_024)
        .uint(1)
        .uint(4)
        .uint(1)
        .bytes(&invitation.id)
        .bytes(&invitation.challenge)
        .bytes(&invitation.key_id)
        .bytes(&invitation.inviter)
        .bytes(&*random::<16>()?)
        .uint(window.issued)
        .uint(window.end)
        .bytes(&*random::<32>()?)
        .uint(1)
        .uint(1)
        .bytes(&package.reference)
        .bytes(&package.message)
        .uint(1)
        .bytes(&package.leaf.identity)
        .bytes(&package.leaf.signature_key)
        .uint(2)
        .uint(2)
        .item(&endpoint)
        .finish();
    if inner.len() > LARGEST_INNER {
        return Err(Refused);
    }

    let recipient = <X25519HkdfSha256 as KemTrait>::PublicKey::from_bytes(&invitation.recipient)
        .map_err(|_| Refused)?;
    let psk_id = invitation.psk_id();
    let psk = PskBundle::new(invitation.capability.as_slice(), &psk_id).map_err(|_| Refused)?;
    let (encapsulated, mut context) = setup_sender::<AesGcm128, HkdfSha256, X25519HkdfSha256>(
        &OpModeS::Psk(psk),
        &recipient,
        &invitation.hpke_info(),
    )
    .map_err(|_| Refused)?;

    let header = |items, capacity| {
        Writer::array(items, capacity)
            .uint(1)
            .uint(3)
            .uint(1)
            .bytes(&invitation.id)
            .bytes(&invitation.key_id)
            .bytes(&encapsulated.to_bytes())
    };
    let sealed = context
        .seal(&inner, &header(6, 128).finish())
        .map_err(|_| Refused)?;
    let outer = header(7, sealed.len() + 128).bytes(&sealed).finish();
    (outer.len() <= LARGEST)
        .then(|| outer.to_vec())
        .ok_or(Refused)
}
