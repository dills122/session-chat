//! Local terminal handoff. Only the inner signed descriptor reaches the join protocol.

use super::network::verify_invitation;
use crate::{SessionCtlError, StageResult, handoff, stage};
use session_crypto_hpke::verify_invitation_host;
use session_protocol::MAX_SIGNED_INVITATION_BYTES;
use std::path::Path;
use transport_iroh::FastEndpointId;
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"SCINV001";
const MAX_FILE: usize = MAGIC.len() + 32 + 64 + MAX_SIGNED_INVITATION_BYTES;

pub(super) fn encode(
    host: FastEndpointId,
    signature: [u8; 64],
    descriptor: &[u8],
) -> Zeroizing<Vec<u8>> {
    Zeroizing::new([MAGIC.as_slice(), host.as_bytes(), &signature, descriptor].concat())
}

fn decode(bytes: &[u8]) -> Result<(Option<FastEndpointId>, &[u8]), SessionCtlError> {
    // The RC6 file is exactly the canonical 18-field CBOR array.
    if bytes.first() == Some(&0x92) {
        verify_invitation(bytes)?;
        return Ok((None, bytes));
    }
    let invalid = || stage("invalid chat invitation");
    let (key, rest) = bytes
        .strip_prefix(MAGIC)
        .and_then(|body| body.split_first_chunk::<32>())
        .ok_or_else(invalid)?;
    let (signature, descriptor) = rest.split_first_chunk::<64>().ok_or_else(invalid)?;
    let invitation = verify_invitation(descriptor)?;
    verify_invitation_host(&invitation, key, signature).at_stage("invalid host binding")?;
    let id = FastEndpointId::from_bytes(key).at_stage("invalid host ID")?;
    Ok((Some(id), descriptor))
}

/// Verify offline and save the exact file, including any signed host binding.
/// Older unwrapped files require a separately authenticated host ID.
pub fn import_chat_invitation(
    source: &Path,
    destination: &Path,
) -> Result<Option<FastEndpointId>, SessionCtlError> {
    let bytes = handoff::read_download(source, MAX_FILE)?;
    let (host, _) = decode(&bytes)?;
    handoff::publish_invitation(destination, &bytes)?;
    Ok(host)
}

pub(super) fn prepare_join(
    source: &Path,
    destination: &Path,
    expected: FastEndpointId,
) -> Result<(), SessionCtlError> {
    let bytes = handoff::read_for_join(source, MAX_FILE)?;
    let (host, descriptor) = decode(&bytes)?;
    if host.is_some_and(|id| id != expected) {
        return Err(stage("invitation host mismatch"));
    }
    handoff::publish_invitation(destination, descriptor)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use session_crypto_hpke::{AwsLcInvitationJoinProtector, InvitationJoinProtector};
    use std::fs;

    // Public Ed25519 base point. No live endpoint or retained capability.
    const HOST: &str = "5866666666666666666666666666666666666666666666666666666666666666";

    pub(in crate::l1_process) fn fixture(start: u64) -> Zeroizing<Vec<u8>> {
        fixture_for(FastEndpointId::parse(HOST).unwrap(), start)
    }

    pub(in crate::l1_process) fn fixture_for(
        host: FastEndpointId,
        start: u64,
    ) -> Zeroizing<Vec<u8>> {
        let generated = AwsLcInvitationJoinProtector::for_handoff(*host.as_bytes())
            .generate_capability_invitation(start, start + 300)
            .unwrap();
        let signature = generated.host_signature().unwrap();
        let descriptor = Zeroizing::new(generated.invitation().encode_canonical().unwrap());
        let file = encode(host, signature, &descriptor);
        assert_eq!(&file[..8], b"SCINV001");
        assert_eq!(&file[8..40], host.as_bytes());
        assert_eq!(&file[40..104], &signature);
        assert!(&file[104..] == descriptor.as_slice());
        file
    }

    #[test]
    fn open_requires_a_bound_invitation_and_explicit_confirmation() {
        let dir = test_private_dir::PrivateDir::new().unwrap();
        let source = dir.path().join("private download.v2");
        let file = fixture(crate::NOW);
        let (_, legacy) = decode(&file).unwrap();
        let never = |_: crate::ChatRole<'_>| panic!("unexpected connection");
        for invalid in [legacy, &file[..40], b"invalid"] {
            fs::write(&source, invalid).unwrap();
            let mut output = Vec::new();
            assert!(
                crate::run_terminal_open(&source, &b"/join\n"[..], &mut output, never).is_err()
            );
            assert!(output.is_empty());
        }
        fs::write(&source, file.as_slice()).unwrap();
        for answer in ["", "\n", "/quit\n", "/join", "/join x\n", "no\n/join\n"] {
            let mut output = Vec::new();
            crate::run_terminal_open(&source, answer.as_bytes(), &mut output, never).unwrap();
            let prompt = String::from_utf8(output).unwrap();
            assert!(prompt.contains("/join") && prompt.contains("Cancelled"));
            assert!(!prompt.contains("private download") && !prompt.contains(HOST));
        }
        let mut copy = None;
        let result = crate::run_terminal_open(&source, &b"/join\n"[..], std::io::sink(), |role| {
            let crate::ChatRole::Join(_, path) = role else {
                panic!("expected Join")
            };
            copy = Some(path.to_owned());
            Err(stage("test disconnect"))
        });
        assert_eq!(result, Err(stage("test disconnect")));
        assert!(!copy.unwrap().exists());
        assert!(fs::read(source).unwrap() == *file);
    }

    #[test]
    fn rejects_damaged_swapped_expired_and_noncanonical_files() {
        let file = fixture(crate::NOW);
        let (id, inner) = decode(&file).unwrap();
        assert_eq!(id.unwrap().as_text(), HOST);
        assert!(decode(inner).unwrap().0.is_none());
        for offset in [0, 7, 8, 40, 104, file.len() - 1] {
            let mut changed = file.clone();
            changed[offset] ^= 1;
            assert!(decode(&changed).is_err());
        }
        for len in [0, 8, 39, 40, 103, 104, file.len() - 1] {
            assert!(decode(&file[..len]).is_err());
        }
        let mut other = fixture(crate::NOW);
        other[..104].copy_from_slice(&file[..104]);
        assert!(decode(&other).is_err());
        assert!(decode(&fixture(crate::NOW - 300)).is_err());
        let mut trailing = file;
        trailing.push(0);
        assert!(decode(&trailing).is_err());
    }

    #[test]
    fn protected_join_rechecks_the_file_and_supplied_id_before_publication() {
        let dir = test_private_dir::PrivateDir::new().unwrap();
        let source = dir.path().join("download.v2");
        let imported = dir.path().join("import.v2");
        let joined = dir.path().join("joined.v2");
        let mut file = fixture(crate::NOW);
        fs::write(&source, &file).unwrap();
        let host = import_chat_invitation(&source, &imported).unwrap().unwrap();
        assert!(fs::read(&imported).unwrap() == *file);
        let other = FastEndpointId::parse(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        )
        .unwrap();
        let input = format!("J\n{}\n{}\n/quit\n", other.as_text(), source.display());
        let mut output = Vec::new();
        crate::run_terminal_menu(input.as_bytes(), &mut output, |_| {
            panic!("mismatched host dispatched")
        })
        .unwrap();
        assert!(!String::from_utf8(output).unwrap().contains("/join"));
        assert_eq!(
            prepare_join(&imported, &joined, other),
            Err(stage("invitation host mismatch"))
        );
        file[40] ^= 1;
        fs::write(&imported, &file).unwrap();
        assert!(prepare_join(&imported, &joined, host).is_err());
        assert!(import_chat_invitation(&imported, &joined).is_err());
        assert!(!joined.exists());
        fs::write(&source, [0; MAX_FILE + 1]).unwrap();
        assert!(import_chat_invitation(&source, &joined).is_err());
        assert!(!joined.exists());
    }
}
