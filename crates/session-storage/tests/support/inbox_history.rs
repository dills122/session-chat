use session_protocol::OpaqueEnvelope;
use session_storage::{
    DeterministicClock, InboxAppendOutcome, OpaqueInboxPolicy, SessionVaultModel, VaultError,
    VaultPolicy, VaultState,
};

#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
pub enum Observation {
    Stored,
    Retry,
    Conflict,
    CountFull,
    BytesFull,
    Expired,
    Reused,
    Tick,
}

pub fn verify_totals(count: usize, bytes: usize, expected_count: usize, expected_bytes: usize) {
    assert_eq!(count, expected_count, "retained count");
    assert_eq!(bytes, expected_bytes, "retained size");
}

// Three logical slots. The reference uses expiry and size, never encoded data.
// Time 100..=199 fits a two-byte CBOR integer even at the final deadline.
pub fn check(input: &[u8]) -> Vec<Observation> {
    use InboxAppendOutcome::{AlreadyStored, Stored};
    use Observation as O;
    let mut vault = SessionVaultModel::new(
        VaultPolicy::new(30, 60).unwrap(),
        OpaqueInboxPolicy::new(3, 2, 96).unwrap(),
        DeterministicClock::new(100),
    );
    let mut slots = [None; 3];
    let mut seen = [false; 3];
    let mut now = 100;
    let mut observed = Vec::new();
    for byte in input.iter().take(32) {
        let op = byte % 8;
        if op >= 6 {
            let step = if op == 6 { 1 } else { 3 };
            now += step;
            vault.clock_mut().advance(step).unwrap();
            vault.poll();
            let before = slots;
            for slot in &mut slots {
                if slot.is_some_and(|(deadline, _)| deadline <= now) {
                    *slot = None;
                }
            }
            observed.push(if slots == before { O::Tick } else { O::Expired });
        } else {
            let slot = usize::from(op % 3);
            let deadline = now + if slot == 0 { 1 } else { 3 };
            // Fixed header + expiry + byte-string header + payload.
            let (len, cost) = if op < 3 { (1, 24) } else { (48, 72) };
            let wire = OpaqueEnvelope::new([op % 3 + 1; 16], deadline, vec![0x55; len])
                .unwrap()
                .encode_canonical()
                .unwrap();
            let live = slots.iter().flatten();
            let (expected, observation) = match slots[slot] {
                Some(entry) if entry == (deadline, cost) => (Ok(AlreadyStored), O::Retry),
                Some(_) => (Err(VaultError::Rejected), O::Conflict),
                None if live.clone().count() == 2 => {
                    (Err(VaultError::CapacityExceeded), O::CountFull)
                }
                None if live.map(|(_, n)| n).sum::<usize>() + cost > 96 => {
                    (Err(VaultError::CapacityExceeded), O::BytesFull)
                }
                None => {
                    slots[slot] = Some((deadline, cost));
                    let outcome = if seen[slot] { O::Reused } else { O::Stored };
                    seen[slot] = true;
                    (Ok(Stored), outcome)
                }
            };
            assert_eq!(vault.append_opaque(&wire), expected, "append result");
            observed.push(observation);
        }
        let live = slots.iter().flatten();
        verify_totals(
            vault.inbox_count(),
            vault.inbox_total_encoded_bytes(),
            live.clone().count(),
            live.map(|(_, n)| n).sum(),
        );
        assert_eq!(vault.state(), VaultState::Sealed);
    }
    observed
}
