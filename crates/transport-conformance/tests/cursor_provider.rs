use std::{
    future::Future,
    pin::pin,
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

use session_protocol::OpaqueEnvelope;
use session_transport::{
    AcknowledgementLeaseV1, AcknowledgementRequest, BindingFingerprint, CanonicalEnvelope,
    CommittedReceivePageV1, Cursor, DeduplicationOutcomeV1, DepositRequest, DispatchControl,
    EnvelopeDelivery, MailboxIssueRequestV1, MailboxLifecycle, OperationBudget, PollRequest,
    PollWait, ReceiveCheckpointRevision, ReceiveCheckpointV1, ReceivePageCommitV1,
    ReceiveStateOwnerPort, TransportFailureCode, TransportProfileId,
};
use transport_conformance::{DeterministicLifecycleProviderV1, DeterministicReceiveStateOwnerV1};

const NOW: u64 = 1_700_000_000;

struct FixedControl {
    monotonic: Instant,
}

impl DispatchControl for FixedControl {
    fn monotonic_now(&self) -> Instant {
        self.monotonic
    }

    fn wall_now_unix_seconds(&self) -> Option<u64> {
        Some(NOW)
    }

    fn is_cancelled(&self) -> bool {
        false
    }
}

fn operation() -> (FixedControl, OperationBudget) {
    let monotonic = Instant::now();
    (
        FixedControl { monotonic },
        OperationBudget::new(monotonic + Duration::from_secs(30), 65_536, 1)
            .expect("bounded operation"),
    )
}

fn ready<T>(future: impl Future<Output = T>) -> T {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("deterministic provider operation must be immediately ready"),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Restart {
    BeforeCommit,
    AfterCommit,
    WithLease,
    ReplyLost,
    AfterAcceptance,
}

#[test]
fn cursor_provider_composes_with_owner_commit_acknowledgement_and_restart() {
    exercise_restart(Restart::AfterAcceptance, 1);
}

#[test]
fn only_committed_receive_pages_recover_acknowledgement_work() {
    for count in [1, 2] {
        for restart in [
            Restart::BeforeCommit,
            Restart::AfterCommit,
            Restart::WithLease,
            Restart::ReplyLost,
        ] {
            exercise_restart(restart, count);
        }
    }
}

fn exercise_restart(restart: Restart, count: u8) {
    let mut provider = DeterministicLifecycleProviderV1::new();
    let contract = provider.lifecycle_contract();
    let (control, budget) = operation();
    let issue = MailboxIssueRequestV1::new(
        TransportProfileId::FastV1,
        BindingFingerprint::from_bytes([0x11; 32]).expect("binding fingerprint"),
        NOW + 600,
        budget,
    )
    .expect("issue request");
    let authorities = ready(provider.issue(contract, issue, &control))
        .expect("issue mailbox")
        .into_authorities();
    let (binding, deposit, receive, acknowledgement, _rotation) = authorities.into_parts();

    let deposit_item = |provider: &mut DeterministicLifecycleProviderV1, tag: u8| {
        let envelope = CanonicalEnvelope::from_opaque(
            OpaqueEnvelope::new([tag; 16], NOW + 300, vec![tag; 32]).unwrap(),
        )
        .unwrap();
        let request = DepositRequest::new(envelope, budget).unwrap();
        *ready(EnvelopeDelivery::deposit(
            provider, &deposit, request, &control,
        ))
        .unwrap()
        .delivery_id()
    };
    let expected: Vec<_> = (1..=count)
        .map(|tag| deposit_item(&mut provider, tag))
        .collect();
    let start = || {
        ReceiveCheckpointV1::new_generation(
            binding,
            ReceiveCheckpointRevision::new(1).unwrap(),
            NOW,
        )
        .unwrap()
    };
    let checkpoint = start();
    let poll = |provider: &mut DeterministicLifecycleProviderV1,
                checkpoint: &ReceiveCheckpointV1| {
        let request = checkpoint
            .poll_request(8, 65_536, PollWait::immediate(), budget, NOW)
            .unwrap();
        ready(EnvelopeDelivery::poll(
            provider, &receive, request, &control,
        ))
        .unwrap()
    };
    let mut owner = DeterministicReceiveStateOwnerV1::new();
    let mut batch = poll(&mut provider, &checkpoint);
    if restart == Restart::BeforeCommit {
        assert_eq!(batch.len(), expected.len());
        owner = owner.restart();
        assert!(owner.load_checkpoint(&binding, NOW).unwrap().is_none());
        assert!(
            owner
                .recover_acknowledgement(&binding, NOW)
                .unwrap()
                .is_none()
        );
        batch = poll(&mut provider, &checkpoint);
    }
    assert!(batch.next_cursor().is_some());
    assert!(
        batch
            .items()
            .iter()
            .map(|item| item.delivery_id())
            .eq(expected.iter())
    );
    let transition = ReceivePageCommitV1::new(checkpoint, batch).unwrap();
    let committed = owner.commit_receive_page(transition, NOW).unwrap();
    assert_eq!(
        committed.deduplication_outcomes(),
        vec![DeduplicationOutcomeV1::Stored; expected.len()]
    );
    let mut lease = if restart == Restart::AfterCommit {
        owner = owner.restart();
        assert!(owner.lease_acknowledgement(committed, NOW).is_err());
        owner
            .recover_acknowledgement(&binding, NOW)
            .unwrap()
            .unwrap()
    } else {
        owner
            .lease_acknowledgement(committed, NOW)
            .unwrap()
            .unwrap()
    };
    let send = |provider: &mut DeterministicLifecycleProviderV1,
                ids: &session_transport::BoundedDeliveryIds| {
        assert!(
            ids.as_slice() == expected.as_slice(),
            "wrong recovery scope at {restart:?}"
        );
        let request = AcknowledgementRequest::new(
            session_transport::BoundedDeliveryIds::new(ids.as_slice().to_vec()).unwrap(),
            budget,
        );
        ready(EnvelopeDelivery::acknowledge(
            provider,
            &acknowledgement,
            request,
            &control,
        ))
        .unwrap();
    };
    if matches!(restart, Restart::WithLease | Restart::ReplyLost) {
        if restart == Restart::ReplyLost {
            send(&mut provider, lease.delivery_ids());
        }
        let stale = lease;
        owner = owner.restart();
        lease = owner
            .recover_acknowledgement(&binding, NOW)
            .unwrap()
            .unwrap();
        assert!(owner.accept_acknowledgement(stale).is_err());
        // Poll from the start to observe provider state independently of
        // the persisted cursor, which would hide even unacknowledged items.
        let visible = poll(&mut provider, &start());
        let outstanding = if restart == Restart::ReplyLost {
            0
        } else {
            expected.len()
        };
        assert_eq!(visible.len(), outstanding, "{restart:?}");
    }
    send(&mut provider, lease.delivery_ids());
    owner.accept_acknowledgement(lease).unwrap();
    assert!(poll(&mut provider, &start()).is_empty());
    let mut owner = owner.restart();
    assert!(
        owner
            .recover_acknowledgement(&binding, NOW)
            .unwrap()
            .is_none()
    );
    let resumed = owner.load_checkpoint(&binding, NOW).unwrap().unwrap();
    assert_eq!(resumed.revision().get(), 2);
    assert!(resumed.poll_cursor().is_some());
    assert!(poll(&mut provider, &resumed).is_empty());

    // A positive resume distinguishes a working cursor from an empty stub.
    let next_id = deposit_item(&mut provider, count + 1);
    let resumed_page = poll(&mut provider, &resumed);
    assert_eq!(resumed_page.len(), 1);
    assert!(resumed_page.items()[0].delivery_id() == &next_id);
}

#[test]
fn cursor_provider_rejects_changed_exact_retry_and_unissued_cursor() {
    let mut provider = DeterministicLifecycleProviderV1::new();
    let contract = provider.lifecycle_contract();
    let (control, budget) = operation();
    let issue = MailboxIssueRequestV1::new(
        TransportProfileId::FastV1,
        BindingFingerprint::from_bytes([0x21; 32]).expect("binding fingerprint"),
        NOW + 600,
        budget,
    )
    .expect("issue request");
    let (binding, deposit, receive, _acknowledgement, _rotation) =
        ready(provider.issue(contract, issue, &control))
            .expect("issue mailbox")
            .into_authorities()
            .into_parts();

    let first = CanonicalEnvelope::from_opaque(
        OpaqueEnvelope::new([0x51; 16], NOW + 300, vec![0x61; 32]).expect("first opaque envelope"),
    )
    .expect("first canonical envelope");
    ready(EnvelopeDelivery::deposit(
        &mut provider,
        &deposit,
        DepositRequest::new(first, budget).expect("first deposit"),
        &control,
    ))
    .expect("first deposit accepted");

    let changed = CanonicalEnvelope::from_opaque(
        OpaqueEnvelope::new([0x51; 16], NOW + 300, vec![0x62; 32])
            .expect("changed opaque envelope"),
    )
    .expect("changed canonical envelope");
    let Err(conflict) = ready(EnvelopeDelivery::deposit(
        &mut provider,
        &deposit,
        DepositRequest::new(changed, budget).expect("changed retry"),
        &control,
    )) else {
        panic!("changed bytes under one envelope ID must fail");
    };
    assert_eq!(conflict.code(), TransportFailureCode::IdempotencyConflict);

    let poll = PollRequest::new(
        Some(Cursor::new(u64::MAX.to_be_bytes().to_vec()).expect("cursor")),
        8,
        65_536,
        PollWait::immediate(),
        budget,
    )
    .expect("unissued cursor request shape");
    let Err(invalid) = ready(EnvelopeDelivery::poll(
        &mut provider,
        &receive,
        poll,
        &control,
    )) else {
        panic!("unissued cursor must fail");
    };
    assert_eq!(invalid.code(), TransportFailureCode::InvalidCursor);

    assert_eq!(binding.generation().get(), 1);
}
