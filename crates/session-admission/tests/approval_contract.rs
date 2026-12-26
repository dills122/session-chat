use session_admission::{
    AdmissionContractError, AdmissionMethod, ApprovalContext, ApprovalDecision, ApprovalReview,
    PendingAdmission, ReviewBinding, ReviewedDecision,
};

const INVITATION_ID: [u8; 16] = [0x11; 16];
const REQUEST_ID: [u8; 16] = [0x22; 16];
const KEY_PACKAGE_REFERENCE: [u8; 32] = [0x33; 32];
const EXPIRES_AT: u64 = 1_700_000_120;

struct FakePendingAdmission(ReviewBinding);

impl PendingAdmission for FakePendingAdmission {
    fn approval_context(&self) -> ApprovalContext {
        *self.0.context()
    }

    fn take_review(&mut self) -> Option<ApprovalReview> {
        self.0.take_review()
    }
}

fn context() -> ApprovalContext {
    ApprovalContext::new(
        AdmissionMethod::SecretCapability,
        INVITATION_ID,
        REQUEST_ID,
        KEY_PACKAGE_REFERENCE,
        EXPIRES_AT,
    )
    .expect("nonzero fixed test context")
}

#[test]
fn approval_contract_is_object_safe_and_carries_no_membership_authority() {
    let mut pending: Box<dyn PendingAdmission> =
        Box::new(FakePendingAdmission(ReviewBinding::open(context())));
    let observed = pending.approval_context();
    let review = pending.take_review().expect("first review");
    assert_eq!(review.context(), &observed);
    assert!(pending.take_review().is_none(), "reissued a review");

    assert_eq!(observed.method(), AdmissionMethod::SecretCapability);
    assert_eq!(observed.invitation_id(), &INVITATION_ID);
    assert_eq!(observed.join_request_id(), &REQUEST_ID);
    assert_eq!(observed.key_package_reference(), &KEY_PACKAGE_REFERENCE);
    assert_eq!(observed.expires_at_unix_seconds(), EXPIRES_AT);
    assert_eq!(ApprovalDecision::Approve, ApprovalDecision::Approve);
    assert_ne!(ApprovalDecision::Approve, ApprovalDecision::Reject);
}

#[test]
fn invalid_or_ambiguous_approval_context_is_rejected() {
    for (invitation_id, request_id, key_package_reference, expires_at) in [
        ([0; 16], REQUEST_ID, KEY_PACKAGE_REFERENCE, EXPIRES_AT),
        (INVITATION_ID, [0; 16], KEY_PACKAGE_REFERENCE, EXPIRES_AT),
        (INVITATION_ID, REQUEST_ID, [0; 32], EXPIRES_AT),
        (INVITATION_ID, REQUEST_ID, KEY_PACKAGE_REFERENCE, 0),
    ] {
        assert_eq!(
            ApprovalContext::new(
                AdmissionMethod::SecretCapability,
                invitation_id,
                request_id,
                key_package_reference,
                expires_at,
            ),
            Err(AdmissionContractError::InvalidContext)
        );
    }
}

#[test]
fn approval_context_debug_output_redacts_identifiers_and_key_reference() {
    let rendered = format!("{:?}", context());

    assert!(rendered.contains("SecretCapability"));
    assert!(rendered.contains("expires_at_unix_seconds"));
    assert!(!rendered.contains("invitation_id"));
    assert!(!rendered.contains("join_request_id"));
    assert!(!rendered.contains("key_package_reference"));
    assert!(!rendered.contains("17, 17"));
    assert!(!rendered.contains("34, 34"));
    assert!(!rendered.contains("51, 51"));
}

fn open() -> (ReviewBinding, ApprovalReview) {
    let mut binding = ReviewBinding::open(context());
    let review = binding.take_review().expect("first review");
    (binding, review)
}

/// Both answers are checked. A match on approvals alone would let a decline for
/// one request release another.
#[test]
fn only_the_review_of_this_binding_answers_it() {
    let answers: [fn(ApprovalReview) -> ReviewedDecision; 2] =
        [ApprovalReview::approve, ApprovalReview::reject];
    let decisions = [ApprovalDecision::Approve, ApprovalDecision::Reject];
    for (answer, decision) in answers.into_iter().zip(decisions) {
        let (first, first_review) = open();
        let (second, second_review) = open();
        // Everything a reviewer can see is equal. Only the instance differs.
        assert_eq!(first.context(), second.context());
        assert_eq!(first_review.context(), second_review.context());

        let (first_answer, second_answer) = (answer(first_review), answer(second_review));
        assert_eq!(first_answer.decision(), decision);
        assert!(first.accepts(&first_answer) && second.accepts(&second_answer));
        assert!(!first.accepts(&second_answer) && !second.accepts(&first_answer));
    }
}

/// An allocator may reuse a freed address at once. An outstanding review or
/// answer keeps its own instance alive, so a later binding is always different.
#[test]
fn an_old_answer_never_matches_a_later_review_of_an_equal_request() {
    let (binding, review) = open();
    drop(binding);
    let old = review.approve();
    for _ in 0..1_000 {
        let (binding, review) = open();
        assert!(!binding.accepts(&old), "accepted an earlier review");
        assert!(binding.accepts(&review.approve()));
    }
}

#[test]
fn a_lost_review_is_never_reissued() {
    let (mut binding, review) = open();
    drop(review);
    assert!(binding.take_review().is_none());
}

#[test]
fn review_diagnostics_show_no_identifier_and_do_show_the_decision() {
    let (binding, review) = open();
    let mut shown = format!("{binding:?} {review:?}");
    let answer = review.approve();
    shown.push_str(&format!(" {answer:?}"));
    assert!(shown.contains("Approve") && shown.contains("SecretCapability"));
    for hidden in [
        format!("{INVITATION_ID:?}"),
        format!("{REQUEST_ID:?}"),
        format!("{KEY_PACKAGE_REFERENCE:?}"),
        "invitation_id".to_owned(),
        "instance".to_owned(),
    ] {
        assert!(!shown.contains(&hidden), "a hidden field was formatted");
    }
}

// Neither half nor the answer can be duplicated, printed as bytes or built from
// a separate decision. Each line fails to compile if the trait is implemented.
macro_rules! is_never {
    ($type:ty: $($bound:path),+ $(,)?) => {$(
        const _: () = {
            trait AmbiguousIf<Marker> {
                const CHECK: () = ();
            }
            impl<T> AmbiguousIf<()> for T {}
            impl<T: $bound> AmbiguousIf<u8> for T {}
            <$type as AmbiguousIf<_>>::CHECK
        };
    )+};
}
is_never!(ApprovalReview: Clone, Default, PartialEq, From<ApprovalContext>, AsRef<[u8]>);
is_never!(ReviewBinding: Clone, Default, PartialEq, From<ApprovalContext>, AsRef<[u8]>);
is_never!(ReviewedDecision: Clone, Default, PartialEq, From<ApprovalDecision>, AsRef<[u8]>);
