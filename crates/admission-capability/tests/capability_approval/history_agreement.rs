//! Two separately written oracles for the same rules.
//!
//! The `admission_history` fuzz target has its own model, because it also needs
//! a second verifier, unequal deadlines and dropped replay entries. Where both
//! models can describe a history they must agree on it. No provider runs here.

#[allow(dead_code)]
#[path = "../support/admission_history.rs"]
mod scenario;

use super::review_model::{
    self, Action, Answer, Guest, Invitation, Model as ReviewModel, Outcome, short_histories,
};
use scenario::{Finish, Model as HistoryModel, Phase, Reply, Scene};
use session_core::InvitationLifecycle;

const fn same_guest(guest: Guest) -> scenario::Guest {
    match guest {
        Guest::A => scenario::Guest::A,
        Guest::B => scenario::Guest::B,
        Guest::Rival => scenario::Guest::Rival,
    }
}

const fn same_pick(pick: review_model::Pick) -> scenario::Pick {
    match pick {
        review_model::Pick::Oldest => scenario::Pick::Oldest,
        review_model::Pick::Newest => scenario::Pick::Newest,
    }
}

/// The first verifier does everything, as in the other model. Actions with
/// nothing to act on are never generated.
fn step(model: &mut HistoryModel, action: Action) -> Outcome {
    let reply = match action {
        Action::Submit(guest) => {
            let guest = same_guest(guest);
            let request = model.requests[guest as usize];
            let reply = model.verify(0, request, Reply::Verified, &mut Vec::new());
            match model.held[0][guest as usize].take() {
                Some(value) => {
                    model.reserve(value, 0, guest.slot(), Reply::Review, &mut Vec::new())
                }
                None => reply,
            }
        }
        Action::Deliver(pick, answer, slot) => {
            let index = model.position(same_pick(pick), slot).expect("a review");
            model.handles[index]
                .approve
                .get_or_insert(answer == Answer::Approve);
            model.answer(0, index, slot, &mut Vec::new())
        }
        Action::Lose(pick) => {
            let index = model.position(same_pick(pick), 0).expect("a review");
            model.handles.remove(index);
            return Outcome::Done;
        }
        Action::Cancel(slot) => model.cancel(0, slot).0,
        Action::Add(slot) => {
            let Phase::Approved(value) = model.slots[slot] else {
                panic!("an approval");
            };
            let reply = model.add(0, slot, Finish::Apply, &mut Vec::new());
            if reply == Reply::Added {
                let added = Guest::ALL.into_iter();
                let mut added = added.filter(|guest| same_guest(*guest) == value.request.guest);
                return Outcome::Added(added.next().expect("a known guest"));
            }
            reply
        }
        Action::Tick => {
            let next = match model.now {
                0 => model.just_before(),
                _ => model.next_end(),
            };
            model.now = next.expect("a later deadline");
            return Outcome::Done;
        }
        Action::Restart => {
            model.restart();
            return Outcome::Done;
        }
    };
    match reply {
        Reply::Review => Outcome::Review,
        Reply::Replay => Outcome::Replay,
        Reply::Rejected => Outcome::Refused,
        Reply::Approved => Outcome::Approved,
        Reply::Declined => Outcome::Declined,
        Reply::Misdirected => Outcome::Misdirected,
        Reply::Cancelled => Outcome::Cancelled,
        other => panic!("{other:?} has no counterpart"),
    }
}

fn assert_same_state(history: &HistoryModel, review: &ReviewModel, actions: &[Action]) {
    let (history, review) = (history.snapshot(), review.snapshot());
    for (ours, theirs) in history.slots.iter().zip(&review.slots) {
        let guest = |shown: Option<scenario::Shown>| shown.map(|shown| shown.guest);
        let theirs_guest = |guest: Option<Guest>| guest.map(same_guest);
        let invitation = match theirs.invitation {
            Invitation::Available => Some(InvitationLifecycle::Available),
            Invitation::Reserved => Some(InvitationLifecycle::Reserved),
            Invitation::Consumed => Some(InvitationLifecycle::Consumed),
            Invitation::Gone => None,
        };
        assert_eq!(
            (
                ours.invitation,
                guest(ours.waiting),
                guest(ours.approved),
                guest(ours.added),
                ours.members,
                ours.epoch,
            ),
            (
                invitation,
                theirs_guest(theirs.waiting),
                theirs_guest(theirs.approved),
                theirs_guest(theirs.added),
                theirs.members,
                theirs.epoch,
            ),
            "after {actions:?}"
        );
    }
    assert_eq!(
        history.entries,
        [review.replay_entries, 0],
        "after {actions:?}"
    );
}

#[test]
fn both_models_agree_on_every_short_history() {
    let histories = short_histories();
    for actions in &histories {
        let mut history = HistoryModel::new(Scene::decode(0));
        let mut review = ReviewModel::new();
        for (index, action) in actions.iter().enumerate() {
            let so_far = &actions[..=index];
            assert_eq!(
                step(&mut history, *action),
                review.step(*action),
                "after {so_far:?}"
            );
            assert_same_state(&history, &review, so_far);
        }
    }
    println!("histories={}", histories.len());
    assert!(histories.len() > 20_000);
}
