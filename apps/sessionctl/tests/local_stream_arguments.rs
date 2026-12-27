#[path = "../examples/local_stream/script.rs"]
mod script;
#[path = "../examples/local_stream/selection.rs"]
mod selection;

use std::ffi::OsString;

use script::{Role, Script, parse};
use selection::Selection;

fn selected(args: &[&str], case: &str) -> Option<(bool, bool)> {
    let args: Vec<_> = args.iter().map(Into::into).collect();
    let selection = Selection::parse(&args)?;
    Some((selection.list, selection.includes(case)))
}

#[test]
fn discovery_and_filters_distinguish_partial_exact_skipped_and_ignored() {
    let name = "local_stream::approval_mismatch";
    assert_eq!(selected(&[], name), Some((false, true)));
    assert_eq!(selected(&["approval", "--list"], name), Some((true, true)));
    assert_eq!(selected(&["missing"], name), Some((false, false)));
    assert_eq!(selected(&["--ignored"], name), Some((false, false)));
    assert_eq!(
        selected(&["--exact", "approval"], name),
        Some((false, false))
    );
    assert_eq!(selected(&[name, "--exact"], name), Some((false, true)));
    assert_eq!(
        selected(&["approval", "--skip", "mismatch"], name),
        Some((false, false))
    );
}

#[test]
fn role_arguments_never_select_tests() {
    for role in [
        "--child-host",
        "--child-guest",
        "--dialogue-host",
        "--dialogue-guest",
        "--dialogue",
    ] {
        for args in [vec![role], vec![role, "--list"], vec!["--skip", role]] {
            assert_eq!(selected(&args, "local_stream::conversation"), None);
        }
    }
}

fn invocation(args: &[&str]) -> Option<(Role, Script)> {
    parse(&args.iter().map(OsString::from).collect::<Vec<_>>())
}

#[test]
fn original_and_dialogue_arguments_select_exactly_one_role() {
    assert_eq!(invocation(&[]), Some((Role::Supervisor, Script::Original)));
    for (role, original, dialogue) in [
        (Role::Host, Some("--child-host"), "--dialogue-host"),
        (Role::Guest, Some("--child-guest"), "--dialogue-guest"),
        (Role::Supervisor, None, "--dialogue"),
    ] {
        if let Some(flag) = original {
            assert_eq!(invocation(&[flag]), Some((role, Script::Original)));
            assert_eq!(Script::Original.child(role), [flag]);
        }
        for rounds in 1..=8 {
            for (closer, host_closes) in [("host", true), ("guest", false)] {
                let args = [dialogue, &rounds.to_string(), closer];
                let script = Script::Dialogue {
                    rounds,
                    host_closes,
                };
                assert_eq!(invocation(&args), Some((role, script)));
                assert_eq!(script.child(role), args);
            }
        }
    }
}

#[test]
fn malformed_invocations_are_refused() {
    for flag in ["--dialogue-host", "--dialogue-guest", "--dialogue"] {
        for rounds in [
            "", "0", "9", "10", "01", "+1", "-1", " 1", "1 ", "1\n", "1.0", "0x1", "one",
            "\u{0661}",
        ] {
            assert_eq!(invocation(&[flag, rounds, "host"]), None, "{rounds:?}");
        }
        for closer in ["", "Host", "GUEST", "both", "host ", " guest", "hos", "1"] {
            assert_eq!(invocation(&[flag, "1", closer]), None, "{closer:?}");
        }
        for args in [
            &[flag][..],
            &[flag, "1"],
            &[flag, "host"],
            &[flag, "host", "1"],
            &["1", flag, "host"],
            &["1", "host", flag],
            &[flag, "1", "host", "extra"],
            &["extra", flag, "1", "host"],
            &["--", flag, "1", "host"],
            &[flag, "1", "host", "--list"],
            &[&format!("{flag}=1"), "host"],
            &[&format!("{flag}x"), "1", "host"],
        ] {
            assert_eq!(invocation(args), None, "{args:?}");
        }
    }
    for flag in ["--child-host", "--child-guest"] {
        assert_eq!(invocation(&[flag, "1", "host"]), None);
        assert_eq!(invocation(&[flag, "extra"]), None);
    }
    assert_eq!(invocation(&["--child"]), None);
}

#[test]
fn scripts_have_exact_texts_rounds_and_closer() {
    let original = Script::Original;
    assert_eq!((original.rounds(), original.host_closes()), (1, true));
    assert_eq!(original.question(1), "synthetic greeting");
    assert_eq!(original.answer(1), "synthetic reply");

    let (_, script) = invocation(&["--dialogue", "3", "guest"]).unwrap();
    assert_eq!((script.rounds(), script.host_closes()), (3, false));
    assert_eq!(script.question(1), "synthetic question 1 of 3");
    assert_eq!(script.answer(1), "synthetic answer 1 of 3");
    assert_eq!(script.question(3), "synthetic question 3 of 3");
    assert_eq!(script.answer(3), "synthetic answer 3 of 3");
}
