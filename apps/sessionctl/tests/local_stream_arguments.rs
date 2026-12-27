#[path = "../examples/local_stream/selection.rs"]
mod selection;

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
    for role in ["--child-host", "--child-guest"] {
        for args in [vec![role], vec![role, "--list"], vec!["--skip", role]] {
            assert_eq!(selected(&args, "local_stream::conversation"), None);
        }
    }
}
