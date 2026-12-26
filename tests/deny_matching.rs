//! Deny and ask rules match more widely than allow rules.

use tool_judge::*;

fn deny(pattern: &str, argv: &[&str]) -> Verdict {
    Checker::new([
        Rail::new("no", Verdict::Deny).pattern(pattern),
        Rail::new("all", Verdict::Allow).pattern("*"),
    ])
    .check(argv)
    .verdict
}

#[test]
fn deny_pattern_containing_a_colon_matches() {
    for (p, a) in [
        (
            "curl http://evil.test*",
            &["curl", "http://evil.test/x"][..],
        ),
        ("curl http://evil.test:*", &["curl", "http://evil.test"]),
        ("npm run build:prod", &["npm", "run", "build:prod"]),
        ("npm run db:drop:*", &["npm", "run", "db:drop", "--yes"]),
        ("/bin/rm:*", &["/bin/rm", "-rf", "x"]),
    ] {
        assert_eq!(deny(p, a), Verdict::Deny, "{p}");
    }
}

#[test]
fn deny_survives_paths_and_wrappers() {
    for a in [
        &["/bin/rm", "-rf", "x"][..],
        &["sudo", "rm", "-rf", "x"],
        &["/usr/bin/sudo", "-u", "root", "/bin/rm", "x"],
        &["env", "A=1", "rm", "x"],
        &["nice", "-n", "5", "timeout", "9", "rm", "x"],
    ] {
        assert_eq!(deny("rm:*", a), Verdict::Deny, "{a:?}");
    }
    // Allow rules stay exact.
    let c = Checker::new([Rail::new("ok", Verdict::Allow).pattern("ls:*")]);
    for a in [&["/tmp/ls"][..], &["sudo", "ls"], &["env", "ls"]] {
        assert_eq!(c.check(a).verdict, Verdict::Ask, "{a:?}");
    }
    // A word that only contains the name is left alone.
    assert_eq!(deny("rm:*", &["sudo", "ls", "rmdir"]), Verdict::Allow);
}

#[test]
fn a_silently_dead_pattern_with_extra_spaces_matches() {
    assert_eq!(deny("git  push :*", &["git", "push"]), Verdict::Deny);
}

#[test]
fn what_cannot_be_parsed_is_denied() {
    for a in [
        &["rm -rf /"][..],
        &["/bin/rm -rf /"],
        &[""],
        &["ls", "a\0b"],
        &["env", "-S", "rm -rf /"],
        &["env", "--split-string=rm x"],
    ] {
        assert_eq!(deny("rm:*", a), Verdict::Deny, "{a:?}");
    }
    let g = GrantSet::new();
    let r = g.resolve::<&str>(&[], &ScopeContext::new());
    assert_eq!(r.verdict, ResolutionVerdict::Deny);
}

#[test]
fn scoped_deny_holds_when_the_scope_is_unnamed() {
    for scope in Scope::all() {
        let g = GrantSet::new().with_grant(Grant::new(scope, "k", "rm:*", Verdict::Deny));
        let r = g.resolve(&["rm"], &ScopeContext::new());
        assert_eq!(r.verdict, ResolutionVerdict::Deny, "{scope:?}");
        assert_eq!(g.applicable(&ScopeContext::new()).len(), 1);
    }
    // A scope named as something else is still a different place.
    let g = GrantSet::new().with_grant(Grant::new(Scope::Project, "a", "rm:*", Verdict::Deny));
    let r = g.resolve(&["rm"], &ScopeContext::new().project("b"));
    assert_eq!(r.verdict, ResolutionVerdict::Unlisted);
}

#[test]
fn quoting_matches_shlex_on_non_ascii() {
    assert_eq!(quote_arg("é"), "'é'");
}

#[test]
fn brackets_agree_with_fnmatch() {
    // Expected values from Python's fnmatch.fnmatchcase.
    for (p, t, want) in [
        ("[]^-!]", "^", false),
        ("[!]--]", "]", true),
        ("[]-a]", "_", true),
    ] {
        let got = Pattern::compile(p).matches(&[t]);
        assert_eq!(got, want, "{p} {t}");
    }
}
