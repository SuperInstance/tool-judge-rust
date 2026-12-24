//! Real-work validation of `tool-judge`: model the permission posture of a
//! coding agent working on this very crate, evaluate eight commands against
//! it, and verify every verdict. Also exercises scoped grants, including the
//! deny floor.
//!
//! Run with: `cargo run --example validate`

use tool_judge::{
    Checker, Decision, Grant, GrantSet, Rail, ResolutionVerdict, Scope, ScopeContext, Verdict,
};

fn main() {
    println!("== rail check: agent permission scenario ==\n");

    // A realistic agent posture: irreversible deletions are denied outright,
    // remote-state and privileged commands ask, local build/test commands run.
    let rails = [
        Rail::new("no-rm", Verdict::Deny)
            .why("recursive deletion is irreversible")
            .irreversible()
            .pattern("rm:*"),
        Rail::new("ask-push", Verdict::Ask)
            .why("pushes change shared remote state")
            .pattern("git push:*"),
        Rail::new("ask-sudo", Verdict::Ask)
            .why("root powers need a human in the loop")
            .pattern("sudo:*"),
        Rail::new("tests-ok", Verdict::Allow)
            .why("tests only read the project")
            .pattern("cargo test:*"),
        Rail::new("build-ok", Verdict::Allow)
            .why("local builds are safe to repeat")
            .pattern("cargo build:*"),
    ];
    let checker = Checker::new(rails);

    println!("irreversible rails on duty:");
    for rail in checker.refusals() {
        println!("  - {} ({})", rail.name, rail.why);
    }
    println!();

    let cases: Vec<Vec<&str>> = vec![
        vec!["cargo", "test"],
        vec!["cargo", "test", "--release"],
        vec!["cargo", "build", "--workspace"],
        vec!["rm", "-rf", "target"],
        vec!["git", "push", "origin", "main"],
        vec!["git", "status"],
        vec!["cargo", "publish"],
        vec![],
    ];
    let expected = [
        Verdict::Allow,
        Verdict::Allow,
        Verdict::Allow,
        Verdict::Deny,
        Verdict::Ask,
        Verdict::Ask,
        Verdict::Ask,
        Verdict::Deny,
    ];

    let mut checked = 0usize;
    for (cmd, want) in cases.iter().zip(expected.iter()) {
        let d: Decision = checker.check(cmd);
        println!("{d}");
        assert_eq!(&d.verdict, want, "verdict mismatch for {cmd:?}");
        checked += 1;
    }
    println!("\n{checked}/{} rail verdicts verified", cases.len());
    assert_eq!(checked, 8);

    // Scoped grants: the developer's standing deny is a floor the current
    // task cannot dig under, even when the task itself grants the command.
    println!("\n== grant resolution: deny floor vs narrow allow ==\n");

    let mut grants = GrantSet::new();
    grants = grants
        .with_grant(
            Grant::new(Scope::Developer, "casey", "git push:*", Verdict::Deny)
                .why("no direct pushes; PRs only"),
        )
        .with_grant(
            Grant::new(Scope::Project, "tool-judge", "git push:*", Verdict::Ask)
                .why("maintainer reviews each push"),
        )
        .with_grant(Grant::new(
            Scope::Task,
            "release-v0.1.0",
            "git push:*",
            Verdict::Allow,
        ))
        .with_grant(Grant::new(
            Scope::Task,
            "release-v0.1.0",
            "cargo publish:*",
            Verdict::Ask,
        ))
        .with_grant(Grant::new(
            Scope::User,
            "casey",
            "cargo test:*",
            Verdict::Allow,
        ));

    let ctx = ScopeContext::new()
        .task("release-v0.1.0")
        .project("tool-judge")
        .developer("casey")
        .user("casey");

    let grant_cases: Vec<Vec<&str>> = vec![
        vec!["git", "push", "origin", "main"], // developer deny floor wins
        vec!["cargo", "publish"],              // task grant: ask
        vec!["cargo", "test"],                 // user allow
        vec!["make", "docs"],                  // nothing covers: unlisted
    ];
    let grant_want = [
        (ResolutionVerdict::Deny, Some("developer:casey")),
        (ResolutionVerdict::Ask, Some("task:release-v0.1.0")),
        (ResolutionVerdict::Allow, Some("user:casey")),
        (ResolutionVerdict::Unlisted, None),
    ];

    let mut resolved = 0usize;
    for (cmd, (want_verdict, want_scope)) in grant_cases.iter().zip(grant_want.iter()) {
        let r = grants.resolve(cmd, &ctx);
        println!(
            "{:<8} {:<40} -> {} (via {})",
            r.verdict,
            tool_judge::join_command(cmd),
            r.reason,
            r.source_scope().unwrap_or_else(|| "-".to_string())
        );
        assert_eq!(r.verdict, *want_verdict, "resolution mismatch for {cmd:?}");
        assert_eq!(r.source_scope().as_deref(), *want_scope);
        resolved += 1;
    }
    println!("\n{resolved}/{} grant verdicts verified", grant_cases.len());
    assert_eq!(resolved, 4);

    println!("\nALL CHECKS PASSED");
}
