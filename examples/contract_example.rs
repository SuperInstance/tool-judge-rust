// Compile-verified copy of the CONTRACT.md example.
fn main() {
    use tool_judge::{Checker, Rail, Verdict};
    let checker = Checker::new([
        Rail::new("no-rm", Verdict::Deny).pattern("rm:*"),
        Rail::new("tests-ok", Verdict::Allow).pattern("cargo test:*"),
    ]);
    assert_eq!(checker.check(&["rm", "-rf", "target"]).verdict, Verdict::Deny);
    assert_eq!(checker.check(&["curl", "https://example.com"]).verdict, Verdict::Ask);
}
