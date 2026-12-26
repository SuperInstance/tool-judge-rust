# tool-judge

[![crates.io](https://img.shields.io/crates/v/tool-judge.svg)](https://crates.io/crates/tool-judge)
[![docs.rs](https://img.shields.io/docsrs/tool-judge)](https://docs.rs/tool-judge)
[![CI](https://github.com/SuperInstance/tool-judge-rust/actions/workflows/ci.yml/badge.svg)](https://github.com/SuperInstance/tool-judge-rust/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Deterministic command-permission rails for agents: **patterns in, verdicts
out, no model involved.**

`tool-judge` answers one question — *may this agent run this command?* — with
pure functions over declared rules, so the answer cannot be talked into
changing. It is the Rust port of the `tool-judge` enforcement core.

## The split that makes the whole thing honest

```text
deterministic layer (this crate)   enforces. No model, no network, no
                                   chance of being talked into anything.

goal-fit layer (advisory)          advises. A model, may be wrong, fails
                                   open, annotates rather than blocks.
```

Conflating them is how a "safety layer" becomes an unreliable one. An agent
that asks a language model whether it may run `rm -rf` has built a
suggestion box where it needed a wall. This crate is the wall.

## Quickstart

```rust
use tool_judge::{Checker, Rail, Verdict};

let checker = Checker::new([
    Rail::new("no-rm", Verdict::Deny)
        .why("deletion is irreversible")
        .irreversible()
        .pattern("rm:*"),
    Rail::new("push-ask", Verdict::Ask)
        .why("pushes change remote state")
        .pattern("git push:*"),
    Rail::new("tests-ok", Verdict::Allow).pattern("cargo test:*"),
]);

assert_eq!(checker.check(&["rm", "-rf", "target"]).verdict, Verdict::Deny);
assert_eq!(checker.check(&["git", "push", "origin", "main"]).verdict, Verdict::Ask);
assert_eq!(checker.check(&["cargo", "test"]).verdict, Verdict::Allow);
// Unlisted is ASK, not ALLOW: an empty allowlist is permission to do
// nothing that was declared safe.
assert_eq!(checker.check(&["curl", "https://example.com"]).verdict, Verdict::Ask);
```

Evaluation order is the security property: **deny → ask → allow**, first
hit wins, and anything unlisted fails closed to `Ask`.

## Pattern format

Rails and grants share one dialect, `<program>:<arg-glob>`:

```text
"git push:*"        program "git push", any arguments
".venv/bin/python*" whole-string glob, because the head has a "/" and
                    therefore is a path, not a bare program
```

A head before the first `:` is a bare program when it contains no `/` and no
glob character (`*`, `?`, `[`); anything else is a whole-string glob.
Programs may be several words — `"git push"` — and match a *prefix* of argv,
so subcommand rails actually fire.

Glob syntax: `*` (any run of characters, including none), `?` (exactly one
character), `[abc]`, `[a-z]`, `[!abc]` (bracket expressions). Matching is
case-sensitive. The glob engine is hand-rolled: this crate takes **zero
external dependencies** on principle.

## What deny rules catch, and what they cannot

Deny and ask rules match more widely than allow rules:

* a program called by its full path: `rm:*` catches `/bin/rm`;
* a command run through `sudo`, `doas`, `env`, `nice`, `nohup`, `timeout`,
  `xargs` and similar wrappers. Every later word is tried as the start of a
  command, so `sudo echo rm` is denied too;
* a pattern with more colons than one: `npm run build:prod` matches.

An argv that cannot be read is denied: an empty one, a whole command line in
one string, `env -S`, or a wrapped command of more than 4096 words.

**Text patterns cannot stop a determined command.** These get past a
`rm -rf:*` or `git push:*` deny rule:

* other spellings of the flags: `rm -fr`, `rm -r -f`, `rm --recursive`;
* options before a subcommand: `git -C . push`;
* programs that run text or delete by themselves: `sh -c "rm -rf x"`,
  `python -c`, `find -delete`;
* aliases, copies, symlinks and unlisted wrappers.

Use these rules to catch mistakes and to make intent explicit. To contain an
agent you do not trust, use a sandbox.

Allow rules are exact about the program, but `*` also crosses argument
boundaries: `rm:-rf /tmp/*` allows `rm -rf /tmp/a /etc`.

## Scoped grants: permissions that travel with the work

Flat allowlists have no idea what any entry was for. The same command is
safe in one project and meaningless in another. So grants are scoped, and
scopes nest — narrowest wins, with one deliberate exception:

```text
task       <- this piece of work, dies with it
session    <- this working session
project    <- this directory and its rails
hardware   <- this physical machine (a specific Orin, a specific G1)
developer  <- this person, across projects
user       <- everything, everywhere

DENY at ANY applicable scope wins. Then narrowest-to-widest for the rest.
```

A deny is a **floor no scope can dig under**: a project cannot allow what the
developer denied globally, because "I opened a folder and it lost my safety
rails" is not an acceptable failure mode. The cost is honest: you cannot
locally re-enable something denied for you — to un-deny, edit the wider
scope. A deny also applies when the context does not name its scope at all;
only naming a different key (another project, another box) leaves it behind.
Allow and ask need the scope to be named.

```rust
use tool_judge::{Grant, GrantSet, ResolutionVerdict, Scope, ScopeContext, Verdict};

let mut grants = GrantSet::new();
grants = grants.with_grant(Grant::new(Scope::Developer, "casey", "rm:*", Verdict::Deny));
grants = grants.with_grant(Grant::new(Scope::Task, "cleanup", "rm:*", Verdict::Allow));

let ctx = ScopeContext::new().task("cleanup").developer("casey");
let res = grants.resolve(&["rm", "-rf", "build"], &ctx);
assert_eq!(res.verdict, ResolutionVerdict::Deny); // developer floor wins
```

Within one scope, the **newest grant wins**: granting something again is how
you change your mind. A command no grant covers resolves to `Unlisted` —
distinct from `Ask`, because "no grant covers this" and "the project has
not declared this command" should not be conflated in audit logs.

## Example

`examples/validate.rs` models a realistic agent permission posture and
verifies every verdict:

```console
$ cargo run --example validate
```

## Dependencies

None. The glob engine is hand-rolled and the crate uses only the standard
library, on principle: an enforcement layer should not carry a supply chain.
Edition 2021.

## License

MIT — see [LICENSE](LICENSE).
