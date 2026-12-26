//! # tool-judge
//!
//! Declarative rails for agent command permissions: patterns in, verdicts
//! out, no model involved.
//!
//! This is the Rust port of the `tool-judge` enforcement core. It answers one
//! question — *may this agent run this command?* — deterministically, so the
//! answer cannot be talked into changing.
//!
//! # The split that makes the whole thing honest
//!
//! ```text
//! deterministic layer (this crate)   enforces. No model, no network, no
//!                                    chance of being talked into anything.
//!
//! goal-fit layer (advisory)          advises. A model, may be wrong, fails
//!                                    open, annotates rather than blocks.
//! ```
//!
//! Conflating them is how a "safety layer" becomes an unreliable one. An
//! agent that asks a language model whether it may run `rm -rf` has built a
//! suggestion box where it needed a wall. This crate is the wall.
//!
//! # Two halves
//!
//! * the **rails** half — a project's *rails*: named constraints that turn an
//!   argv vector into a [`Verdict`]. [`Checker`] evaluates deny → ask → allow
//!   and fails closed: a command that matches no rail is [`Verdict::Ask`],
//!   never silently allowed.
//! * the **scope** half — *grants* scoped to the work instead of the machine:
//!   task < session < project < hardware < developer < user. A deny at any
//!   applicable scope is a floor no narrower allow can dig under; the
//!   narrowest live scope decides the rest, with the newest grant winning
//!   within a scope.
//!
//! # Quickstart
//!
//! ```
//! use tool_judge::{Checker, Rail, Verdict};
//!
//! let checker = Checker::new([
//!     Rail::new("no-rm", Verdict::Deny)
//!         .why("deletion is irreversible")
//!         .irreversible()
//!         .pattern("rm:*"),
//!     Rail::new("push-ask", Verdict::Ask)
//!         .why("pushes change remote state")
//!         .pattern("git push:*"),
//!     Rail::new("tests-ok", Verdict::Allow).pattern("cargo test:*"),
//! ]);
//!
//! assert_eq!(checker.check(&["rm", "-rf", "target"]).verdict, Verdict::Deny);
//! assert_eq!(checker.check(&["git", "push", "origin", "main"]).verdict, Verdict::Ask);
//! assert_eq!(checker.check(&["cargo", "test"]).verdict, Verdict::Allow);
//!
//! // Unlisted is ASK, not ALLOW: an empty allowlist is permission to do
//! // nothing that was declared safe.
//! assert_eq!(checker.check(&["curl", "https://example.com"]).verdict, Verdict::Ask);
//! ```
//!
//! # Pattern format
//!
//! Rails and grants share one pattern dialect, `<program>:<arg-glob>`:
//!
//! ```text
//! "git push:*"        program "git push", any arguments
//! ".venv/bin/python*" whole-string glob, because the head has a "/" and
//!                     therefore is a path, not a bare program
//! ```
//!
//! A head before the first `:` is a bare program when it contains no `/`
//! and no glob character; anything else is a whole-string glob. Programs may
//! be several words — `"git push"` — and match a *prefix* of argv, so
//! subcommand rails actually fire.
//!
//! # What deny rules catch
//!
//! Deny and ask rules also match a program called by its full path, and a
//! command run through `sudo`, `env`, `nice`, `timeout`, `xargs` and similar
//! wrappers. An argv that cannot be read (empty, a whole command line in one
//! string, `env -S`) is denied. A deny grant also applies when the context
//! does not name its scope.
//!
//! **Text patterns cannot stop a determined command.** Reordered or respelled
//! flags (`-fr`, `-r -f`, `--recursive`), options before a subcommand
//! (`git -C . push`), `sh -c "..."`, `python -c`, `find -delete`, aliases,
//! copies and symlinks all get past a deny rule. Use these rules to catch
//! mistakes. To contain an agent, use a sandbox. In allow rules `*` also
//! crosses argument boundaries, so `rm:-rf /tmp/*` allows
//! `rm -rf /tmp/a /etc`.
//!
//! # License
//!
//! MIT.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod rails;
mod scope;

pub use rails::{join_command, quote_arg, Checker, Decision, Pattern, Rail, Verdict};
pub use scope::{
    applicable_scopes, Grant, GrantSet, Resolution, ResolutionVerdict, Scope, ScopeContext,
    UnknownScope,
};
