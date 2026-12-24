# tool-judge port — progress log

2026-12-24 (Asia/Shanghai), subagent tool-judge-port.

## Source audit
- Read `/root/audit2/tool-judge/tool_judge/rails.py` and `scope.py` (core only;
  telegram/TUI/MCP/goalfit/compile.py/audit.py out of scope per task).
- LICENSE copied verbatim from `/root/phi-address/LICENSE` (MIT, copyright
  SuperInstance 2026 — the on-disk text governs "copy exactly"; the task
  parenthetical naming an individual did not match the file's actual
  copyright line).
- crates.io name check: `GET /api/v1/crates/tool-judge` →
  `{"errors":[{"detail":"crate `tool-judge` does not exist"}]}` → name free.

## Port decisions
- `rails.rs`: `Verdict` (ordered worst-first, `as_str()` lowercase wire form),
  `Decision` (pub fields, Python-compatible Display `DENY [rail] reason
  note: ...`), `quote_arg`/`join_command` (shlex.quote-compatible),
  `Pattern` (program-vs-whole-glob compile rule preserved exactly; empty head
  edge case `":*"` compiles to empty program and matches only an empty first
  argv word — verified against the Python join-and-compare semantics),
  hand-rolled dependency-free fnmatch-style glob (`*`, `?`, `[...]`,
  `[!...]`, ranges, leading-`]` literal member, unterminated-`[` literal),
  case-sensitive. `Rail` + builder. `Checker`: deny→ask→allow, first hit
  wins, empty argv → DENY/malformed, unlisted → ASK (fails closed).
- `scope.rs`: `Scope` enum `Task<Session<Project<Hardware<Developer<User`
  (derived Ord = precedence), `FromStr` w/ `UnknownScope` error,
  `ScopeContext` + `applicable_scopes` (narrowest-first, skips absent).
  `Grant` with `f64 created_at` (metadata; newest-wins is by insertion
  order, exactly as Python). `ResolutionVerdict` superset {Deny,Ask,Allow,
  Unlisted} — Unlisted is distinct from Ask, preserved. `GrantSet::resolve`:
  pass 1 deny floor at any live scope, pass 2 narrowest-first allow/ask with
  last-added-wins, fallthrough Unlisted. `applicable()` query includes
  Scope::User grants regardless of key (faithful to Python; resolve() still
  requires key match) — documented as deliberate.
- Builder renamed `add` → `with_grant` after clippy
  `should_implement_trait` fired; `push(&mut self)` kept for imperative use.

## Fidelity catches during test authoring (test expectations were wrong, code
## was right — both fixed in tests, code unchanged)
- `newest_wins_within_a_scope`: a Deny grant present → pass 1 fires Deny
  before pass 2 ever runs; newest-wins only observable among allow/ask.
- `empty_head_still_counts_as_program`: empty program `""` joins-and-compares
  against `argv[..1]`; nonempty first word does not match (Python identical).

## Quality gate (all with CARGO_BUILD_JOBS=1, cargo bin dir rustc 1.100.1)
- cargo test: 42 unit tests + 3 doctests pass; examples/validate.rs runs
  8 rail verdicts + 4 grant verdicts with asserts, ALL CHECKS PASSED.
- cargo clippy --all-targets -- -D warnings: clean.
- cargo fmt --check: clean.
- RUSTDOCFLAGS="-D warnings" cargo doc --no-deps: clean (fixed private
  intra-doc links [`rails`]/[`scope`] → plain text).

## Ship
(pending)
