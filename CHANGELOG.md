# Changelog

All notable changes to `tool-judge` are documented here. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0]

### Changed

- Deny and ask rules also match a program given by full path, commands run
  through wrappers such as `sudo` and `env`, and patterns with several colons.
- A deny grant applies when the context leaves its scope unnamed.
- An argv that cannot be read is denied.
- Extra spaces in a program pattern no longer stop it matching.
- `quote_arg` quotes non-ASCII text, as its documentation says.
- Bracket expressions agree with `fnmatch` on inverted and `]` ranges.
- The README says what text patterns cannot stop.

## [0.1.0] - 2026-12-24

### Added

- `rails` module: the deterministic enforcement layer.
  - `Verdict` (`Deny` / `Ask` / `Allow`, ordered worst-first) and `Decision`
    with the Python-compatible `DENY [rail] reason note: ...` rendering.
  - `Pattern` compiling the shared `<program>:<arg-glob>` dialect, with
    multi-word program prefix matching (`"git push:*"` matches
    `["git", "push", "origin", "main"]`), hand-rolled dependency-free glob
    (`*`, `?`, `[...]`, `[!...]`, ranges), and case-sensitive matching.
  - `Rail`: named constraint with patterns, a reason, and an `irreversible`
    flag; `Checker`: deny → ask → allow evaluation with fail-closed
    semantics — a command matching no rail is `Ask`, never silently allowed.
- `scope` module: grants scoped to the work instead of the machine.
  - `Scope` enum (`Task < Session < Project < Hardware < Developer < User`)
    where the integer order is the precedence order; `ScopeContext` and
    `applicable_scopes` for the live-scope view.
  - `Grant` (scoped permission using the same pattern dialect),
    `Resolution` / `ResolutionVerdict` (with the distinct `Unlisted`
    fallthrough), and `GrantSet` resolution: deny floor at any applicable
    scope, then narrowest-first allow/ask with newest-wins within a scope.
  - `inventory()` and `describe()` for auditing what is granted where.
- `examples/validate.rs`: an end-to-end agent-permission scenario validating
  eight rail verdicts and four scoped-grant resolutions.
- CI (stable + beta): test, clippy `-D warnings`, rustfmt, docs `-D warnings`.

[0.1.0]: https://github.com/SuperInstance/tool-judge-rust/releases/tag/v0.1.0
