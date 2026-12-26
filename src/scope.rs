//! Scoped grants: permissions that travel with the work instead of the machine.
//!
//! # The problem with a flat allowlist
//!
//! The allowlist on the original box had 214 entries, most of them
//! `["tail","-3"]` — one human click each. It has no idea what any of them
//! were for. The same command is safe in one project and meaningless in
//! another, the same grant is right in one session and wrong six months
//! later, and a command that is perfectly fine on the laptop can brick a
//! Jetson.
//!
//! So the unit of permission stops being "this command" and becomes "this
//! command, in this scope". Scopes nest:
//!
//! ```text
//! task       <- this piece of work, dies with it
//! session    <- this working session
//! project    <- this directory and its rails
//! hardware   <- this physical machine (a specific Orin, a specific G1)
//! developer  <- this person, across projects
//! user       <- everything, everywhere
//! ```
//!
//! Narrowest wins. A grant made for one task does not follow you to another
//! project, and a hardware grant cannot fire on a different box — which is
//! the property that makes "just grab the safe set for that Orin" a real
//! thing rather than a metaphor.
//!
//! # The precedence rule, and why it is not simply "narrowest wins"
//!
//! ```text
//! DENY at ANY applicable scope wins. Then narrowest-to-widest for the rest.
//! ```
//!
//! This is deliberately NOT plain narrowest-wins. Plain narrowest-wins means
//! a project could allow something the developer denied globally, and "I
//! opened a folder and it lost my safety rails" is not an acceptable failure
//! mode. So a deny is a floor no scope can dig under, and only allow/ask are
//! scoped.
//!
//! The cost is honest and worth naming: you cannot locally re-enable
//! something denied for you. To un-deny you edit the wider scope. That is
//! the intent.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::str::FromStr;

use crate::rails::{matches_widely, unreadable, Pattern, Verdict};

/// Where a grant applies. Ordered narrowest to widest: the integer order
/// *is* the precedence order, so sorting is the resolution and there is no
/// separate priority column to get out of sync with the semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scope {
    /// This piece of work; dies with it.
    Task = 0,
    /// This working session.
    Session = 1,
    /// This directory and its rails.
    Project = 2,
    /// This physical machine (a specific Orin, a specific G1).
    Hardware = 3,
    /// This person, across projects.
    Developer = 4,
    /// Everything, everywhere.
    User = 5,
}

impl Scope {
    /// The lowercase wire form: `"task"`, `"session"`, ...
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Scope::Task => "task",
            Scope::Session => "session",
            Scope::Project => "project",
            Scope::Hardware => "hardware",
            Scope::Developer => "developer",
            Scope::User => "user",
        }
    }

    /// All scopes, narrowest first. Handy for iteration and UIs.
    #[must_use]
    pub const fn all() -> [Scope; 6] {
        [
            Scope::Task,
            Scope::Session,
            Scope::Project,
            Scope::Hardware,
            Scope::Developer,
            Scope::User,
        ]
    }
}

/// Error returned when parsing an unknown scope name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownScope {
    /// The offending name.
    pub name: String,
}

impl fmt::Display for UnknownScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let expected: Vec<&str> = Scope::all().iter().map(|s| s.label()).collect();
        write!(
            f,
            "unknown scope {:?}; expected one of {:?}",
            self.name, expected
        )
    }
}

impl Error for UnknownScope {}

impl FromStr for Scope {
    type Err = UnknownScope;

    /// Parse a scope name, case-insensitively (`"task"`, `"TASK"`, `"  task  "`).
    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name.trim().to_ascii_uppercase().as_str() {
            "TASK" => Ok(Scope::Task),
            "SESSION" => Ok(Scope::Session),
            "PROJECT" => Ok(Scope::Project),
            "HARDWARE" => Ok(Scope::Hardware),
            "DEVELOPER" => Ok(Scope::Developer),
            "USER" => Ok(Scope::User),
            _ => Err(UnknownScope {
                name: name.to_string(),
            }),
        }
    }
}

/// The scopes that apply right now, as supplied by the caller.
///
/// Absent scopes are simply not in the live list; that is the whole
/// mechanism behind "that grant does not travel": on a different machine
/// `hardware` is a different key, so a hardware grant is not applicable and
/// simply is not consulted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScopeContext {
    /// The current task's key, if any.
    pub task: Option<String>,
    /// The current session's key, if any.
    pub session: Option<String>,
    /// The current project's key, if any.
    pub project: Option<String>,
    /// The current hardware's key, if any.
    pub hardware: Option<String>,
    /// The current developer's key, if any.
    pub developer: Option<String>,
    /// The current user's key, if any.
    pub user: Option<String>,
}

impl ScopeContext {
    /// An empty context: no scopes are live.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the task key, chaining.
    #[must_use]
    pub fn task(mut self, key: impl Into<String>) -> Self {
        self.task = Some(key.into());
        self
    }

    /// Set the session key, chaining.
    #[must_use]
    pub fn session(mut self, key: impl Into<String>) -> Self {
        self.session = Some(key.into());
        self
    }

    /// Set the project key, chaining.
    #[must_use]
    pub fn project(mut self, key: impl Into<String>) -> Self {
        self.project = Some(key.into());
        self
    }

    /// Set the hardware key, chaining.
    #[must_use]
    pub fn hardware(mut self, key: impl Into<String>) -> Self {
        self.hardware = Some(key.into());
        self
    }

    /// Set the developer key, chaining.
    #[must_use]
    pub fn developer(mut self, key: impl Into<String>) -> Self {
        self.developer = Some(key.into());
        self
    }

    /// Set the user key, chaining.
    #[must_use]
    pub fn user(mut self, key: impl Into<String>) -> Self {
        self.user = Some(key.into());
        self
    }
}

/// The scopes that apply right now, narrowest first, skipping absent ones.
#[must_use]
pub fn applicable_scopes(ctx: &ScopeContext) -> Vec<(Scope, String)> {
    let all = [
        (Scope::Task, &ctx.task),
        (Scope::Session, &ctx.session),
        (Scope::Project, &ctx.project),
        (Scope::Hardware, &ctx.hardware),
        (Scope::Developer, &ctx.developer),
        (Scope::User, &ctx.user),
    ];
    all.into_iter()
        .filter_map(|(s, k)| k.as_ref().map(|k| (s, k.clone())))
        .collect()
}

/// One permission, at one scope.
///
/// `pattern` is the same `<program>:<arg-glob>` shape as a rail, so the
/// same matcher serves both and there is no second dialect to learn.
#[derive(Debug, Clone, PartialEq)]
pub struct Grant {
    /// Where the grant applies.
    pub scope: Scope,
    /// The key within that scope (task id, project path, hardware serial, ...).
    pub key: String,
    /// The `<program>:<arg-glob>` pattern this grant covers.
    pub pattern: String,
    /// What matching commands receive.
    pub verdict: Verdict,
    /// Why the grant was made.
    pub reason: String,
    /// Who made the grant. Defaults to `"human"`.
    pub granted_by: String,
    /// Creation time as a Unix timestamp; metadata for display and sorting.
    pub created_at: f64,
}

impl Grant {
    /// Build a grant: one permission, at one scope.
    #[must_use]
    pub fn new(
        scope: Scope,
        key: impl Into<String>,
        pattern: impl Into<String>,
        verdict: Verdict,
    ) -> Self {
        Grant {
            scope,
            key: key.into(),
            pattern: pattern.into(),
            verdict,
            reason: String::new(),
            granted_by: "human".to_string(),
            created_at: 0.0,
        }
    }

    /// Attach the reason, chaining.
    #[must_use]
    pub fn why(mut self, reason: impl Into<String>) -> Self {
        self.reason = reason.into();
        self
    }

    /// Set who granted it, chaining.
    #[must_use]
    pub fn granted_by(mut self, by: impl Into<String>) -> Self {
        self.granted_by = by.into();
        self
    }

    /// Set the creation timestamp, chaining.
    #[must_use]
    pub fn created_at(mut self, at: f64) -> Self {
        self.created_at = at;
        self
    }

    /// One-line rendering: `allow task:12345                 cargo test:*`.
    #[must_use]
    pub fn describe(&self) -> String {
        format!(
            "{:<5} {:<28} {}",
            self.verdict.as_str(),
            format!("{}:{}", self.scope.label(), self.key),
            self.pattern
        )
    }
}

/// The outcome of resolving one command against a [`GrantSet`].
///
/// This is a superset of [`Verdict`]: where a rail checker's fallthrough is
/// [`Verdict::Ask`] (fail closed), a grant set's fallthrough is
/// [`ResolutionVerdict::Unlisted`], because "no grant covers this" is a
/// different statement from "the project has not declared this command" and
/// the two should not be conflated in audit logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResolutionVerdict {
    /// Refuse to run the command.
    Deny,
    /// Ask a human before running the command.
    Ask,
    /// Run the command without interruption.
    Allow,
    /// No applicable grant covered the command.
    Unlisted,
}

impl ResolutionVerdict {
    /// The lowercase wire form: `"deny"`, `"ask"`, `"allow"`, or
    /// `"unlisted"`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ResolutionVerdict::Deny => "deny",
            ResolutionVerdict::Ask => "ask",
            ResolutionVerdict::Allow => "allow",
            ResolutionVerdict::Unlisted => "unlisted",
        }
    }
}

impl From<Verdict> for ResolutionVerdict {
    fn from(v: Verdict) -> Self {
        match v {
            Verdict::Deny => ResolutionVerdict::Deny,
            Verdict::Ask => ResolutionVerdict::Ask,
            Verdict::Allow => ResolutionVerdict::Allow,
        }
    }
}

impl fmt::Display for ResolutionVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The result of resolving one command: what was concluded, why, which grant
/// decided it, and how many grants were examined to get there.
#[derive(Debug, Clone, PartialEq)]
pub struct Resolution {
    /// What the resolver concluded.
    pub verdict: ResolutionVerdict,
    /// Why: the grant's reason, or a fixed message for the fallthrough.
    pub reason: String,
    /// The grant that decided it, if any. `None` for unlisted.
    pub grant: Option<Grant>,
    /// How many grants were examined to reach this answer. Zero for an
    /// empty grant set.
    pub considered: usize,
}

impl Resolution {
    /// `Some("scope:key")` of the deciding grant, or `None` when unlisted.
    #[must_use]
    pub fn source_scope(&self) -> Option<String> {
        self.grant
            .as_ref()
            .map(|g| format!("{}:{}", g.scope.label(), g.key))
    }
}

/// A collection of grants, resolved against a set of live scopes.
///
/// Holds no I/O. A database store can load rows into a `GrantSet` and forget
/// about them, which keeps resolution testable without a database — which
/// is the point, because the resolution rules are where the bugs live.
///
/// # Resolution order
///
/// 1. **Deny floor.** Any applicable deny grant wins, at any depth. A deny
///    is a floor no scope can dig under.
/// 2. **Narrowest-first allow/ask.** Among applicable allow/ask grants, the
///    narrowest live scope decides.
/// 3. **Newest wins within a scope.** Granting something again is how you
///    change your mind, so within one scope the *latest added* grant is the
///    one that counts.
/// 4. **Unlisted.** No applicable grant covered the command.
///
/// ```
/// use tool_judge::{
///     Grant, GrantSet, ResolutionVerdict, Scope, ScopeContext, Verdict,
/// };
///
/// let mut grants = GrantSet::new();
/// // Deny is a floor no scope can dig under, even a narrower allow:
/// grants = grants.with_grant(
///     Grant::new(Scope::Developer, "casey", "rm:*", Verdict::Deny)
///         .why("never recursive delete"),
/// );
/// grants = grants.with_grant(Grant::new(Scope::Task, "cleanup", "rm:*", Verdict::Allow));
///
/// let ctx = ScopeContext::new()
///     .task("cleanup")
///     .developer("casey");
///
/// let res = grants.resolve(&["rm", "-rf", "build"], &ctx);
/// assert_eq!(res.verdict, ResolutionVerdict::Deny);
/// assert_eq!(res.source_scope().as_deref(), Some("developer:casey"));
///
/// // A command no grant covers is unlisted, not allowed:
/// let res = grants.resolve(&["git", "push"], &ctx);
/// assert_eq!(res.verdict, ResolutionVerdict::Unlisted);
/// assert_eq!(res.grant, None);
/// ```
#[derive(Debug, Clone, Default)]
pub struct GrantSet {
    grants: Vec<Grant>,
}

impl GrantSet {
    /// An empty grant set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Build a grant set from grants, insertion order preserved.
    #[must_use]
    pub fn with_grants(grants: impl IntoIterator<Item = Grant>) -> Self {
        GrantSet {
            grants: grants.into_iter().collect(),
        }
    }

    /// Add a grant; chaining. Within a scope, later grants win, so order
    /// of insertion is load-bearing.
    #[must_use]
    pub fn with_grant(mut self, grant: Grant) -> Self {
        self.grants.push(grant);
        self
    }

    /// Add several grants; chaining.
    #[must_use]
    pub fn extend(mut self, grants: impl IntoIterator<Item = Grant>) -> Self {
        self.grants.extend(grants);
        self
    }

    /// Push a grant onto the set. Later grants win within a scope.
    pub fn push(&mut self, grant: Grant) {
        self.grants.push(grant);
    }

    /// All grants, in insertion order.
    #[must_use]
    pub fn grants(&self) -> &[Grant] {
        &self.grants
    }

    /// All grants at one scope with one key.
    #[must_use]
    pub fn for_scope(&self, scope: Scope, key: &str) -> Vec<&Grant> {
        self.grants
            .iter()
            .filter(|g| g.scope == scope && g.key == key)
            .collect()
    }

    /// Grants applicable to a context. Note the deliberate semantics:
    /// grants at [`Scope::User`] are always included, regardless of the
    /// user key, because user scope means "everything, everywhere".
    /// Deny grants of a scope the context leaves unnamed are included too.
    /// (The stricter [`GrantSet::resolve`] requires the user key to match
    /// for allow and ask; this query is a superset view.)
    #[must_use]
    pub fn applicable(&self, ctx: &ScopeContext) -> Vec<&Grant> {
        let live: Vec<(Scope, String)> = applicable_scopes(ctx);
        self.grants
            .iter()
            .filter(|g| {
                live.iter().any(|(s, k)| *s == g.scope && k == &g.key)
                    || g.scope == Scope::User
                    || (g.verdict == Verdict::Deny && !live.iter().any(|(s, _)| *s == g.scope))
            })
            .collect()
    }

    /// Resolve one command against the grants applicable to `ctx`.
    ///
    /// See the type-level docs for precedence. The deny floor is scanned
    /// across every live scope before any allow/ask is considered, and the
    /// narrowest live scope with a matching allow/ask grant decides, with
    /// the latest-added grant winning ties within that scope.
    #[must_use]
    pub fn resolve<S: AsRef<str>>(&self, argv: &[S], ctx: &ScopeContext) -> Resolution {
        let live = applicable_scopes(ctx);
        let mut considered = 0usize;

        if let Some(reason) = unreadable(argv) {
            return Resolution {
                verdict: ResolutionVerdict::Deny,
                reason: reason.to_string(),
                grant: None,
                considered,
            };
        }

        // Pass 1: any applicable deny wins, at any depth. This is the floor.
        // A scope the context does not name cannot be ruled out, so its denies
        // apply.
        for scope in Scope::all() {
            let named = live.iter().find(|(s, _)| *s == scope);
            for g in &self.grants {
                if g.scope != scope || named.is_some_and(|(_, k)| k != &g.key) {
                    continue;
                }
                if g.verdict != Verdict::Deny {
                    continue;
                }
                if matches_widely(&Pattern::compile(&g.pattern), argv) {
                    considered += 1;
                    let reason = if g.reason.is_empty() {
                        format!("denied by {}", g.describe())
                    } else {
                        g.reason.clone()
                    };
                    return Resolution {
                        verdict: ResolutionVerdict::Deny,
                        reason,
                        grant: Some(g.clone()),
                        considered,
                    };
                }
            }
        }

        // Pass 2: narrowest-first allow/ask; newest wins within a scope.
        for (scope, key) in &live {
            let hits: Vec<&Grant> = self
                .grants
                .iter()
                .filter(|g| {
                    g.scope == *scope
                        && &g.key == key
                        && match g.verdict {
                            Verdict::Allow => Pattern::compile(&g.pattern).matches(argv),
                            Verdict::Ask => matches_widely(&Pattern::compile(&g.pattern), argv),
                            Verdict::Deny => false,
                        }
                })
                .collect();
            if let Some(g) = hits.last() {
                considered += hits.len();
                let reason = if g.reason.is_empty() {
                    g.describe()
                } else {
                    g.reason.clone()
                };
                return Resolution {
                    verdict: g.verdict.into(),
                    reason,
                    grant: Some((*g).clone()),
                    considered,
                };
            }
        }

        Resolution {
            verdict: ResolutionVerdict::Unlisted,
            reason: "no applicable grant covers this".to_string(),
            grant: None,
            considered,
        }
    }

    /// Count grants per `scope:key`, sorted by scope key for stable output.
    #[must_use]
    pub fn inventory(&self) -> BTreeMap<String, usize> {
        let mut out = BTreeMap::new();
        for g in &self.grants {
            *out.entry(format!("{}:{}", g.scope.label(), g.key))
                .or_insert(0) += 1;
        }
        out
    }

    /// One line per grant, sorted by (scope, key, created_at).
    /// `"(no grants)"` when empty.
    #[must_use]
    pub fn describe(&self) -> String {
        if self.grants.is_empty() {
            return "(no grants)".to_string();
        }
        let mut rows: Vec<&Grant> = self.grants.iter().collect();
        rows.sort_by(|a, b| {
            a.scope
                .cmp(&b.scope)
                .then_with(|| a.key.cmp(&b.key))
                .then_with(|| a.created_at.total_cmp(&b.created_at))
        });
        rows.iter()
            .map(|g| g.describe())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(words: &[&str]) -> Vec<String> {
        words.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn scope_order_is_precedence_order() {
        assert!(Scope::Task < Scope::Session);
        assert!(Scope::Session < Scope::Project);
        assert!(Scope::Project < Scope::Hardware);
        assert!(Scope::Hardware < Scope::Developer);
        assert!(Scope::Developer < Scope::User);
    }

    #[test]
    fn scope_parse_accepts_case_and_whitespace() {
        assert_eq!("task".parse::<Scope>(), Ok(Scope::Task));
        assert_eq!("  SESSION ".parse::<Scope>(), Ok(Scope::Session));
        assert_eq!("Developer".parse::<Scope>(), Ok(Scope::Developer));
        let err = "planet".parse::<Scope>().unwrap_err();
        assert_eq!(err.name, "planet");
        assert!(err.to_string().contains("unknown scope \"planet\""));
    }

    #[test]
    fn applicable_scopes_skips_absent_and_orders_narrowest_first() {
        let ctx = ScopeContext::new().project("tool-judge").developer("casey");
        let live = applicable_scopes(&ctx);
        assert_eq!(live.len(), 2);
        assert_eq!(live[0], (Scope::Project, "tool-judge".to_string()));
        assert_eq!(live[1], (Scope::Developer, "casey".to_string()));
        assert!(applicable_scopes(&ScopeContext::new()).is_empty());
    }

    #[test]
    fn deny_floor_beats_narrower_allow() {
        let mut grants = GrantSet::new();
        grants = grants
            .with_grant(
                Grant::new(Scope::Developer, "casey", "rm:*", Verdict::Deny).why("global no-rm"),
            )
            .with_grant(Grant::new(Scope::Task, "cleanup", "rm:*", Verdict::Allow));
        let ctx = ScopeContext::new().task("cleanup").developer("casey");
        let res = grants.resolve(&argv(&["rm", "-rf", "x"]), &ctx);
        assert_eq!(res.verdict, ResolutionVerdict::Deny);
        assert_eq!(res.source_scope().as_deref(), Some("developer:casey"));
        assert_eq!(res.grant.unwrap().reason, "global no-rm");
    }

    #[test]
    fn deny_floor_fires_at_any_depth_including_user() {
        let mut grants = GrantSet::new();
        grants = grants
            .with_grant(Grant::new(Scope::User, "casey", "curl *", Verdict::Deny))
            .with_grant(Grant::new(Scope::Task, "fetch", "curl:*", Verdict::Allow));
        let ctx = ScopeContext::new().task("fetch").user("casey");
        let res = grants.resolve(&argv(&["curl", "https://x"]), &ctx);
        assert_eq!(res.verdict, ResolutionVerdict::Deny);
    }

    #[test]
    fn narrowest_allow_beats_wider_ask() {
        let mut grants = GrantSet::new();
        grants = grants
            .with_grant(Grant::new(
                Scope::Session,
                "s1",
                "cargo test:*",
                Verdict::Ask,
            ))
            .with_grant(Grant::new(
                Scope::User,
                "casey",
                "cargo test:*",
                Verdict::Allow,
            ));
        let ctx = ScopeContext::new().session("s1").user("casey");
        let res = grants.resolve(&argv(&["cargo", "test"]), &ctx);
        assert_eq!(res.verdict, ResolutionVerdict::Ask);
        assert_eq!(res.source_scope().as_deref(), Some("session:s1"));
    }

    #[test]
    fn user_deny_beats_narrower_project_allow() {
        let mut grants = GrantSet::new();
        grants = grants
            .with_grant(Grant::new(
                Scope::Project,
                "p1",
                "cargo build:*",
                Verdict::Allow,
            ))
            .with_grant(Grant::new(
                Scope::User,
                "casey",
                "cargo build:*",
                Verdict::Deny,
            ));
        // deny floor fires first even though the narrower allow would match
        let ctx = ScopeContext::new().project("p1").user("casey");
        let res = grants.resolve(&argv(&["cargo", "build"]), &ctx);
        assert_eq!(res.verdict, ResolutionVerdict::Deny);
    }

    #[test]
    fn newest_wins_within_a_scope() {
        // Newest-wins applies among allow/ask grants in pass 2: a deny
        // grant would end resolution in pass 1 regardless of order.
        let mut grants = GrantSet::new();
        grants = grants
            .with_grant(
                Grant::new(Scope::Project, "p1", "cargo run:*", Verdict::Deny).created_at(0.0),
            )
            .with_grant(
                Grant::new(Scope::Project, "p1", "cargo run:*", Verdict::Ask).created_at(1.0),
            )
            .with_grant(
                Grant::new(Scope::Project, "p1", "cargo run:*", Verdict::Allow).created_at(2.0),
            );
        let ctx = ScopeContext::new().project("p1");

        // Deny floor first: while the deny stands, resolution never reaches
        // the later allow/ask grants.
        let res = grants.resolve(&argv(&["cargo", "run"]), &ctx);
        assert_eq!(res.verdict, ResolutionVerdict::Deny);

        // Replace the deny with another allow and the newest allow wins.
        let mut grants = GrantSet::new();
        grants = grants
            .with_grant(
                Grant::new(Scope::Project, "p1", "cargo run:*", Verdict::Allow).created_at(0.0),
            )
            .with_grant(
                Grant::new(Scope::Project, "p1", "cargo run:*", Verdict::Ask).created_at(1.0),
            )
            .with_grant(
                Grant::new(Scope::Project, "p1", "cargo run:*", Verdict::Allow).created_at(2.0),
            );
        let res = grants.resolve(&argv(&["cargo", "run"]), &ctx);
        assert_eq!(res.verdict, ResolutionVerdict::Allow);
        assert_eq!(res.considered, 3); // all three allow/ask hits counted
    }

    #[test]
    fn unlisted_when_no_grant_covers() {
        let grants = GrantSet::new();
        let ctx = ScopeContext::new().project("p1");
        let res = grants.resolve(&argv(&["git", "push"]), &ctx);
        assert_eq!(res.verdict, ResolutionVerdict::Unlisted);
        assert_eq!(res.grant, None);
        assert_eq!(res.considered, 0);
        assert_eq!(res.reason, "no applicable grant covers this");
    }

    #[test]
    fn grant_does_not_travel_across_keys() {
        let mut grants = GrantSet::new();
        grants = grants.with_grant(Grant::new(
            Scope::Hardware,
            "orin-01",
            "tegrastats:*",
            Verdict::Allow,
        ));
        // Same scope, different key: not applicable.
        let ctx = ScopeContext::new().hardware("orin-02");
        let res = grants.resolve(&argv(&["tegrastats"]), &ctx);
        assert_eq!(res.verdict, ResolutionVerdict::Unlisted);
        // Right key: applicable.
        let ctx = ScopeContext::new().hardware("orin-01");
        let res = grants.resolve(&argv(&["tegrastats"]), &ctx);
        assert_eq!(res.verdict, ResolutionVerdict::Allow);
    }

    #[test]
    fn considered_counts_denied_hits() {
        let mut grants = GrantSet::new();
        grants = grants
            .with_grant(Grant::new(Scope::Project, "p1", "rm:*", Verdict::Deny))
            .with_grant(Grant::new(Scope::Project, "p1", "rm -rf:*", Verdict::Deny));
        let ctx = ScopeContext::new().project("p1");
        let res = grants.resolve(&argv(&["rm", "-rf", "x"]), &ctx);
        // First deny hits and returns immediately: considered is 1.
        assert_eq!(res.considered, 1);
    }

    #[test]
    fn applicable_query_includes_user_grants_regardless_of_key() {
        let mut grants = GrantSet::new();
        grants = grants.with_grant(Grant::new(
            Scope::User,
            "someone-else",
            "bash:*",
            Verdict::Allow,
        ));
        let ctx = ScopeContext::new().task("t1");
        let all = grants.applicable(&ctx);
        assert_eq!(all.len(), 1);
        // But resolve() still requires the key to match:
        let res = grants.resolve(&argv(&["bash", "-c", "x"]), &ctx);
        assert_eq!(res.verdict, ResolutionVerdict::Unlisted);
        // And with the right user key, resolve() sees it:
        let ctx = ScopeContext::new().task("t1").user("someone-else");
        assert_eq!(
            grants.resolve(&argv(&["bash"]), &ctx).verdict,
            ResolutionVerdict::Allow
        );
    }

    #[test]
    fn grant_describe_formats_columns() {
        let g = Grant::new(Scope::Task, "12345", "cargo test:*", Verdict::Allow);
        let line = g.describe();
        assert!(line.starts_with("allow task:12345"));
        assert!(line.ends_with("cargo test:*"));
        // scope:key column is padded to 28 chars
        assert_eq!(line.find("cargo test:*"), Some(35));
    }

    #[test]
    fn inventory_counts_by_scope_key() {
        let mut grants = GrantSet::new();
        grants = grants
            .with_grant(Grant::new(Scope::Project, "p1", "a:*", Verdict::Allow))
            .with_grant(Grant::new(Scope::Project, "p1", "b:*", Verdict::Allow))
            .with_grant(Grant::new(Scope::Task, "t1", "c:*", Verdict::Deny));
        let inv = grants.inventory();
        assert_eq!(inv.get("project:p1"), Some(&2));
        assert_eq!(inv.get("task:t1"), Some(&1));
    }

    #[test]
    fn describe_empty_set() {
        assert_eq!(GrantSet::new().describe(), "(no grants)");
    }

    #[test]
    fn describe_sorts_by_scope_key_and_time() {
        let mut grants = GrantSet::new();
        grants = grants
            .with_grant(Grant::new(Scope::User, "z", "z:*", Verdict::Allow).created_at(2.0))
            .with_grant(Grant::new(Scope::Task, "a", "a:*", Verdict::Allow).created_at(1.0));
        let described = grants.describe();
        let lines: Vec<&str> = described.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("allow task:a"));
        assert!(lines[1].starts_with("allow user:z"));
    }

    #[test]
    fn resolution_verdict_from_verdict() {
        let rv: ResolutionVerdict = Verdict::Ask.into();
        assert_eq!(rv, ResolutionVerdict::Ask);
        assert_eq!(ResolutionVerdict::Unlisted.as_str(), "unlisted");
    }
}
