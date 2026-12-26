//! Declarative rails: the deterministic enforcement layer.
//!
//! `perm-rules` was a hardcoded allowlist for one machine on one project. The
//! thing worth generalising is not the list — it is that the list should be
//! *derived from a written statement of what the project is*, so that
//! changing the project's safety posture is editing prose rather than editing
//! code.
//!
//! That is what this module is: rails in, verdicts out, no model involved.
//!
//! # The split that makes the whole thing honest
//!
//! ```text
//! deterministic layer (this module)   enforces. No model, no network, no
//!                                     chance of being talked into anything.
//!
//! goal-fit layer (not ported here)    advises. A model, may be wrong, fails
//!                                     open, annotates rather than blocks.
//! ```
//!
//! Conflating them is how a "safety layer" becomes an unreliable one. An
//! agent that asks a language model whether it may run `rm -rf` has built a
//! suggestion box where it needed a wall. This module is the wall.
//!
//! # Why the pattern format is `<program>:<arg-glob>`
//!
//! Because that is the shape permission stores already use, so a rail can
//! compile straight to a host-native rule with no translation loss.

use std::fmt;

/// What the checker concluded. Ordered worst-first for reporting.
///
/// The declaration order *is* the severity order: `Deny < Ask < Allow`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Verdict {
    /// Refuse to run the command.
    Deny,
    /// Ask a human before running the command.
    Ask,
    /// Run the command without interruption.
    Allow,
}

impl Verdict {
    /// The lowercase wire form of the verdict: `"deny"`, `"ask"`, or
    /// `"allow"`. This is what serialises into spec files and grant rows.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Verdict::Deny => "deny",
            Verdict::Ask => "ask",
            Verdict::Allow => "allow",
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The checker's answer for one command: a verdict, the reason it was
/// reached, and which rail (if any) produced it.
///
/// `annotated` is reserved for advisory layers (for example a goal-fit model)
/// that want to attach a note without changing the verdict. The deterministic
/// layer never sets it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// What the checker concluded.
    pub verdict: Verdict,
    /// Why: the rail's `why` text, or a fixed message for fallthroughs.
    pub reason: String,
    /// The rail that produced this decision, if any. `None` means the
    /// command matched no rail.
    pub rail: Option<String>,
    /// Optional advisory note attached by a non-deterministic layer.
    pub annotated: Option<String>,
}

impl Decision {
    /// Build a bare decision from a verdict and a reason.
    pub fn new(verdict: Verdict, reason: impl Into<String>) -> Self {
        Decision {
            verdict,
            reason: reason.into(),
            rail: None,
            annotated: None,
        }
    }
}

impl fmt::Display for Decision {
    /// Render as `DENY [rail] reason note: ...`, matching the Python
    /// original byte-for-byte.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.verdict.as_str().to_uppercase())?;
        if let Some(rail) = &self.rail {
            write!(f, " [{rail}]")?;
        }
        write!(f, " {}", self.reason)?;
        if let Some(note) = &self.annotated {
            write!(f, " note: {note}")?;
        }
        Ok(())
    }
}

/// Shell-quote one argument the way Python's `shlex.quote` does, so a
/// rebuilt command line can be pasted back into a shell.
///
/// Arguments that are empty or contain anything outside
/// `[A-Za-z0-9_@%+=:,./-]` are wrapped in single quotes; embedded `'`
/// characters become `'\''`.
pub fn quote_arg(arg: &str) -> String {
    let safe = !arg.is_empty()
        && arg.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '_' | '@' | '%' | '+' | '=' | ':' | ',' | '.' | '/' | '-')
        });
    if safe {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

/// Rebuild a shell-ish command string from an argv vector, quoting each
/// argument. Used for display and logging, not for matching.
pub fn join_command<S: AsRef<str>>(argv: &[S]) -> String {
    argv.iter()
        .map(|s| quote_arg(s.as_ref()))
        .collect::<Vec<_>>()
        .join(" ")
}

/// One compiled rail pattern.
///
/// Two forms, decided by whether the text before the first `:` looks like a
/// program name:
///
/// ```text
/// "git push:*"        program "git push", any arguments
/// ".venv/bin/python*" whole-string glob, because the head has a "/" and
///                     therefore is a path, not a bare program
/// ```
///
/// # Pattern grammar
///
/// * `*` matches any run of characters, including none.
/// * `?` matches exactly one character.
/// * `[abc]`, `[a-z]`, `[!abc]` are bracket expressions; a leading `]` is a
///   literal member, and an unterminated `[` is a literal `[`.
///
/// Matching is case-sensitive throughout, like `fnmatch.fnmatchcase` (and
/// like `fnmatch.fnmatch` on Linux, where this is expected to run).
///
/// # Multi-word programs
///
/// The program may be several words — `"git push"`, not just `"git"`. The
/// pattern matches a *prefix* of argv, not `argv[0]`, or every subcommand
/// rail is silently dead. This was a real bug in the first Python version:
/// it compared `argv[0] == "git push"`, which is never true, so 24 of 40-odd
/// rails matched nothing and every git command fell through to ASK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
    raw: String,
    program: Option<String>,
    arg_glob: String,
}

impl Pattern {
    /// Compile a pattern string into a [`Pattern`].
    ///
    /// A head before the first `:` is a bare program when it contains no
    /// `/` and no glob character (`*`, `?`, `[`); anything else — a path, a
    /// glob, or text with no `:` at all — becomes a whole-string glob.
    #[must_use]
    pub fn compile(raw: &str) -> Self {
        match raw.find(':') {
            Some(idx) => {
                let head = &raw[..idx];
                let tail = &raw[idx + 1..];
                let looks_like_program =
                    !head.contains('/') && !head.chars().any(|c| matches!(c, '*' | '?' | '['));
                if looks_like_program {
                    Pattern {
                        raw: raw.to_string(),
                        program: Some(head.to_string()),
                        arg_glob: tail.to_string(),
                    }
                } else {
                    Pattern {
                        raw: raw.to_string(),
                        program: None,
                        arg_glob: raw.to_string(),
                    }
                }
            }
            None => Pattern {
                raw: raw.to_string(),
                program: None,
                arg_glob: raw.to_string(),
            },
        }
    }

    /// The original pattern text.
    #[must_use]
    pub fn raw(&self) -> &str {
        &self.raw
    }

    /// The program head, if this pattern is in `<program>:<arg-glob>` form.
    #[must_use]
    pub fn program(&self) -> Option<&str> {
        self.program.as_deref()
    }

    /// The argument glob (program form) or the whole pattern (glob form).
    #[must_use]
    pub fn arg_glob(&self) -> &str {
        &self.arg_glob
    }

    /// Match an argv vector against this pattern.
    ///
    /// In program form, the first `program.len()` words of argv must equal
    /// the program exactly, and the remaining words (joined by spaces) must
    /// match the argument glob. In whole-string form, the joined command
    /// must match the pattern.
    #[must_use]
    pub fn matches<S: AsRef<str>>(&self, argv: &[S]) -> bool {
        if argv.is_empty() {
            return false;
        }
        let joined = |slice: &[S]| {
            slice
                .iter()
                .map(|s| s.as_ref())
                .collect::<Vec<_>>()
                .join(" ")
        };
        match &self.program {
            None => glob_match(&self.arg_glob, &joined(argv)),
            Some(program) => {
                let mut words: Vec<&str> = program.split_whitespace().collect();
                if words.is_empty() {
                    words.push("");
                }
                if argv.len() < words.len() || words.iter().zip(argv).any(|(w, a)| *w != a.as_ref())
                {
                    return false;
                }
                glob_match(&self.arg_glob, &joined(&argv[words.len()..]))
            }
        }
    }
}

/// Programs that run another command named later in their own arguments.
const WRAPPERS: [&str; 22] = [
    "sudo", "doas", "su", "runuser", "pkexec", "env", "nice", "ionice", "nohup", "setsid",
    "timeout", "time", "stdbuf", "xargs", "command", "exec", "chroot", "flock", "strace",
    "taskset", "chrt", "busybox",
];

/// The most words a wrapped command may have and still be read.
const MAX_WRAPPED_WORDS: usize = 4096;

/// The program name of a word that may be a full path.
fn basename(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

fn is_wrapped<S: AsRef<str>>(argv: &[S]) -> bool {
    argv.first()
        .is_some_and(|a| WRAPPERS.contains(&basename(a.as_ref())))
}

/// `env -S` hides a whole command line inside one argument.
fn splits_a_string<S: AsRef<str>>(argv: &[S]) -> bool {
    for (i, word) in argv.iter().enumerate() {
        if basename(word.as_ref()) != "env" {
            continue;
        }
        let mut rest = argv[i + 1..].iter().map(AsRef::as_ref);
        while let Some(w) = rest.next() {
            if w.starts_with("--split-string") {
                return true;
            }
            if matches!(w, "-u" | "-C" | "--unset" | "--chdir") {
                rest.next();
            } else if w.starts_with('-') && !w.starts_with("--") {
                if w.contains('S') {
                    return true;
                }
            } else if !w.starts_with("--") && !w.contains('=') {
                break;
            }
        }
    }
    false
}

/// Why an argv cannot be read as a command, or `None` when it can. Such a
/// command is denied: no deny rule can be checked against it.
pub(crate) fn unreadable<S: AsRef<str>>(argv: &[S]) -> Option<&'static str> {
    let first = match argv.first() {
        None => return Some("empty command"),
        Some(a) => a.as_ref(),
    };
    if first.is_empty() {
        return Some("empty program name");
    }
    if argv.iter().any(|a| a.as_ref().contains('\0')) {
        return Some("NUL byte in the command");
    }
    if first.contains(char::is_whitespace) && (argv.len() == 1 || !first.contains('/')) {
        return Some("a command line in one string, not an argument vector");
    }
    if is_wrapped(argv) {
        if argv.len() > MAX_WRAPPED_WORDS {
            return Some("wrapped command too long to read");
        }
        if splits_a_string(argv) {
            return Some("env -S hides a command line in one argument");
        }
    }
    None
}

/// The wider match used by deny and ask rules. It also tries the program's
/// name without its path, every later word of a wrapper such as `sudo` as the
/// start of a command, and every `:` in the pattern as the separator.
/// Matching too much only refuses more, so allow rules never use this.
pub(crate) fn matches_widely<S: AsRef<str>>(pattern: &Pattern, argv: &[S]) -> bool {
    let words: Vec<&str> = argv.iter().map(AsRef::as_ref).collect();
    let starts = if is_wrapped(argv) {
        words.len().min(MAX_WRAPPED_WORDS)
    } else {
        words.len().min(1)
    };
    (0..starts).any(|start| {
        let mut command = words[start..].to_vec();
        let as_given = matches_one(pattern, &command);
        let name = basename(command[0]);
        if as_given || name == command[0] {
            return as_given;
        }
        command[0] = name;
        matches_one(pattern, &command)
    })
}

fn matches_one(pattern: &Pattern, words: &[&str]) -> bool {
    if pattern.matches(words) || glob_match(&pattern.raw, &words.join(" ")) {
        return true;
    }
    pattern.raw.match_indices(':').any(|(i, _)| {
        let head: Vec<&str> = pattern.raw[..i].split_whitespace().collect();
        let n = head.len();
        n > 0
            && words.len() >= n
            && glob_match(&head.join(" "), &words[..n].join(" "))
            && glob_match(&pattern.raw[i + 1..], &words[n..].join(" "))
    })
}

/// One named constraint: a verdict plus the patterns that trigger it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rail {
    /// Human-readable name, cited in decisions and logs.
    pub name: String,
    /// What matching commands receive.
    pub kind: Verdict,
    /// Compiled patterns; any one hit is enough.
    pub patterns: Vec<Pattern>,
    /// Why the rail exists. Falls back to `name` in decisions when empty.
    pub why: String,
    /// Set when the rail exists to stop something irreversible rather than
    /// something merely unwanted. Drives the wording of the refusal and makes
    /// the rail show up in [`Checker::refusals`].
    pub irreversible: bool,
}

impl Rail {
    /// Start a rail with a name and a verdict; add patterns with
    /// [`Rail::pattern`].
    #[must_use]
    pub fn new(name: impl Into<String>, kind: Verdict) -> Self {
        Rail {
            name: name.into(),
            kind,
            patterns: Vec::new(),
            why: String::new(),
            irreversible: false,
        }
    }

    /// Add a compiled pattern, chaining.
    #[must_use]
    pub fn pattern(mut self, raw: &str) -> Self {
        self.patterns.push(Pattern::compile(raw));
        self
    }

    /// Attach the human-readable reason, chaining.
    #[must_use]
    pub fn why(mut self, reason: impl Into<String>) -> Self {
        self.why = reason.into();
        self
    }

    /// Mark the rail as guarding something irreversible, chaining.
    #[must_use]
    pub fn irreversible(mut self) -> Self {
        self.irreversible = true;
        self
    }

    /// True when any of the rail's patterns matches argv.
    ///
    /// Allow rails match exactly as [`Pattern::matches`] does. Deny and ask
    /// rails match more widely: see [the limits](crate#what-deny-rules-catch).
    #[must_use]
    pub fn hit<S: AsRef<str>>(&self, argv: &[S]) -> bool {
        self.patterns.iter().any(|p| match self.kind {
            Verdict::Allow => p.matches(argv),
            _ => matches_widely(p, argv),
        })
    }
}

/// Evaluates commands against a project's rails.
///
/// Order matters and is the whole security property: deny is evaluated
/// before ask, and ask before allow. A command that matches a deny rail is
/// refused even when a broader allow rail would have covered it. This
/// mirrors what a compiled host-native rule set does (deny at step 1a,
/// before the allow path), so the compiled rules and this checker cannot
/// disagree about which one wins.
///
/// # Evaluation order is the security property
///
/// ```
/// use tool_judge::{Checker, Rail, Verdict};
///
/// let checker = Checker::new([
///     Rail::new("no-rm", Verdict::Deny)
///         .why("deletion is irreversible")
///         .pattern("rm:*"),
///     Rail::new("tests-ok", Verdict::Allow).pattern("cargo test:*"),
/// ]);
///
/// // Deny wins even when another rail would cover the command.
/// let d = checker.check(&["rm", "-rf", "target"]);
/// assert_eq!(d.verdict, Verdict::Deny);
/// assert_eq!(d.rail.as_deref(), Some("no-rm"));
///
/// // Allow fires on a listed, safe command.
/// assert_eq!(checker.check(&["cargo", "test", "--release"]).verdict, Verdict::Allow);
///
/// // Unlisted is ASK, not ALLOW: an empty allowlist is permission to do
/// // nothing that was declared safe.
/// let d = checker.check(&["git", "push"]);
/// assert_eq!(d.verdict, Verdict::Ask);
/// assert_eq!(d.rail, None);
/// ```
#[derive(Debug, Clone, Default)]
pub struct Checker {
    rails: Vec<Rail>,
}

impl Checker {
    /// Build a checker from rails. Later evaluation order: deny rails in
    /// insertion order, then ask rails, then allow rails.
    #[must_use]
    pub fn new(rails: impl IntoIterator<Item = Rail>) -> Self {
        Checker {
            rails: rails.into_iter().collect(),
        }
    }

    /// All rails, in insertion order.
    #[must_use]
    pub fn rails(&self) -> &[Rail] {
        &self.rails
    }

    /// Evaluate one command.
    ///
    /// Deny rails are scanned first, then ask rails, then allow rails; the
    /// first hit wins. A command that matches nothing is answered with
    /// [`Verdict::Ask`], because the project has not declared it safe —
    /// the checker fails closed.
    #[must_use]
    pub fn check<S: AsRef<str>>(&self, argv: &[S]) -> Decision {
        if let Some(reason) = unreadable(argv) {
            return Decision {
                verdict: Verdict::Deny,
                reason: reason.to_string(),
                rail: Some("malformed".to_string()),
                annotated: None,
            };
        }

        for verdict in [Verdict::Deny, Verdict::Ask] {
            for rail in &self.rails {
                if rail.kind != verdict {
                    continue;
                }
                if rail.hit(argv) {
                    return Decision {
                        verdict: rail.kind,
                        reason: if rail.why.is_empty() {
                            rail.name.clone()
                        } else {
                            rail.why.clone()
                        },
                        rail: Some(rail.name.clone()),
                        annotated: None,
                    };
                }
            }
        }

        for rail in &self.rails {
            if rail.kind == Verdict::Allow && rail.hit(argv) {
                return Decision {
                    verdict: Verdict::Allow,
                    reason: if rail.why.is_empty() {
                        rail.name.clone()
                    } else {
                        rail.why.clone()
                    },
                    rail: Some(rail.name.clone()),
                    annotated: None,
                };
            }
        }

        // Nothing matched a rail. Unlisted is ASK, not ALLOW.
        //
        // This is the choice that makes the tool honest rather than
        // convenient. An empty allowlist is not permission to do anything; it
        // is permission to do nothing that was declared safe. Anything else
        // is a decision the project has not made yet, and an agent that runs
        // it unasked has made that decision on the project's behalf.
        Decision {
            verdict: Verdict::Ask,
            reason: "matches no rail -- the project has not declared this command".to_string(),
            rail: None,
            annotated: None,
        }
    }

    /// Evaluate several commands, preserving order.
    #[must_use]
    pub fn check_all<'a, S: AsRef<str> + 'a>(
        &self,
        commands: impl IntoIterator<Item = &'a [S]>,
    ) -> Vec<Decision> {
        commands.into_iter().map(|c| self.check(c)).collect()
    }

    /// Names of all rails, in insertion order.
    #[must_use]
    pub fn rail_names(&self) -> Vec<String> {
        self.rails.iter().map(|r| r.name.clone()).collect()
    }

    /// All rails of one verdict, in insertion order.
    #[must_use]
    pub fn by_verdict(&self, verdict: Verdict) -> Vec<&Rail> {
        self.rails.iter().filter(|r| r.kind == verdict).collect()
    }

    /// Rails that block something irreversible. Worth showing the user.
    #[must_use]
    pub fn refusals(&self) -> Vec<&Rail> {
        self.rails.iter().filter(|r| r.irreversible).collect()
    }
}

/// Hand-rolled `fnmatch`-style glob, because this crate takes no external
/// dependencies on principle.
///
/// Supports `*` (any run of characters, including none), `?` (exactly one
/// character), and bracket expressions `[abc]`, `[a-z]`, `[!abc]`. A leading
/// `]` inside a bracket expression is a literal member, and an unterminated
/// `[` is a literal `[`. Matching is case-sensitive.
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();

    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut mark = 0usize;

    while ti < t.len() {
        if pi < p.len() {
            if p[pi] == '*' {
                star = Some(pi);
                mark = ti;
                pi += 1;
                continue;
            }
            if let Some(next) = match_token(&p, pi, t[ti]) {
                pi = next;
                ti += 1;
                continue;
            }
        }
        if let Some(s) = star {
            // Backtrack: let the last '*' swallow one more character and
            // retry the token after it.
            pi = s + 1;
            mark += 1;
            ti = mark;
            continue;
        }
        return false;
    }

    // Trailing stars can match the empty string.
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Match exactly one text character against the pattern token starting at
/// `pi`. Returns the pattern index just past the consumed token on success.
fn match_token(p: &[char], pi: usize, c: char) -> Option<usize> {
    match p[pi] {
        '?' => Some(pi + 1),
        '[' => match_class(p, pi, c),
        ch => (ch == c).then_some(pi + 1),
    }
}

/// Match a bracket expression starting at `pi` (`p[pi] == '['`) against one
/// character. Returns the index just past the closing `]` on success.
fn match_class(p: &[char], pi: usize, c: char) -> Option<usize> {
    let n = p.len();
    let mut start = pi + 1;
    let negate = start < n && p[start] == '!';
    start += usize::from(negate);
    // A ']' as the first member is a member, not the closer.
    let mut end = start + 1;
    while end < n && p[end] != ']' {
        end += 1;
    }
    if end >= n {
        // Unterminated '[' is a literal '['.
        return (c == '[').then_some(pi + 1);
    }
    let mut matched = false;
    let mut j = start;
    while j < end {
        // `lo-hi` is a range; an inverted one has no members.
        if j + 2 < end && p[j + 1] == '-' {
            matched |= p[j] <= c && c <= p[j + 2];
            j += 3;
        } else {
            matched |= p[j] == c;
            j += 1;
        }
    }
    (matched != negate).then_some(end + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(words: &[&str]) -> Vec<String> {
        words.iter().map(|s| s.to_string()).collect()
    }

    // -- Pattern::compile ----------------------------------------------

    #[test]
    fn compile_splits_program_and_glob() {
        let p = Pattern::compile("git push:*");
        assert_eq!(p.program(), Some("git push"));
        assert_eq!(p.arg_glob(), "*");
        assert_eq!(p.raw(), "git push:*");
    }

    #[test]
    fn path_head_becomes_whole_glob() {
        let p = Pattern::compile(".venv/bin/python*");
        assert_eq!(p.program(), None);
        assert_eq!(p.arg_glob(), ".venv/bin/python*");
    }

    #[test]
    fn glob_chars_in_head_become_whole_glob() {
        let p = Pattern::compile("foo*:*");
        assert_eq!(p.program(), None);
        assert_eq!(p.arg_glob(), "foo*:*");
    }

    #[test]
    fn no_colon_is_whole_glob() {
        let p = Pattern::compile("make*");
        assert_eq!(p.program(), None);
        assert_eq!(p.arg_glob(), "make*");
    }

    #[test]
    fn empty_head_still_counts_as_program() {
        // Faithful to the Python original: ":" has a bare (empty) head with
        // no '/' and no glob chars, so it compiles to program "". An empty
        // program matches only an empty first argv word; a nonempty one does
        // not (same as the original's join-and-compare).
        let p = Pattern::compile(":*");
        assert_eq!(p.program(), Some(""));
        assert!(p.matches(&argv(&[""])));
        assert!(!p.matches(&argv(&["anything"])));
    }

    // -- Pattern::matches ----------------------------------------------

    #[test]
    fn multiword_program_matches_argv_prefix() {
        let p = Pattern::compile("git push:*");
        assert!(p.matches(&argv(&["git", "push", "origin", "main"])));
        assert!(!p.matches(&argv(&["git", "pull", "origin", "main"])));
    }

    #[test]
    fn multiword_program_rejects_short_argv() {
        let p = Pattern::compile("git push:*");
        assert!(!p.matches(&argv(&["git"])));
        assert!(!p.matches(&argv(&["git", "fetch"])));
    }

    #[test]
    fn program_with_empty_arg_glob_matches_no_args_only() {
        let p = Pattern::compile("git push:");
        assert!(p.matches(&argv(&["git", "push"])));
        assert!(!p.matches(&argv(&["git", "push", "origin"])));
    }

    #[test]
    fn empty_argv_matches_nothing() {
        assert!(!Pattern::compile("*").matches(&argv(&[])));
        assert!(!Pattern::compile("git:*").matches(&argv(&[])));
    }

    #[test]
    fn star_matches_anything_including_nothing() {
        assert!(Pattern::compile("cargo test:*").matches(&argv(&["cargo", "test"])));
        assert!(Pattern::compile("cargo test:*").matches(&argv(&["cargo", "test", "--release"])));
        assert!(glob_match("a*b", "ab"));
        assert!(glob_match("a*b", "a-b"));
        assert!(!glob_match("a*b", "ax"));
    }

    #[test]
    fn question_mark_matches_exactly_one_char() {
        let p = Pattern::compile("cargo test:--features ?");
        assert!(p.matches(&argv(&["cargo", "test", "--features", "x"])));
        assert!(!p.matches(&argv(&["cargo", "test", "--features", "xy"])));
        assert!(!p.matches(&argv(&["cargo", "test", "--features"])));
    }

    #[test]
    fn bracket_class_and_range() {
        assert!(glob_match("[abc]", "b"));
        assert!(!glob_match("[abc]", "d"));
        assert!(glob_match("[a-z]", "m"));
        assert!(!glob_match("[a-z]", "M"));
        assert!(glob_match("[!abc]", "d"));
        assert!(!glob_match("[!abc]", "b"));
        // Leading ']' is a literal member.
        assert!(glob_match("[]a]", "]"));
        // Unterminated '[' is a literal '['.
        assert!(glob_match("[", "["));
        assert!(!glob_match("[", "x"));
    }

    #[test]
    fn whole_glob_form_matches_joined_command() {
        let p = Pattern::compile("git push origin *");
        assert!(p.matches(&argv(&["git", "push", "origin", "main"])));
        assert!(!p.matches(&argv(&["git", "push", "upstream", "main"])));
    }

    #[test]
    fn matching_is_case_sensitive() {
        let p = Pattern::compile("cargo test:*");
        assert!(p.matches(&argv(&["cargo", "test"])));
        assert!(!p.matches(&argv(&["Cargo", "Test"])));
    }

    // -- Rail -----------------------------------------------------------

    #[test]
    fn rail_hits_any_of_its_patterns() {
        let rail = Rail::new("mixed", Verdict::Allow)
            .pattern("cargo test:*")
            .pattern("cargo build:*");
        assert!(rail.hit(&argv(&["cargo", "build", "--release"])));
        assert!(!rail.hit(&argv(&["cargo", "publish"])));
    }

    // -- Checker --------------------------------------------------------

    fn sample_checker() -> Checker {
        Checker::new([
            Rail::new("no-rm", Verdict::Deny)
                .why("deletion is irreversible")
                .irreversible()
                .pattern("rm:*"),
            Rail::new("ask-push", Verdict::Ask)
                .why("pushes change remote state")
                .pattern("git push:*"),
            Rail::new("run-tests", Verdict::Allow).pattern("cargo test:*"),
        ])
    }

    #[test]
    fn deny_wins_over_everything() {
        let c = Checker::new([
            Rail::new("no-rm", Verdict::Deny).pattern("rm:*"),
            Rail::new("allow-all", Verdict::Allow).pattern("rm:*"),
        ]);
        let d = c.check(&argv(&["rm", "-rf", "x"]));
        assert_eq!(d.verdict, Verdict::Deny);
        assert_eq!(d.rail.as_deref(), Some("no-rm"));
    }

    #[test]
    fn ask_is_evaluated_before_allow() {
        let c = Checker::new([
            Rail::new("ask-it", Verdict::Ask).pattern("cargo publish:*"),
            Rail::new("allow-it", Verdict::Allow).pattern("cargo publish:*"),
        ]);
        assert_eq!(c.check(&argv(&["cargo", "publish"])).verdict, Verdict::Ask);
    }

    #[test]
    fn unlisted_is_ask_not_allow() {
        let c = Checker::new([Rail::new("tests", Verdict::Allow).pattern("cargo test:*")]);
        let d = c.check(&argv(&["git", "status"]));
        assert_eq!(d.verdict, Verdict::Ask);
        assert_eq!(d.rail, None);
        assert_eq!(
            d.reason,
            "matches no rail -- the project has not declared this command"
        );
    }

    #[test]
    fn empty_argv_is_denied_as_malformed() {
        let c = Checker::new([Rail::new("anything", Verdict::Allow).pattern("*")]);
        let d = c.check(&argv(&[]));
        assert_eq!(d.verdict, Verdict::Deny);
        assert_eq!(d.rail.as_deref(), Some("malformed"));
        assert_eq!(d.reason, "empty command");
    }

    #[test]
    fn first_matching_rail_wins_within_a_verdict() {
        let c = Checker::new([
            Rail::new("no-rm-1", Verdict::Deny)
                .why("first")
                .pattern("rm:*"),
            Rail::new("no-rm-2", Verdict::Deny)
                .why("second")
                .pattern("rm:*"),
        ]);
        let d = c.check(&argv(&["rm", "-rf", "x"]));
        assert_eq!(d.rail.as_deref(), Some("no-rm-1"));
        assert_eq!(d.reason, "first");
    }

    #[test]
    fn reason_falls_back_to_rail_name() {
        let c = Checker::new([Rail::new("tests", Verdict::Allow).pattern("cargo test:*")]);
        assert_eq!(c.check(&argv(&["cargo", "test"])).reason, "tests");
    }

    #[test]
    fn check_all_preserves_order() {
        let c = sample_checker();
        let commands = [
            argv(&["cargo", "test"]),
            argv(&["rm", "-rf", "x"]),
            argv(&["git", "push"]),
        ];
        let decisions = c.check_all(commands.iter().map(Vec::as_slice));
        assert_eq!(decisions.len(), 3);
        assert_eq!(decisions[0].verdict, Verdict::Allow);
        assert_eq!(decisions[1].verdict, Verdict::Deny);
        assert_eq!(decisions[2].verdict, Verdict::Ask);
    }

    #[test]
    fn decision_display_matches_python_format() {
        let mut d = Decision {
            verdict: Verdict::Deny,
            reason: "deletion is irreversible".to_string(),
            rail: Some("no-rm".to_string()),
            annotated: Some("model agrees".to_string()),
        };
        assert_eq!(
            d.to_string(),
            "DENY [no-rm] deletion is irreversible note: model agrees"
        );
        d.annotated = None;
        assert_eq!(d.to_string(), "DENY [no-rm] deletion is irreversible");
        d.rail = None;
        assert_eq!(d.to_string(), "DENY deletion is irreversible");
    }

    // -- join_command ---------------------------------------------------

    #[test]
    fn join_command_quotes_unsafe_args() {
        assert_eq!(
            join_command(&["git", "commit", "-m", "hello world"]),
            "git commit -m 'hello world'"
        );
        assert_eq!(join_command(&["echo", "it's"]), "echo 'it'\\''s'");
        assert_eq!(join_command(&[""]), "''");
    }

    // -- introspection ---------------------------------------------------

    #[test]
    fn checker_introspection() {
        let c = sample_checker();
        assert_eq!(c.rail_names(), vec!["no-rm", "ask-push", "run-tests"]);
        assert_eq!(c.by_verdict(Verdict::Deny).len(), 1);
        assert_eq!(c.by_verdict(Verdict::Ask).len(), 1);
        assert_eq!(c.by_verdict(Verdict::Allow).len(), 1);
        assert_eq!(c.refusals().len(), 1);
        assert_eq!(c.refusals()[0].name, "no-rm");
    }
}
