//! Gates: whether an account without write access can start a job.
//!
//! An `if:` condition is parsed and asked one question for one trigger: could someone who only has
//! a GitHub account make it true? Only checks this module knows to stop them count, so anything
//! else, including a condition that does not parse, leaves the job exposed. For a scanner, a false
//! alarm is cheaper than a missed path.

use crate::workflow::Trigger;

/// Author associations GitHub gives to people with write access.
const TRUSTED_ASSOCIATIONS: &[&str] = &["OWNER", "MEMBER", "COLLABORATOR"];

/// Activity types that only people with triage or write access can cause. Not among them:
/// `assigned` and `typed`, which issue templates cause, and `review_requested`, which a CODEOWNERS
/// file causes.
const MAINTAINER_ACTIVITY: &[&str] = &[
    "labeled",
    "unlabeled",
    "unassigned",
    "milestoned",
    "demilestoned",
    "pinned",
    "unpinned",
    "locked",
    "unlocked",
    "transferred",
    "auto_merge_enabled",
    "auto_merge_disabled",
    "enqueued",
    "dequeued",
];

/// Labels that the repository's issue and discussion templates put on whatever is opened with them,
/// so any account can cause them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TemplateLabels(pub Vec<String>);

impl TemplateLabels {
    /// Stands for the labels of a template that could not be read: it may apply any label.
    pub const UNKNOWN: &str = "*";

    fn has(&self, label: &str) -> bool {
        self.0
            .iter()
            .any(|known| known == Self::UNKNOWN || known.eq_ignore_ascii_case(label))
    }
}

/// Whether any GitHub account can start a job on `trigger`, past every one of `conditions`.
#[must_use]
pub fn anyone_can_start<'c>(
    trigger: &Trigger,
    conditions: impl IntoIterator<Item = &'c str>,
    labels: &TemplateLabels,
) -> bool {
    let gate = Gate { trigger, labels };
    gate.trigger_admits()
        && conditions
            .into_iter()
            .all(|condition| gate.admits(condition))
}

/// Whether an `if:` is text around an expression instead of one expression. GitHub fills the
/// expression in, and the text that results is not empty, which counts as true. A space or a line
/// break outside `${{ }}` is enough, such as the one that ends a `|` block.
#[must_use]
pub fn always_true(condition: &str) -> bool {
    let one = condition
        .strip_prefix("${{")
        .and_then(|rest| rest.strip_suffix("}}"))
        .is_some_and(|inner| !inner.contains("}}"));
    condition.contains("${{") && !one
}

struct Gate<'a> {
    trigger: &'a Trigger,
    labels: &'a TemplateLabels,
}

/// An expression, as far as gates need it.
#[derive(Debug, Clone, PartialEq)]
enum Expr {
    Text(String),
    /// Numbers, `true`, `false` and `null`.
    Constant(String),
    /// A dotted reference, in lowercase: `github.event.label.name`.
    Reference(String),
    Call(String, Vec<Expr>),
    Not(Box<Expr>),
    Compare(Box<Expr>, &'static str, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
}

impl Gate<'_> {
    /// Whether anyone can cause the trigger, going by its `types:`.
    fn trigger_admits(&self) -> bool {
        let types = &self.trigger.types;
        types.is_empty() || types.iter().any(|activity| self.anyone_causes(activity))
    }

    fn anyone_causes(&self, activity: &str) -> bool {
        if activity == "labeled" && self.has_templates() {
            // Opening an issue with a template that has labels also raises `labeled`.
            return !self.labels.0.is_empty();
        }
        !MAINTAINER_ACTIVITY.contains(&activity)
    }

    fn has_templates(&self) -> bool {
        matches!(self.trigger.event.as_str(), "issues" | "discussion")
    }

    fn admits(&self, condition: &str) -> bool {
        if always_true(condition) {
            return true;
        }
        let bare = condition
            .strip_prefix("${{")
            .and_then(|rest| rest.strip_suffix("}}"))
            .unwrap_or(condition);
        Parser::parse(bare).is_none_or(|expr| self.may_hold(&expr))
    }

    /// Whether an account without write access could make `expr` true.
    fn may_hold(&self, expr: &Expr) -> bool {
        match expr {
            Expr::And(left, right) => self.may_hold(left) && self.may_hold(right),
            Expr::Or(left, right) => self.may_hold(left) || self.may_hold(right),
            Expr::Not(inner) => !matches!(
                &**inner,
                // `!github.event.pull_request.head.repo.fork`
                Expr::Reference(name) if self.stops_forks(name)
            ),
            Expr::Constant(value) => !matches!(value.as_str(), "false" | "null" | "0"),
            Expr::Compare(left, "==", right) => {
                !(self.equality_stops(left, right) || self.equality_stops(right, left))
            }
            Expr::Call(name, args) if name == "contains" && args.len() == 2 => {
                !self.membership_stops(&args[0], &args[1])
            }
            _ => true,
        }
    }

    fn stops_forks(&self, name: &str) -> bool {
        self.trigger.event == "pull_request_target"
            && name == "github.event.pull_request.head.repo.fork"
    }

    /// Whether `value == expected` is false for everyone without write access.
    fn equality_stops(&self, value: &Expr, expected: &Expr) -> bool {
        let Expr::Reference(name) = value else {
            return false;
        };
        match expected {
            Expr::Text(text) => match name.as_str() {
                "github.event_name" => !text.eq_ignore_ascii_case(&self.trigger.event),
                "github.event.action" => !self.anyone_causes(&text.to_ascii_lowercase()),
                _ => self.value_is_reserved(name, text),
            },
            Expr::Constant(text) => text == "false" && self.stops_forks(name),
            Expr::Reference(other) => {
                (self.trigger.event == "pull_request_target"
                    && name == "github.event.pull_request.head.repo.full_name"
                    && other == "github.repository")
                    || (is_actor(name) && other == "github.repository_owner")
            }
            _ => false,
        }
    }

    /// Whether `contains(list, value)` is false for everyone without write access.
    fn membership_stops(&self, list: &Expr, value: &Expr) -> bool {
        match (list, value) {
            // contains(fromJSON('["OWNER"]'), github.event.comment.author_association)
            (Expr::Call(function, args), Expr::Reference(name)) if function == "fromjson" => {
                let Some(Expr::Text(json)) = args.first() else {
                    return false;
                };
                let items = serde_json::from_str::<Vec<String>>(json).unwrap_or_default();
                !items.is_empty() && items.iter().all(|item| self.value_is_reserved(name, item))
            }
            // contains(github.event.issue.labels.*.name, 'approved')
            (Expr::Reference(name), Expr::Text(label)) if name.ends_with(".labels.*.name") => {
                self.label_is_fresh() && !self.labels.has(label)
            }
            _ => false,
        }
    }

    /// Whether only accounts with write access can make the field `name` equal to `value`.
    fn value_is_reserved(&self, name: &str, value: &str) -> bool {
        if name == "github.event.label.name" {
            // Only (un)labeling carries a label, and only maintainers do that.
            return !value.is_empty() && !(self.has_templates() && self.labels.has(value));
        }
        if is_actor(name) || self.is_author(name, "user.login") {
            // Anyone can make some bots act, so a bot's name is no gate.
            return !value.is_empty() && !value.to_ascii_lowercase().ends_with("[bot]");
        }
        self.is_author(name, "author_association")
            && TRUSTED_ASSOCIATIONS.contains(&value.to_ascii_uppercase().as_str())
    }

    /// Whether `name` is `field` of whoever caused the event. On a comment, the issue's author is
    /// someone else.
    fn is_author(&self, name: &str, field: &str) -> bool {
        let Some(object) = name
            .strip_prefix("github.event.")
            .and_then(|rest| rest.strip_suffix(field))
            .and_then(|rest| rest.strip_suffix('.'))
        else {
            return false;
        };
        let (author, others): (&str, &[&str]) = match self.trigger.event.as_str() {
            "issue_comment" => ("comment", &["issue"]),
            "discussion_comment" => ("comment", &["discussion"]),
            "pull_request_review_comment" => ("comment", &["pull_request"]),
            "pull_request_review" => ("review", &["pull_request"]),
            "issues" => ("issue", &[]),
            "discussion" => ("discussion", &[]),
            "pull_request_target" => ("pull_request", &[]),
            _ => return false,
        };
        // A field the event does not have is null, which equals no name.
        object == author
            || (matches!(
                object,
                "comment" | "review" | "issue" | "discussion" | "pull_request"
            ) && !others.contains(&object))
    }

    /// Whether a label present now was just put there by a maintainer. Later events (an edit, a
    /// comment, a review, a push) let anyone act on what was labeled before.
    fn label_is_fresh(&self) -> bool {
        let types = &self.trigger.types;
        !types.is_empty()
            && types.iter().all(|activity| {
                activity == "opened"
                    // What is created on every other event is a comment.
                    || (activity == "created" && self.trigger.event == "discussion")
                    || MAINTAINER_ACTIVITY.contains(&activity.as_str())
            })
    }
}

fn is_actor(name: &str) -> bool {
    matches!(
        name,
        "github.actor" | "github.triggering_actor" | "github.event.sender.login"
    )
}

/// How deep parentheses and negations may nest.
const MAX_NESTING: usize = 64;

/// The longest condition read, in tokens. `a || a || …` nests once for each, and a deep tree could
/// exhaust the stack. A longer one counts as no gate.
const MAX_TOKENS: usize = 1_000;

struct Parser {
    tokens: Vec<Token>,
    at: usize,
    depth: usize,
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Text(String),
    Word(String),
    Symbol(&'static str),
}

const SYMBOLS: &[&str] = &[
    "&&", "||", "==", "!=", "<=", ">=", "<", ">", "!", "(", ")", ",", "[", "]",
];

fn tokens(text: &str) -> Option<Vec<Token>> {
    let mut found = Vec::new();
    let mut rest = text.trim_start();
    while let Some(first) = rest.chars().next() {
        if first == '\'' {
            // `''` inside a string is one quote.
            let mut value = String::new();
            let mut chars = rest.char_indices().skip(1).peekable();
            let mut end = None;
            while let Some((at, c)) = chars.next() {
                if c != '\'' {
                    value.push(c);
                } else if chars.peek().is_some_and(|(_, next)| *next == '\'') {
                    value.push('\'');
                    chars.next();
                } else {
                    end = Some(at + 1);
                    break;
                }
            }
            found.push(Token::Text(value));
            rest = &rest[end?..];
        } else if let Some(symbol) = SYMBOLS.iter().find(|symbol| rest.starts_with(**symbol)) {
            found.push(Token::Symbol(symbol));
            rest = &rest[symbol.len()..];
        } else {
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '*')))
                .unwrap_or(rest.len());
            if end == 0 {
                return None;
            }
            found.push(Token::Word(rest[..end].to_ascii_lowercase()));
            rest = &rest[end..];
        }
        rest = rest.trim_start();
    }
    Some(found)
}

impl Parser {
    fn parse(text: &str) -> Option<Expr> {
        let mut parser = Self {
            tokens: tokens(text)?,
            at: 0,
            depth: 0,
        };
        if parser.tokens.len() > MAX_TOKENS {
            return None;
        }
        let expr = parser.or()?;
        (parser.at == parser.tokens.len()).then_some(expr)
    }

    fn take(&mut self, symbol: &str) -> bool {
        let found =
            matches!(self.tokens.get(self.at), Some(Token::Symbol(next)) if *next == symbol);
        self.at += usize::from(found);
        found
    }

    fn or(&mut self) -> Option<Expr> {
        let mut left = self.and()?;
        while self.take("||") {
            left = Expr::Or(Box::new(left), Box::new(self.and()?));
        }
        Some(left)
    }

    fn and(&mut self) -> Option<Expr> {
        let mut left = self.comparison()?;
        while self.take("&&") {
            left = Expr::And(Box::new(left), Box::new(self.comparison()?));
        }
        Some(left)
    }

    fn comparison(&mut self) -> Option<Expr> {
        let left = self.unary()?;
        for operator in ["==", "!=", "<=", ">=", "<", ">"] {
            if self.take(operator) {
                let right = self.unary()?;
                return Some(Expr::Compare(Box::new(left), operator, Box::new(right)));
            }
        }
        Some(left)
    }

    fn unary(&mut self) -> Option<Expr> {
        self.depth += 1;
        if self.depth > MAX_NESTING {
            return None;
        }
        let expr = if self.take("!") {
            Expr::Not(Box::new(self.unary()?))
        } else if self.take("(") {
            let inner = self.or()?;
            if !self.take(")") {
                return None;
            }
            inner
        } else {
            self.primary()?
        };
        self.depth -= 1;
        Some(expr)
    }

    fn primary(&mut self) -> Option<Expr> {
        let token = self.tokens.get(self.at)?.clone();
        self.at += 1;
        match token {
            Token::Text(text) => Some(Expr::Text(text)),
            Token::Symbol(_) => None,
            Token::Word(mut word) => {
                if self.take("(") {
                    let mut args = Vec::new();
                    while !self.take(")") {
                        args.push(self.or()?);
                        if !self.take(",") && self.tokens.get(self.at) != Some(&Token::Symbol(")"))
                        {
                            return None;
                        }
                    }
                    return Some(Expr::Call(word, args));
                }
                // `github.event['label'].name` is `github.event.label.name`.
                while self.take("[") {
                    let Some(Token::Text(key)) = self.tokens.get(self.at).cloned() else {
                        return None;
                    };
                    self.at += 1;
                    if !self.take("]") {
                        return None;
                    }
                    word = format!("{word}.{}", key.to_ascii_lowercase());
                    if let Some(Token::Word(next)) = self.tokens.get(self.at)
                        && next.starts_with('.')
                    {
                        word.push_str(next);
                        self.at += 1;
                    }
                }
                let constant = matches!(word.as_str(), "true" | "false" | "null")
                    || word.starts_with(|c: char| c.is_ascii_digit() || c == '-');
                Some(if constant {
                    Expr::Constant(word)
                } else {
                    Expr::Reference(word)
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workflow::Position;

    fn trigger(event: &str, types: &[&str]) -> Trigger {
        Trigger {
            event: event.to_owned(),
            types: types.iter().map(|name| (*name).to_owned()).collect(),
            at: Position { line: 1, column: 1 },
        }
    }

    fn exposed(event: &str, types: &[&str], condition: &str) -> bool {
        anyone_can_start(
            &trigger(event, types),
            [condition],
            &TemplateLabels::default(),
        )
    }

    #[test]
    fn checks_of_the_commenter_are_gates() {
        for strict in [
            "contains(github.event.comment.body, '@bot') && \
             contains(fromJSON('[\"OWNER\",\"MEMBER\",\"COLLABORATOR\"]'), github.event.comment.author_association)",
            "github.event.comment.author_association == 'member'",
            "'OWNER' == github.event.comment.author_association",
            "${{ github.event.comment.author_association == 'OWNER' }}",
            "github.event['comment'].author_association == 'OWNER'",
            // Every way in is gated.
            "github.event.comment.author_association == 'OWNER' || github.actor == 'alice'",
            "(github.event_name == 'issues' && true) || github.event.comment.author_association == 'OWNER'",
            // One conjunct that fails is enough, whatever the others are.
            "github.event.comment.author_association == 'OWNER' && github.event.review.author_association",
            "github.event.comment.user.login == 'alice'",
            "contains(fromJSON('[\"alice\",\"bob\"]'), github.actor)",
        ] {
            assert!(!exposed("issue_comment", &[], strict), "{strict}");
        }
        for loose in [
            "github.event.comment.author_association != 'NONE'",
            "github.event.comment.author_association == 'OWNER' || true",
            "contains(fromJSON('[\"OWNER\",\"CONTRIBUTOR\"]'), github.event.comment.author_association)",
            "contains(fromJSON('[]'), github.event.comment.author_association)",
            "!contains(fromJSON('[\"OWNER\"]'), github.event.comment.author_association)",
            "github.event.comment.author_association",
            "contains(github.event.comment.body, '@bot')",
            // The issue's author is not the commenter.
            "github.event.issue.author_association == 'OWNER'",
            "contains('OWNER MEMBER', github.event.comment.author_association)",
            // Not one expression, so a string, so always true.
            "${{ github.event.comment.author_association == 'OWNER' }} && true",
            "github.actor == 'dependabot[bot]'",
            "github.actor != 'mallory'",
            "github.event.comment.author_association == 'OWNER' && (",
            "",
        ] {
            assert!(exposed("issue_comment", &[], loose), "{loose}");
        }
    }

    #[test]
    fn labels_are_gates_when_only_a_maintainer_can_have_just_added_them() {
        let label = "github.event.label.name == 'run-agent'";
        let state = "contains(github.event.issue.labels.*.name, 'run-agent')";
        assert!(!exposed("issues", &["labeled"], "true"));
        assert!(!exposed("issues", &["labeled"], label));
        assert!(!exposed("issues", &["opened", "labeled"], label));
        assert!(!exposed("issues", &[], label));
        assert!(!exposed("pull_request_target", &["labeled"], label));
        assert!(!exposed("issues", &["labeled"], state));
        assert!(!exposed("issues", &["opened"], state));
        assert!(!exposed(
            "issues",
            &["opened", "labeled"],
            "github.event.action == 'labeled'"
        ));
        // Anyone can edit or comment on an issue that was labeled before, or push to such a PR.
        assert!(exposed("issues", &["edited"], state));
        assert!(exposed("issues", &[], state));
        assert!(exposed("issue_comment", &["created"], state));
        assert!(exposed(
            "pull_request_target",
            &["labeled", "synchronize"],
            "contains(github.event.pull_request.labels.*.name, 'safe')"
        ));
        assert!(exposed("issues", &["opened", "labeled"], "true"));
        assert!(exposed(
            "issues",
            &["labeled", "opened"],
            "github.event.label.name != 'x'"
        ));
    }

    #[test]
    fn labels_from_issue_templates_are_no_gate() {
        let labels = TemplateLabels(vec!["bug".to_owned()]);
        let start = |types: &[&str], condition: &str| {
            anyone_can_start(&trigger("issues", types), [condition], &labels)
        };
        assert!(start(&["labeled"], "true"));
        assert!(start(&["labeled"], "github.event.label.name == 'bug'"));
        assert!(start(
            &["opened"],
            "contains(github.event.issue.labels.*.name, 'bug')"
        ));
        assert!(!start(
            &["labeled"],
            "github.event.label.name == 'run-agent'"
        ));
        // Pull requests have no template labels.
        assert!(!anyone_can_start(
            &trigger("pull_request_target", &["labeled"]),
            ["true"],
            &labels
        ));
    }

    #[test]
    fn pull_requests_from_the_same_repository_need_write_access() {
        for strict in [
            "github.event.pull_request.head.repo.full_name == github.repository",
            "!github.event.pull_request.head.repo.fork",
            "github.event.pull_request.head.repo.fork == false",
        ] {
            assert!(!exposed("pull_request_target", &[], strict), "{strict}");
            // On other events those fields are empty.
            assert!(exposed("issues", &[], strict), "{strict}");
        }
    }

    #[test]
    fn hostile_conditions_stay_bounded() {
        assert!(exposed("issues", &[], &"(".repeat(100_000)));
        assert!(exposed("issues", &[], &"!".repeat(100_000)));
        assert!(exposed("issues", &[], &"a[".repeat(100_000)));
        assert!(exposed("issues", &[], &"a||".repeat(100_000)));
        assert!(exposed(
            "issues",
            &[],
            &format!("false{}", "&&false".repeat(100_000))
        ));
        assert!(exposed("issues", &[], "'unterminated"));
    }
}
