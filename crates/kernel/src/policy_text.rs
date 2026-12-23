//! Limits on the text of added policies (§6.6), checked before Cedar reads it.
//!
//! Operators add policies to the baseline, and a repository can too, in `.sanitaire/guard.toml`.
//! Cedar works through a policy recursively, so how much of it Cedar can check depends on the stack
//! of the thread it runs on. [`read`] makes the outcome depend on the text alone: it holds the text
//! to fixed limits, and lets Cedar work on a stack that fits any policy within them.

use std::{panic, thread};

use crate::KernelError;

/// Longest text of all added policies together, in bytes.
const MAX_LENGTH: usize = 32 * 1024;

/// Most brackets that may be open at once.
const MAX_NESTING: usize = 32;

/// Most operators, opening brackets and `if`s in one policy. Operators in a row nest as well:
/// `a + b + c` is `(a + b) + c`.
const MAX_OPERATORS: usize = 200;

/// Stack to parse and validate on. Of the policies we tried at the limits, the costliest needs 1 MiB
/// in an optimized build and 4 MiB in an unoptimized one.
const STACK: usize = 16 * 1024 * 1024;

/// Checks `text` against the limits, then lets `work` parse and validate it.
///
/// # Errors
/// Fails if `text` exceeds a limit, no thread can be started, or `work` fails.
pub(crate) fn read<T: Send>(
    text: &str,
    work: impl FnOnce() -> Result<T, KernelError> + Send,
) -> Result<T, KernelError> {
    if text.is_empty() {
        // The baseline alone needs little stack.
        return work();
    }
    check(text)?;
    thread::scope(|scope| {
        thread::Builder::new()
            .name("policies".to_owned())
            .stack_size(STACK)
            .spawn_scoped(scope, work)
            .map_err(|error| refused(format!("no thread to read the policies on: {error}")))?
            .join()
            .unwrap_or_else(|panic| panic::resume_unwind(panic))
    })
}

/// Checks the limits in one pass over the tokens of `text`, which need not be valid Cedar.
fn check(text: &str) -> Result<(), KernelError> {
    if text.len() > MAX_LENGTH {
        return Err(refused(format!(
            "the added policies are {} bytes long; at most {MAX_LENGTH} are read",
            text.len()
        )));
    }
    let mut rest = text.as_bytes();
    let mut line = 1;
    // The closing brackets that the policy still owes.
    let mut open = Vec::new();
    let mut operators = 0;
    while !rest.is_empty() {
        let (token, after) = rest.split_at(token_length(rest));
        rest = after;
        match token {
            b"(" | b"[" | b"{" => {
                open.push(match token {
                    b"(" => b')',
                    b"[" => b']',
                    _ => b'}',
                });
                operators += 1;
            }
            b")" | b"]" | b"}" => {
                // Cedar skips a closing bracket of the wrong kind and stays inside the open one.
                open.pop_if(|closing| *closing == token[0]);
            }
            b"if" | b"&&" | b"||" | b"!" | b"." | b"+" | b"-" | b"*" => operators += 1,
            b";" => {
                open.clear();
                operators = 0;
            }
            _ => line += token.iter().filter(|byte| **byte == b'\n').count(),
        }
        if open.len() > MAX_NESTING {
            return Err(refused(format!(
                "at line {line} of the added policies, a policy nests too deeply: at most \
                 {MAX_NESTING} brackets may be open at once"
            )));
        }
        if operators > MAX_OPERATORS {
            return Err(refused(format!(
                "at line {line} of the added policies, a policy grows too large: at most \
                 {MAX_OPERATORS} operators, brackets and `if`s may be in one; split it, or use a set \
                 instead of a long chain"
            )));
        }
    }
    Ok(())
}

/// How long the token at the start of `rest` is, split as Cedar splits it wherever that matters
/// here. Whatever holds no bracket or operator may be split differently.
fn token_length(rest: &[u8]) -> usize {
    match rest {
        [b'"', ..] => {
            let mut at = 1;
            loop {
                match rest.get(at) {
                    Some(b'\\') => at += 2,
                    Some(b'"') => return at + 1,
                    Some(_) => at += 1,
                    // Cedar reads nothing from here on: a string that does not end is no token.
                    None => return rest.len(),
                }
            }
        }
        [b'/', b'/', ..] => rest
            .iter()
            .position(|byte| matches!(byte, b'\n' | b'\r'))
            .unwrap_or(rest.len()),
        [b'_' | b'a'..=b'z' | b'A'..=b'Z', ..] => rest
            .iter()
            .take_while(|byte| **byte == b'_' || byte.is_ascii_alphanumeric())
            .count(),
        [b'&', b'&', ..] | [b'|', b'|', ..] | [b'!', b'=', ..] => 2,
        _ => 1,
    }
}

fn refused(message: String) -> KernelError {
    KernelError::Policy(message)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::gate::{BASELINE_POLICIES, PolicyEngine};

    /// Counts for two brackets, the ones open at the condition for one.
    fn policy(condition: &str) -> String {
        format!("forbid (principal, action, resource) when {{ {condition} }};\n")
    }

    /// Has `levels` brackets open at once.
    fn nested(levels: usize) -> String {
        let inner = levels - 1;
        policy(&format!("{}true{}", "(".repeat(inner), ")".repeat(inner)))
    }

    /// Holds `operators` operators and brackets.
    fn chained(operators: usize) -> String {
        policy(&format!("true{}", " && true".repeat(operators - 2)))
    }

    fn refusal(text: &str) -> String {
        PolicyEngine::new(text).unwrap_err().to_string()
    }

    /// Runs `work` as a caller with little stack would.
    fn on_a_small_stack<T: Send>(work: impl FnOnce() -> T + Send) -> T {
        thread::scope(|scope| {
            thread::Builder::new()
                .stack_size(256 * 1024)
                .spawn_scoped(scope, work)
                .unwrap()
                .join()
                .unwrap()
        })
    }

    #[test]
    fn each_limit_is_exact_and_its_refusal_says_what_to_do() {
        PolicyEngine::new(&nested(32)).unwrap();
        assert_eq!(
            refusal(&nested(33)),
            "policy error: at line 1 of the added policies, a policy nests too deeply: at most 32 \
             brackets may be open at once"
        );
        PolicyEngine::new(&chained(200)).unwrap();
        assert_eq!(
            refusal(&chained(201)),
            "policy error: at line 1 of the added policies, a policy grows too large: at most 200 \
             operators, brackets and `if`s may be in one; split it, or use a set instead of a long \
             chain"
        );
        PolicyEngine::new(&format!("{:32768}", policy("true"))).unwrap();
        assert_eq!(
            refusal(&format!("{:32769}", policy("true"))),
            "policy error: the added policies are 32769 bytes long; at most 32768 are read"
        );
    }

    #[test]
    fn every_operator_every_bracket_and_every_if_counts() {
        for operator in ["&&", "||", "!", "+", "-", "*", ".", "(", "[", "{", " if "] {
            check(&operator.repeat(32)).unwrap();
            let text = [operator, ")", "]", "}"].concat().repeat(201);
            let error = check(&text).unwrap_err().to_string();
            assert!(error.contains("grows too large"), "{operator}: {error}");
        }
        for other in [
            "!=", "==", "<=", ">=", "<", ">", "::", ",", " in ", " iffy ", " gif ",
        ] {
            check(&other.repeat(201)).unwrap();
        }
    }

    #[test]
    fn strings_and_comments_do_not_count() {
        let quoted = r#"([{ && \" ([{ \\"#.repeat(40);
        let text = format!(
            "// {}\n{}// {}",
            "([{ && \" ".repeat(201),
            policy(&format!("context.compartment == \"{quoted}\"")),
            "([{ && \" ".repeat(201),
        );
        PolicyEngine::new(&text).unwrap();
        // What follows a string or a comment does count.
        assert!(refusal(&format!("{text}\n{}", nested(33))).contains("nests too deeply"));
        assert!(check(&format!(r#""\\"{}"#, "(".repeat(33))).is_err());
        assert!(check(&format!("//\r{}", "(".repeat(33))).is_err());
    }

    #[test]
    fn only_the_matching_bracket_closes_one() {
        check(&"([{}])".repeat(30)).unwrap();
        for text in ["(]", "[)", "{)", "(}"] {
            check(&text.repeat(32)).unwrap();
            let error = check(&text.repeat(33)).unwrap_err().to_string();
            assert!(error.contains("nests too deeply"), "{text}: {error}");
        }
    }

    #[test]
    fn every_policy_counts_on_its_own() {
        PolicyEngine::new(&[nested(32), chained(200), nested(32), chained(200)].concat()).unwrap();
        check(&"([{ && ;".repeat(201)).unwrap();
        check(BASELINE_POLICIES).unwrap();
    }

    #[test]
    fn a_refusal_names_the_line() {
        let before = policy("context.compartment == \"two\nlines\"");
        let text = format!("{before}// a comment (\n\n{}", nested(33));
        assert!(
            refusal(&text).contains("at line 5 of"),
            "{}",
            refusal(&text)
        );
    }

    #[test]
    fn a_policy_at_the_limits_is_checked_in_full_whatever_the_callers_stack() {
        // Each has one mistake, where Cedar arrives last.
        for condition in [
            format!("{}context.nope{} == [true]", "[".repeat(31), "]".repeat(31)),
            format!("context.nope{}", " && true".repeat(197)),
            format!("context.nope{} == 1", " + 1".repeat(197)),
            format!(
                "{}context.nope",
                "if context.refined then true else ".repeat(98)
            ),
            format!(
                "{}{{a: context.nope}} == {{a: true}}",
                "if context.refined then true else ".repeat(97)
            ),
        ] {
            let text = policy(&condition);
            let error = on_a_small_stack(|| refusal(&text));
            assert!(error.contains("`nope`"), "{condition}: {error}");
            // Policies that were validated before are only parsed, and need as much stack for it.
            on_a_small_stack(|| PolicyEngine::unvalidated(&text).map(drop)).unwrap();
        }
        assert!(PolicyEngine::unvalidated(&nested(33)).is_err());
    }
}
