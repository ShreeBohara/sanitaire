//! Limits on the text of added policies (§6.6), checked before Cedar reads it.
//!
//! Operators add policies to the baseline, and a repository can too, in `.sanitaire/guard.toml`.
//! Cedar works through a policy recursively, so how much of it Cedar can check depends on the stack
//! of the thread it runs on. [`read`] makes the outcome depend on the text alone: it holds the text
//! to fixed limits, and lets Cedar work on a stack that fits any policy within them. The limits also
//! bound the work: what Cedar reads twice counts twice, and what costs its parser the most, brackets
//! and `if`s, has a limit of its own.

use std::{panic, thread};

use crate::{KernelError, spiffe};

/// Longest text of all added policies together, in bytes.
const MAX_LENGTH: usize = 32 * 1024;

/// Longest name or string, in bytes. Matching two of them can take time in the product of their
/// lengths.
const MAX_NAME: usize = 1024;

/// Longest id of an entity, in bytes: a policy can name every agent that has a SPIFFE ID.
const MAX_ID: usize = spiffe::MAX_ID_BYTES;

/// Most brackets that may be open at once.
const MAX_NESTING: usize = 32;

/// Most opening brackets and `if`s in one policy. After a syntax error, Cedar's parser goes on: for
/// each further token, it tries every place where an expression could begin. Only brackets and `if`s
/// add such places. A `{` and an `if` add the most, so each counts twice. A closed bracket still
/// counts, because the parser can go back into it.
const MAX_BRACKETS: usize = 64;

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

/// How much has been read up to a place in the text.
#[derive(Clone, Copy, Default)]
struct Count {
    /// The bytes of all policies.
    length: usize,
    /// The operators, opening brackets and `if`s of the current policy.
    operators: usize,
    /// Its opening brackets and `if`s alone, each `{` and `if` counted twice.
    brackets: usize,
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
    let mut previous: &[u8] = b"";
    let mut line = 1;
    let mut count = Count::default();
    // The brackets that are open: what closes each, and the count where the operand began that is
    // being read in it.
    let mut open: Vec<(u8, Count)> = Vec::new();
    while !rest.is_empty() {
        let (token, after) = rest.split_at(token_length(rest));
        rest = after;
        let is_id = previous == b"::" && token[0] == b'"';
        let longest = if is_id { MAX_ID } else { MAX_NAME };
        let length = name_length(token);
        if length > longest {
            return Err(refused(format!(
                "at line {line} of the added policies, a name or string is {length} bytes long; at \
                 most {longest} are read; check that its quotes close"
            )));
        }
        let mut operand_follows = false;
        match token {
            b"(" | b"[" | b"{" => {
                let closing = match token {
                    b"(" => b')',
                    b"[" => b']',
                    _ => b'}',
                };
                open.push((closing, count));
                count.operators += 1;
                count.brackets += if closing == b'}' { 2 } else { 1 };
                operand_follows = true;
            }
            b")" | b"]" | b"}" => {
                // Cedar skips a closing bracket of the wrong kind and stays inside the open one.
                open.pop_if(|(closing, _)| *closing == token[0]);
            }
            b"is" => {
                // To Cedar, `a is T in E` is `a is T && a in E`: it works through `a` twice.
                if let Some((_, operand)) = open.last() {
                    count.length += count.length - operand.length;
                    count.operators += count.operators - operand.operators;
                }
                count.operators += 1;
            }
            b"if" => {
                count.operators += 1;
                count.brackets += 2;
                operand_follows = true;
            }
            b"&&" | b"||" => {
                count.operators += 1;
                operand_follows = true;
            }
            b"then" | b"else" | b"," | b":" => operand_follows = true,
            b"!" | b"." | b"+" | b"-" | b"*" => count.operators += 1,
            b";" => {
                open.clear();
                count.operators = 0;
                count.brackets = 0;
            }
            _ => line += token.iter().filter(|byte| **byte == b'\n').count(),
        }
        count.length += token.len();
        if operand_follows && let Some((_, operand)) = open.last_mut() {
            *operand = count;
        }
        previous = token;
        if open.len() > MAX_NESTING {
            return Err(refused(format!(
                "at line {line} of the added policies, a policy nests too deeply: at most \
                 {MAX_NESTING} brackets may be open at once"
            )));
        }
        if count.brackets > MAX_BRACKETS {
            return Err(refused(format!(
                "at line {line} of the added policies, a policy holds too many brackets: at most \
                 {MAX_BRACKETS} opening brackets and `if`s may be in one, each `{{` and `if` counted \
                 twice; split it"
            )));
        }
        if count.operators > MAX_OPERATORS {
            return Err(refused(format!(
                "at line {line} of the added policies, a policy grows too large: at most \
                 {MAX_OPERATORS} operators, brackets and `if`s may be in one, and those to the left \
                 of an `is` count twice; split it, or use a set instead of a long chain"
            )));
        }
        if count.length > MAX_LENGTH {
            return Err(refused(format!(
                "at line {line} of the added policies, they grow too long: at most {MAX_LENGTH} \
                 bytes are read, and those to the left of an `is` count twice"
            )));
        }
    }
    Ok(())
}

/// How long a name is, or a string between its quotes. Comments may have any length.
fn name_length(token: &[u8]) -> usize {
    match token {
        [b'/', b'/', ..] => 0,
        [b'"', text @ .., b'"'] => text.len(),
        _ => token.len(),
    }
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
        [b'&', b'&', ..] | [b'|', b'|', ..] | [b'!', b'=', ..] | [b':', b':', ..] => 2,
        _ => 1,
    }
}

fn refused(message: String) -> KernelError {
    KernelError::Policy(message)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use sanitaire_schema::{GateAction, NodeId, Verdict};

    use super::*;
    use crate::gate::{BASELINE_POLICIES, Facts, PolicyEngine};

    /// Holds two brackets, one of them a `{`. The other is closed before the condition.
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

    /// Holds brackets that count for `brackets`.
    fn bracketed(brackets: usize) -> String {
        let row = vec!["(true)"; brackets - 5].join(", ");
        policy(&format!("[{row}].contains(true)"))
    }

    /// Tests `left` for a type and for what it belongs to.
    fn is_in(left: &str) -> String {
        format!("{left} is Sanitaire::Tool in Sanitaire::Tool::\"x\"")
    }

    /// As long as [`is_in`] is to Cedar, and with as many operators, but without an `is`. The space
    /// that stands before `left` belongs to it.
    fn written_out(left: &str) -> String {
        format!("{left} == Sanitaire::T &&  {left} in Sanitaire::Tool::\"x\"")
    }

    /// Has a `test` to the left of a `test`, `levels` in all. `into` makes an operand of ` TEST`.
    fn in_each_other(levels: usize, into: &str, test: fn(&str) -> String) -> String {
        (1..levels).fold(test("resource"), |inner, _| {
            test(&into.replace("TEST", &inner))
        })
    }

    /// Makes an entity of a test, so that the next one can take it.
    const IF: &str = "(if TEST then resource else resource)";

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
        PolicyEngine::new(&bracketed(64)).unwrap();
        assert_eq!(
            refusal(&bracketed(65)),
            "policy error: at line 1 of the added policies, a policy holds too many brackets: at most \
             64 opening brackets and `if`s may be in one, each `{` and `if` counted twice; split it"
        );
        PolicyEngine::new(&chained(200)).unwrap();
        assert_eq!(
            refusal(&chained(201)),
            "policy error: at line 1 of the added policies, a policy grows too large: at most 200 \
             operators, brackets and `if`s may be in one, and those to the left of an `is` count \
             twice; split it, or use a set instead of a long chain"
        );
        PolicyEngine::new(&format!("{:32768}", policy("true"))).unwrap();
        assert_eq!(
            refusal(&format!("{:32769}", policy("true"))),
            "policy error: the added policies are 32769 bytes long; at most 32768 are read"
        );
        let string = |length| policy(&format!("context.compartment == \"{:length$}\"", ""));
        PolicyEngine::new(&string(1024)).unwrap();
        assert_eq!(
            refusal(&string(1025)),
            "policy error: at line 1 of the added policies, a name or string is 1025 bytes long; at \
             most 1024 are read; check that its quotes close"
        );
    }

    #[test]
    fn every_operator_every_bracket_and_every_if_counts() {
        for operator in [
            "&&", "||", "!", "+", "-", "*", ".", " is ", "(", "[", "{", " if ",
        ] {
            check(&[&"&&".repeat(199), operator].concat()).unwrap();
            let text = [&"&&".repeat(200), operator].concat();
            let error = check(&text).unwrap_err().to_string();
            assert!(error.contains("grows too large"), "{operator}: {error}");
        }
        for other in [
            "!=", "==", "<=", ">=", "<", ">", "::", ":", ",", " in ", " has ", " like ", " then ",
            " else ", " iffy ", " gif ", " isle ", " this ",
        ] {
            check(&other.repeat(201)).unwrap();
        }
    }

    #[test]
    fn brackets_and_ifs_have_a_limit_of_their_own() {
        for (text, fit) in [
            ("()", 64),
            ("[]", 64),
            ("{}", 32),
            (" if ", 32),
            ("([{}])", 16),
            ("(true) && ", 64),
        ] {
            check(&text.repeat(fit)).unwrap();
            let error = check(&text.repeat(fit + 1)).unwrap_err().to_string();
            assert!(error.contains("holds too many brackets"), "{text}: {error}");
        }
        // Cedar's parser reads what stands to the left of an `is` only once.
        let left = format!("[{}]", vec!["(true)"; 50].join(", "));
        check(&policy(&format!("{left} is Sanitaire::Tool"))).unwrap();
    }

    #[test]
    fn a_text_full_of_mistakes_is_refused_before_cedar_reads_it() {
        // For each `)`, Cedar's parser would try every place where an expression could begin. Each of
        // these parts adds some, whether its brackets are closed or not.
        for (part, fit) in [
            ("if true then true else ", 30),
            ("[] true, ", 61),
            ("{} true: true, ", 30),
        ] {
            let text = |times: usize, length: usize| {
                let whole = policy(&part.repeat(times));
                format!("{:)<length$}", whole.trim_end_matches("};\n"))
            };
            let error = refusal(&text(fit, 2000));
            assert!(error.contains("unexpected token"), "{part}: {error}");
            let error = refusal(&text(fit + 1, MAX_LENGTH));
            assert!(error.contains("holds too many brackets"), "{part}: {error}");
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
    fn an_is_counts_as_much_as_what_cedar_makes_of_it() {
        // How many more operators and bytes fit into a policy.
        let room = |condition: &str| {
            let most = |limit: usize, filler: fn(usize) -> String| {
                (0..=limit).collect::<Vec<_>>().partition_point(|n| {
                    check(&policy(&format!("{condition} {}", filler(*n)))).is_ok()
                })
            };
            let operators = most(MAX_OPERATORS, |n| "&& true ".repeat(n));
            (operators, most(MAX_LENGTH, |n| format!("//{:n$}\n", "")))
        };
        for into in [
            IF,
            "(if true then TEST else resource)",
            "(if true then resource else TEST)",
            "( TEST)",
            "(true && TEST)",
            "(false || TEST)",
            "[true, TEST]",
            "{\"is\": true, a: TEST}.a",
            "resource[ TEST].a.contains(true)",
        ] {
            // Written out, more levels would hold too many brackets.
            for levels in 1..=4 {
                assert_eq!(
                    room(&in_each_other(levels, into, is_in)),
                    room(&in_each_other(levels, into, written_out)),
                    "{levels} levels of {into}"
                );
            }
        }
    }

    #[test]
    fn six_levels_of_is_load_and_so_does_a_long_row() {
        // Cedar works through the innermost one 64 times.
        PolicyEngine::new(&policy(&in_each_other(6, IF, is_in))).unwrap();
        assert!(refusal(&policy(&in_each_other(7, IF, is_in))).contains("grows too large"));
        let row = |tests| policy(&vec![is_in("resource"); tests].join(" || "));
        PolicyEngine::new(&row(99)).unwrap();
        assert!(refusal(&row(100)).contains("grows too large"));
    }

    #[test]
    fn only_what_stands_to_the_left_of_an_is_counts_twice() {
        // Counts for 101, too much to count twice.
        let long = format!("[true{}]", " && true".repeat(100));
        for apart in [
            "LONG == [true] && resource is Sanitaire::Tool",
            "LONG == [true] || resource is Sanitaire::Tool",
            "resource is Sanitaire::Tool && LONG == [true]",
            "[LONG == [true], resource is Sanitaire::Tool] == [true]",
            "{a: LONG == [true], b: resource is Sanitaire::Tool}.b",
            "if LONG == [true] then resource is Sanitaire::Tool else false",
            "if context.refined then LONG == [true] else resource is Sanitaire::Tool",
            "context.refined == (resource is Sanitaire::Tool) || LONG == [true]",
            "context.compartment == \" is \" || LONG == [true] // is",
        ] {
            PolicyEngine::new(&policy(
                &apart.replace("LONG", &long).replace("// is", "// is\n"),
            ))
            .unwrap();
        }
        for left in [
            "LONG",
            "(LONG)",
            "[LONG]",
            "{a: LONG}",
            "LONG.a",
            "LONG.contains(resource)",
            "[resource].contains(LONG)",
            "resource[LONG]",
            "1 + LONG",
            "LONG + 1",
            "!LONG",
            "(LONG && true)",
            "(if LONG then resource else resource)",
            "LONG // &&\n",
        ] {
            let left = left.replace("LONG", &long);
            check(&policy(&format!("{left} == Sanitaire::Tool::\"x\""))).unwrap();
            let error = check(&policy(&format!("{left} is Sanitaire::Tool"))).unwrap_err();
            assert!(error.to_string().contains("grows too large"), "{left}");
        }
    }

    #[test]
    fn what_counts_twice_does_so_in_the_length_of_all_policies() {
        let left = format!("(if true then resource else resource{:16000})", "");
        let text = policy(&is_in(&left));
        // With the spaces around it.
        let twice = left.len() + 2;
        let rest = MAX_LENGTH - text.len() - twice;
        PolicyEngine::new(&format!("{text}{:rest$}", "")).unwrap();
        assert_eq!(
            refusal(&format!("{text}{:rest$} ", "")),
            "policy error: at line 2 of the added policies, they grow too long: at most 32768 bytes \
             are read, and those to the left of an `is` count twice"
        );
        // None of these is too large, but all of them are too long.
        let deep = policy(&in_each_other(6, IF, is_in));
        check(&deep).unwrap();
        assert!(deep.len() * 40 < MAX_LENGTH);
        assert!(refusal(&deep.repeat(40)).contains("they grow too long"));
    }

    #[test]
    fn a_name_or_string_is_limited_wherever_it_stands() {
        for place in [
            "@id(\"NAME\") forbid (principal, action, resource);",
            "@NAME forbid (principal, action, resource);",
            "forbid (principal, action, resource is NAME);",
            "forbid (principal, action, resource is NAME::Tool);",
            "forbid (principal, action, resource is Sanitaire::NAME);",
            "forbid (principal, action, resource) when { context.NAME };",
            "forbid (principal, action, resource) when { context[\"NAME\"] };",
            "forbid (principal, action, resource) when { context has NAME };",
            "forbid (principal, action, resource) when { {NAME: 1} == {\"NAME\": 1} };",
            "forbid (principal, action, resource) when { context.compartment like \"NAME\" };",
            "forbid (principal, action, resource == Sanitaire::Tool:: \"NAME\");",
        ] {
            let with = |length| check(&place.replace("NAME", &"n".repeat(length)));
            with(1024).unwrap();
            let error = with(1025).unwrap_err().to_string();
            assert!(
                error.contains("is 1025 bytes long; at most 1024"),
                "{place}"
            );
        }
        // Somebody forgot a quote, and the string swallows the policies behind it.
        let text = format!(
            "forbid (principal, action,\n resource == Sanitaire::Tool::\"x);\n{}",
            policy("true").repeat(60)
        );
        let error = refusal(&text);
        assert!(
            error.contains("at line 2 of the added policies, a name or string is"),
            "{error}"
        );
        assert!(error.contains("check that its quotes close"), "{error}");
    }

    #[test]
    fn a_policy_can_name_every_agent_that_has_a_spiffe_id() {
        let id = |length: usize| format!("{:a<length$}", "spiffe://example.org/");
        let forbids = |id: &str| {
            format!("forbid (principal == Sanitaire::Agent::\"{id}\", action, resource);")
        };
        assert!(spiffe::parse(&id(2048)).is_ok() && spiffe::parse(&id(2049)).is_err());
        assert!(refusal(&forbids(&id(2049))).contains("is 2049 bytes long; at most 2048 are read"));
        let engine = PolicyEngine::new(&forbids(&id(2048))).unwrap();
        let verdict = |id: String, facts: &Facts| {
            let (agent, tool) = (NodeId(id), NodeId("tool://t".to_owned()));
            let ruling = engine.evaluate(&agent, GateAction::CallTool, &tool, facts);
            ruling.unwrap().verdict
        };
        let facts = Facts::all()
            .find(|facts| verdict(id(2047), facts) == Verdict::Allow)
            .unwrap();
        assert_eq!(verdict(id(2048), &facts), Verdict::Deny);
    }

    #[test]
    fn only_the_matching_bracket_closes_one() {
        check(&"([{}])".repeat(16)).unwrap();
        for text in ["(]", "[)", "{)", "(}"] {
            check(&text.repeat(32)).unwrap();
            let error = check(&text.repeat(33)).unwrap_err().to_string();
            assert!(error.contains("nests too deeply"), "{text}: {error}");
        }
    }

    #[test]
    fn every_policy_counts_on_its_own() {
        let each = [nested(32), bracketed(64), chained(200)].concat();
        PolicyEngine::new(&each.repeat(2)).unwrap();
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
                "{}context.nope{}",
                "if context.refined then true else ".repeat(30),
                " && true".repeat(137)
            ),
            format!(
                "{}{{a: context.nope{}}} == {{a: true}}",
                "if context.refined then true else ".repeat(28),
                " && true".repeat(139)
            ),
            in_each_other(5, IF, is_in).replacen("resource", "context.nope", 1),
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
