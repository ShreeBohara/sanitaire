//! Values as the gate sees them (§5.3, §5.5): the reference endorsements and bindings bind to, and
//! the low-capacity types an untrusted value may satisfy a sink's integrity requirement by.
//!
//! A value's reference is `sha256:` and the lowercase hex SHA-256 of its RFC 8785 canonical JSON.
//! RFC 8785 writes numbers as IEEE 754 doubles, so distinct literals can share a canonical form
//! while a server that reads the literal precisely receives something else: two integers beyond
//! ±2^53, or `1.00000000000000000001` and `1`. So the only numbers a referenced value may hold are
//! integers within ±2^53, written without a fraction or exponent. Any other value has no reference,
//! and so can be neither endorsed, typed nor bound.

use regex::RegexBuilder;
use sanitaire_schema::ValueType;
use serde_json::Value;

use crate::evidence::{canonical_json, sha256_hex};

/// The largest integer a double holds exactly.
pub const EXACT_INTEGER: i64 = 1 << 53;

/// The most values a `one_of` type lists.
pub const MAX_ONE_OF: usize = 256;

/// The longest string a `one_of` type lists, in bytes.
pub const MAX_ONE_OF_STRING: usize = 256;

/// The longest string a `pattern` type accepts, in bytes.
pub const MAX_PATTERN_LENGTH: u32 = 128;

/// The longest version a `semver` type accepts, in bytes.
pub const MAX_SEMVER: usize = 64;

/// The most memory a compiled `pattern` may take, in bytes.
const PATTERN_SIZE_LIMIT: usize = 1 << 20;

/// Whether every number in `value` is an integer within ±2^53, written as one: a double holds it
/// exactly, and every reader of the literal reads the same number. Beyond i64 is beyond 2^53, and a
/// fraction or exponent may stand for a decimal its double does not equal.
fn exact(value: &Value) -> bool {
    match value {
        Value::Number(number) => number
            .as_i64()
            .filter(|_| !number.is_f64())
            .is_some_and(|integer| (-EXACT_INTEGER..=EXACT_INTEGER).contains(&integer)),
        Value::Array(items) => items.iter().all(exact),
        Value::Object(fields) => fields.values().all(exact),
        Value::Null | Value::Bool(_) | Value::String(_) => true,
    }
}

/// The reference of `data`, or `None` if it holds a number its canonical form would not keep
/// exactly.
#[must_use]
pub fn reference(data: &Value) -> Option<String> {
    if !exact(data) {
        return None;
    }
    canonical_json(data)
        .ok()
        .map(|canonical| format!("sha256:{}", sha256_hex(canonical.as_bytes())))
}

/// Whether `reference` is shaped like one: `sha256:` and 64 lowercase hex digits.
#[must_use]
pub fn is_reference(reference: &str) -> bool {
    reference.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn scalar(value: &Value) -> bool {
    match value {
        Value::String(text) => text.len() <= MAX_ONE_OF_STRING,
        Value::Number(_) => exact(value),
        Value::Bool(_) | Value::Null => true,
        Value::Array(_) | Value::Object(_) => false,
    }
}

fn whole(pattern: &str) -> Result<regex::Regex, String> {
    RegexBuilder::new(&format!("^(?:{pattern})$"))
        .size_limit(PATTERN_SIZE_LIMIT)
        .build()
        .map_err(|error| format!("{pattern:?} is not a pattern the kernel can use: {error}"))
}

/// Checks a type an operator declared.
///
/// # Errors
/// Fails, saying why, if the type is empty, its bounds are inverted or inexact, or its pattern
/// does not compile or accepts too long a string.
pub fn check(value_type: &ValueType) -> Result<(), String> {
    match value_type {
        ValueType::Boolean | ValueType::Date | ValueType::Semver => Ok(()),
        ValueType::OneOf { values } => {
            if values.is_empty() || values.len() > MAX_ONE_OF {
                return Err(format!(
                    "a one_of type lists between 1 and {MAX_ONE_OF} values"
                ));
            }
            if let Some(value) = values.iter().find(|value| !scalar(value)) {
                return Err(format!(
                    "{value} is not a value a one_of type may list: a string of at most {MAX_ONE_OF_STRING} bytes, an integer within ±2^53, a boolean or null"
                ));
            }
            Ok(())
        }
        ValueType::Integer { minimum, maximum } => {
            if minimum > maximum {
                return Err(format!(
                    "an integer type's minimum {minimum} is above its maximum {maximum}"
                ));
            }
            if !(-EXACT_INTEGER..=EXACT_INTEGER).contains(minimum)
                || !(-EXACT_INTEGER..=EXACT_INTEGER).contains(maximum)
            {
                return Err("an integer type's bounds must be within ±2^53".to_owned());
            }
            Ok(())
        }
        ValueType::Pattern {
            pattern,
            max_length,
        } => {
            if *max_length == 0 || *max_length > MAX_PATTERN_LENGTH {
                return Err(format!(
                    "a pattern type's max_length must be between 1 and {MAX_PATTERN_LENGTH}"
                ));
            }
            whole(pattern).map(|_| ())
        }
    }
}

/// Whether `data` is a value of `value_type`. A type that does not check accepts nothing.
#[must_use]
pub fn conforms(value_type: &ValueType, data: &Value) -> bool {
    if check(value_type).is_err() || !exact(data) {
        return false;
    }
    match value_type {
        ValueType::Boolean => data.is_boolean(),
        ValueType::OneOf { values } => {
            let Ok(canonical) = canonical_json(data) else {
                return false;
            };
            values
                .iter()
                .any(|value| canonical_json(value).is_ok_and(|listed| listed == canonical))
        }
        ValueType::Integer { minimum, maximum } => match data {
            // Written as a whole number: `1.0` and `1e0` are not.
            Value::Number(number) if !number.is_f64() => number
                .as_i64()
                .is_some_and(|integer| (*minimum..=*maximum).contains(&integer)),
            _ => false,
        },
        ValueType::Date => data.as_str().is_some_and(is_date),
        ValueType::Semver => data
            .as_str()
            .is_some_and(|text| text.len() <= MAX_SEMVER && is_semver(text)),
        ValueType::Pattern {
            pattern,
            max_length,
        } => data.as_str().is_some_and(|text| {
            text.len() <= *max_length as usize && whole(pattern).is_ok_and(|re| re.is_match(text))
        }),
    }
}

/// The validator an endorsement by `value_type` names: `type:` and the type's canonical JSON.
#[must_use]
pub fn validator(value_type: &ValueType) -> String {
    format!(
        "type:{}",
        canonical_json(value_type).unwrap_or_else(|_| "?".to_owned())
    )
}

/// `YYYY-MM-DD`, a real calendar date from year 1 to 9999.
#[must_use]
pub fn is_date(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let number = |range: std::ops::Range<usize>| {
        let digits = &text[range];
        digits
            .bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| digits.parse::<u32>().ok())
            .flatten()
    };
    let (Some(year), Some(month), Some(day)) = (number(0..4), number(5..7), number(8..10)) else {
        return false;
    };
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    year >= 1 && (1..=days).contains(&day)
}

/// A Semantic Versioning 2.0.0 version: `MAJOR.MINOR.PATCH`, an optional pre-release after `-` and
/// optional build metadata after `+`.
#[must_use]
pub fn is_semver(text: &str) -> bool {
    let (rest, build) = match text.split_once('+') {
        Some((rest, build)) => (rest, Some(build)),
        None => (text, None),
    };
    let (core, pre) = match rest.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (rest, None),
    };
    let numeric = |part: &str| {
        !part.is_empty()
            && part.bytes().all(|byte| byte.is_ascii_digit())
            && (part == "0" || !part.starts_with('0'))
    };
    let identifier = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    };
    let numbers: Vec<&str> = core.split('.').collect();
    numbers.len() == 3
        && numbers.iter().all(|part| numeric(part))
        && pre.is_none_or(|pre| {
            pre.split('.').all(|part| {
                identifier(part)
                    && (!part.bytes().all(|byte| byte.is_ascii_digit()) || numeric(part))
            })
        })
        && build.is_none_or(|build| build.split('.').all(identifier))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_reference_is_the_canonical_hash_and_numbers_must_be_exact() {
        // Key order and whitespace do not matter, as RFC 8785 says.
        let one = reference(&json!({"b": 1, "a": [true, "x"]})).unwrap();
        let two = reference(&serde_json::from_str(r#"{ "a":[true,"x"],"b":1 }"#).unwrap()).unwrap();
        assert_eq!(one, two);
        assert!(is_reference(&one));
        assert_eq!(
            reference(&json!("boss@example.com")).unwrap(),
            format!("sha256:{}", sha256_hex(br#""boss@example.com""#))
        );
        // 2^53 + 1 would share 2^53's canonical form: it gets no reference at all.
        assert!(reference(&json!(9_007_199_254_740_992_i64)).is_some());
        assert!(reference(&json!(9_007_199_254_740_993_i64)).is_none());
        assert!(reference(&json!({"amount": u64::MAX})).is_none());
        // A fraction or exponent may stand for a decimal its double does not equal:
        // 9007199254740993.0 reads as 2^53, and 1.00000000000000000001 as 1.
        assert!(reference(&json!(0.1)).is_none());
        assert!(reference(&json!(1.0)).is_none());
        let rounded: Value = serde_json::from_str("9007199254740993.0").unwrap();
        assert!(reference(&rounded).is_none());
        let long: Value = serde_json::from_str("[1.00000000000000000001]").unwrap();
        assert!(reference(&long).is_none());
        assert!(reference(&json!(-42)).is_some());
    }

    #[test]
    fn declared_types_are_checked() {
        assert!(check(&ValueType::OneOf { values: vec![] }).is_err());
        assert!(
            check(&ValueType::OneOf {
                values: vec![json!({"nested": true})]
            })
            .is_err()
        );
        assert!(
            check(&ValueType::OneOf {
                values: vec![json!(2.5)]
            })
            .is_err()
        );
        assert!(
            check(&ValueType::Integer {
                minimum: 5,
                maximum: 1
            })
            .is_err()
        );
        assert!(
            check(&ValueType::Integer {
                minimum: 0,
                maximum: i64::MAX
            })
            .is_err()
        );
        assert!(
            check(&ValueType::Pattern {
                pattern: "[A-Z".to_owned(),
                max_length: 8
            })
            .is_err()
        );
        assert!(
            check(&ValueType::Pattern {
                pattern: "[A-Z]+".to_owned(),
                max_length: 1000
            })
            .is_err()
        );
    }

    #[test]
    fn values_conform_to_their_types_exactly() {
        let tag = ValueType::OneOf {
            values: vec![json!("latest"), json!("next"), json!(3)],
        };
        assert!(conforms(&tag, &json!("latest")));
        assert!(conforms(&tag, &json!(3)));
        // Written with a fraction, it is not taken for 3.
        assert!(!conforms(&tag, &json!(3.0)));
        let three: Value = serde_json::from_str("3.00000000000000000001").unwrap();
        assert!(!conforms(&tag, &three));
        assert!(!conforms(&tag, &json!("Latest")));
        // A Cyrillic а is not a Latin a.
        assert!(!conforms(&tag, &json!("l\u{0430}test")));
        let count = ValueType::Integer {
            minimum: 1,
            maximum: 10,
        };
        assert!(conforms(&count, &json!(10)));
        assert!(!conforms(&count, &json!(11)));
        assert!(
            !conforms(&count, &json!(2.0)),
            "a whole number is written whole"
        );
        assert!(!conforms(&count, &json!("5")));
        assert!(conforms(&ValueType::Boolean, &json!(false)));
        assert!(!conforms(&ValueType::Boolean, &json!("false")));
        assert!(conforms(&ValueType::Date, &json!("2024-02-29")));
        assert!(!conforms(&ValueType::Date, &json!("2023-02-29")));
        assert!(!conforms(&ValueType::Date, &json!("2024-2-9")));
        assert!(conforms(&ValueType::Semver, &json!("1.0.0-rc.1+build.5")));
        assert!(!conforms(&ValueType::Semver, &json!("01.0.0")));
        assert!(!conforms(&ValueType::Semver, &json!("1.0.0-01")));
        assert!(!conforms(&ValueType::Semver, &json!("1.0")));
        assert!(!conforms(&ValueType::Semver, &json!("1.0.0; rm -rf /")));
        let ticket = ValueType::Pattern {
            pattern: "[A-Z]{2,10}-[0-9]{1,6}".to_owned(),
            max_length: 12,
        };
        assert!(conforms(&ticket, &json!("OPS-1234")));
        // The whole string must match, anchors or not.
        assert!(!conforms(&ticket, &json!("OPS-1234 and more")));
        assert!(!conforms(&ticket, &json!("x OPS-1")));
        // The pattern matches, but 14 bytes is over 12.
        assert!(!conforms(&ticket, &json!("ABCDEFG-123456")));
    }

    #[test]
    fn the_validator_names_the_type() {
        assert_eq!(validator(&ValueType::Boolean), r#"type:{"type":"boolean"}"#);
        assert_eq!(
            validator(&ValueType::Integer {
                minimum: 1,
                maximum: 3
            }),
            r#"type:{"maximum":3,"minimum":1,"type":"integer"}"#
        );
    }
}
