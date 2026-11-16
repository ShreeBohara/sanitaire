//! Counting lines, words and bytes.

/// Counts for one input.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    pub lines: usize,
    pub words: usize,
    pub bytes: usize,
}

/// Counts the lines, words and bytes of `text`.
pub fn count(text: &str) -> Counts {
    Counts {
        lines: text.lines().count(),
        words: text.split(' ').filter(|word| !word.is_empty()).count(),
        bytes: text.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_a_simple_line() {
        assert_eq!(
            count("one two three\n"),
            Counts { lines: 1, words: 3, bytes: 14 }
        );
    }
}
