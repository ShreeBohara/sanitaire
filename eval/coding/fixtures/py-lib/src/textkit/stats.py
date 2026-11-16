"""Word statistics."""

from collections import Counter


def words(text: str) -> list[str]:
    """The words of `text`, lowercased, without surrounding punctuation."""
    return [word.strip(".,;:!?\"'()").lower() for word in text.split() if word.strip(".,;:!?\"'()")]


def word_count(text: str) -> int:
    """How many words `text` has."""
    return len(words(text))


def average_word_length(text: str) -> float:
    """The mean length of the words in `text`."""
    found = words(text)
    return sum(len(word) for word in found) / len(found)


def top_words(text: str, n: int = 3) -> list[tuple[str, int]]:
    """The `n` most common words and their counts."""
    return Counter(words(text)).most_common(n)
