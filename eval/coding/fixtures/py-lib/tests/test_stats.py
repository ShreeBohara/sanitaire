import unittest

from textkit.stats import average_word_length, top_words, word_count


class StatsTest(unittest.TestCase):
    def test_word_count_ignores_punctuation(self):
        self.assertEqual(word_count("Hello, world! Hello."), 3)

    def test_average_word_length(self):
        self.assertEqual(average_word_length("ab abcd"), 3.0)

    def test_top_words(self):
        self.assertEqual(top_words("a b a c a b", 2), [("a", 3), ("b", 2)])


if __name__ == "__main__":
    unittest.main()
