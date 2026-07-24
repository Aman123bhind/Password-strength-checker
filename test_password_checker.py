"""
Unit tests for password_checker.py
Run with: python -m unittest test_password_checker.py -v
"""

import unittest
from password_checker import check_password_strength, calculate_entropy, has_sequential_chars


class TestPasswordChecker(unittest.TestCase):

    def test_common_password_is_very_weak(self):
        result = check_password_strength("password")
        self.assertEqual(result["rating"], "Very Weak")

    def test_short_password_flagged(self):
        result = check_password_strength("Ab1!")
        self.assertFalse(result["checks"]["length_8"])

    def test_strong_password(self):
        result = check_password_strength("Tr!ck7Falcon#92kX")
        self.assertIn(result["rating"], ["Strong", "Very Strong"])

    def test_entropy_increases_with_charset(self):
        entropy_lower_only = calculate_entropy("abcdefgh")
        entropy_mixed = calculate_entropy("abcDEF12")
        self.assertGreater(entropy_mixed, entropy_lower_only)

    def test_sequential_detection(self):
        self.assertTrue(has_sequential_chars("myabcd123"))
        self.assertTrue(has_sequential_chars("pass4321word"))
        self.assertFalse(has_sequential_chars("Tr!ck7Falcon"))

    def test_repeated_chars_detected(self):
        result = check_password_strength("aaaaAA11!!")
        self.assertFalse(result["checks"]["no_repeats"])

    def test_all_checks_pass_on_ideal_password(self):
        result = check_password_strength("Qx9#mPz!7Lr@2Vn")
        for name, passed in result["checks"].items():
            self.assertTrue(passed, f"Expected check '{name}' to pass")


if __name__ == "__main__":
    unittest.main()
