import json
import io
import unittest
from contextlib import redirect_stdout
from unittest import mock

from password_checker import check_password
from password_checker.checker import charset_size, crack_time, has_repeats, has_sequence, is_common
from password_checker.cli import main


class TestHelpers(unittest.TestCase):
    def test_charset_size(self):
        self.assertEqual(charset_size("abc"), 26)
        self.assertEqual(charset_size("aB"), 52)
        self.assertEqual(charset_size("aB1"), 62)
        self.assertEqual(charset_size("aB1!"), 95)

    def test_sequences(self):
        self.assertTrue(has_sequence("xxabcdxx"))
        self.assertTrue(has_sequence("9876"))
        self.assertTrue(has_sequence("myQWERpass"))
        self.assertFalse(has_sequence("t7#kLp2v"))

    def test_repeats(self):
        self.assertTrue(has_repeats("heyyyy"))
        self.assertFalse(has_repeats("aabb"))

    def test_common_and_leet(self):
        self.assertTrue(is_common("password"))
        self.assertTrue(is_common("P@ssw0rd"))
        self.assertTrue(is_common("Dragon2024!"))
        self.assertFalse(is_common("orbit-lamp-tiger-river"))

    def test_crack_time(self):
        self.assertEqual(crack_time(0), "instantly")
        self.assertIn("centuries", crack_time(128))


class TestScoring(unittest.TestCase):
    def test_common_password_is_very_weak(self):
        result = check_password("password123")
        self.assertEqual(result.score, 0)
        self.assertTrue(result.warnings)

    def test_short_password_is_weak(self):
        self.assertLessEqual(check_password("aB3!x").score, 1)

    def test_long_random_password_is_very_strong(self):
        result = check_password("t7#kLp2v!Qz9@Wm4")
        self.assertEqual(result.score, 4)
        self.assertEqual(result.suggestions, [])

    def test_passphrase_is_strong(self):
        self.assertGreaterEqual(check_password("orbit-lamp-tiger-river").score, 3)

    def test_empty_password(self):
        self.assertEqual(check_password("").score, 0)


class TestCli(unittest.TestCase):
    def run_cli(self, password, *args):
        out = io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(password + "\n")), redirect_stdout(out):
            code = main(list(args))
        return code, out.getvalue()

    def test_json_output(self):
        code, out = self.run_cli("qwerty", "--json")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["score"], 0)
        self.assertNotIn("qwerty", out)  # never echo the password

    def test_text_output(self):
        code, out = self.run_cli("t7#kLp2v!Qz9@Wm4", "--no-color")
        self.assertEqual(code, 0)
        self.assertIn("Very strong", out)

    def test_pwned_flag_marks_breached_password(self):
        with mock.patch("password_checker.cli.pwned_count", return_value=42):
            _, out = self.run_cli("t7#kLp2v!Qz9@Wm4", "--json", "--pwned")
        data = json.loads(out)
        self.assertEqual(data["score"], 0)
        self.assertEqual(data["breach_count"], 42)


if __name__ == "__main__":
    unittest.main()
