import unittest

from passcheck import count_in_response, evaluate, has_sequence, sha1_parts


class PassCheckTests(unittest.TestCase):
    def test_common_password_is_very_weak(self):
        self.assertEqual(evaluate("password")["label"], "Very Weak")

    def test_long_mixed_password_is_strong(self):
        self.assertGreaterEqual(evaluate("Tr0ub4dor&3-Cloud!Lamp")["score"], 70)

    def test_sequence_detected(self):
        self.assertTrue(has_sequence("xx1234xx"))
        self.assertFalse(has_sequence("k9#Qv"))

    def test_sha1_split(self):
        prefix, suffix = sha1_parts("password")
        self.assertEqual(prefix, "5BAA6")
        self.assertEqual(len(suffix), 35)

    def test_response_parsing(self):
        body = "AAAA:3\r\nBBBB:12\r\nCCCC:0"
        self.assertEqual(count_in_response(body, "BBBB"), 12)
        self.assertEqual(count_in_response(body, "ZZZZ"), 0)


if __name__ == "__main__":
    unittest.main()
