import unittest

from ip_triage.events import _to_event


class IpFormatTests(unittest.TestCase):
    def test_ip_formats_are_normalised(self):
        cases = {
            "203.0.113.66": "203.0.113.66",
            "203.0.113.66:51234": "203.0.113.66",
            "::ffff:203.0.113.66": "203.0.113.66",
            "[2001:DB8::1]:443": "2001:db8::1",
            "2001:DB8:0::1": "2001:db8::1",
            "not an ip": "not an ip",
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(_to_event({"ip": raw}).ip, expected)


if __name__ == "__main__":
    unittest.main()
