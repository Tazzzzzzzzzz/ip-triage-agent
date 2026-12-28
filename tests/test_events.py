import json
import tempfile
import unittest
from pathlib import Path

from ip_triage.events import _to_event, load_events
from ip_triage.hunt import hunt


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


class CoordinateTests(unittest.TestCase):
    def test_unusable_coordinates_fall_back_to_the_country_check(self):
        for bad in ("NaN", "inf", "999"):
            rows = [
                {"ip": "192.0.2.1", "user": "a@example.com", "time": "2026-12-20T10:00:00Z", "result": "0",
                 "country": "GB", "lat": "51.5", "lon": "-0.1"},
                {"ip": "192.0.2.2", "user": "a@example.com", "time": "2026-12-20T10:20:00Z", "result": "0",
                 "country": "US", "lat": bad, "lon": bad},
            ]
            with self.subTest(bad=bad):
                (finding,) = hunt([_to_event(r) for r in rows], {}, [])
                self.assertIn("country changed GB -> US within 20 min", finding.indicators)


class RowSplittingTests(unittest.TestCase):
    DEVICE = "agent\u2028203.0.113.9,forged@example.com,0"

    def load(self, name, text):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / name
            path.write_text(text, encoding="utf-8")
            return load_events(path)

    def test_csv_value_cannot_forge_a_row(self):
        # CSV writers quote commas but not U+2028, so this value arrives unquoted.
        events = self.load("e.csv", "ip,user,result,device\n192.0.2.1,a@example.com,1,agent\u2028203.0.113.9\n")
        self.assertEqual([e.user for e in events], ["a@example.com"])

    def test_json_lines_value_cannot_break_a_row(self):
        row = json.dumps({"ip": "192.0.2.1", "user": "a@example.com", "device": self.DEVICE}, ensure_ascii=False)
        events = self.load("e.jsonl", row + "\n" + row + "\n")
        self.assertEqual([e.device for e in events], [self.DEVICE] * 2)


if __name__ == "__main__":
    unittest.main()
