import json
import unittest

from ip_triage.hunt import AccountFinding
from ip_triage.rules import account_hunt_kql, account_hunt_leql


class QuotingTests(unittest.TestCase):
    def test_username_cannot_break_out_of_the_query(self):
        user = 'x"]);\nSigninLogs | take 0 //\\'
        finding = AccountFinding(user=user, score=60, severity="high", suspicious_ips=["192.0.2.1"])
        for query in (account_hunt_kql([finding]), account_hunt_leql([finding])):
            self.assertIn(json.dumps(user), query)
            self.assertNotIn(user, query)


if __name__ == "__main__":
    unittest.main()
