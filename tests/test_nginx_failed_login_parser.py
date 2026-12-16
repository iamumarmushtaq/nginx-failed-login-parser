import os
import unittest

import nginx_failed_login_parser as nflp

EX = os.path.join(os.path.dirname(__file__), "..", "examples", "access.log")
LINE = '203.0.113.9 - - [14/Dec/2026:09:00:00 +0000] "POST /login?next=/ HTTP/1.1" 401 120 "-" "curl/8"'


def make(ip, sec, status=401, method="POST", path="/login"):
    return f'{ip} - - [14/Dec/2026:09:{sec // 60:02d}:{sec % 60:02d} +0000] "{method} {path} HTTP/1.1" {status} 0 "-" "x"'


class ParserTests(unittest.TestCase):
    def test_parse_line(self):
        r = nflp.parse_line(LINE)
        self.assertEqual((r["ip"], r["method"], r["status"]), ("203.0.113.9", "POST", 401))
        self.assertIsNone(nflp.parse_line("garbage"))

    def test_failed_login_rules(self):
        self.assertTrue(nflp.is_failed_login(nflp.parse_line(make("a", 0, 403, "GET", "/x"))))
        self.assertTrue(nflp.is_failed_login(nflp.parse_line(make("a", 0, 429, "POST", "/signin"))))
        self.assertFalse(nflp.is_failed_login(nflp.parse_line(make("a", 0, 302))))
        self.assertFalse(nflp.is_failed_login(nflp.parse_line(make("a", 0, 404, "GET", "/missing"))))

    def test_burst_threshold_and_window(self):
        fast = [make("198.51.100.1", s) for s in range(0, 10, 2)]      # 5 in 8 s
        slow = [make("198.51.100.2", s) for s in range(0, 600, 120)]   # 5 in 8 min
        rep = nflp.analyse(fast + slow, threshold=5, window=60)
        self.assertEqual([b["ip"] for b in rep["bursts"]], ["198.51.100.1"])

    def test_example_log(self):
        with open(EX) as fh:
            rep = nflp.analyse(fh)
        self.assertEqual(rep["unparsed"], 1)
        self.assertEqual(rep["top_ips"][0][0], "203.0.113.77")
        self.assertEqual([b["ip"] for b in rep["bursts"]], ["203.0.113.77"])

    def test_exit_code(self):
        self.assertEqual(nflp.main([EX, "--json"]), 1)
        self.assertEqual(nflp.main([EX, "--threshold", "100"]), 0)


if __name__ == "__main__":
    unittest.main()
