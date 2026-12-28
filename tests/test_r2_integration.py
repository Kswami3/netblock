import unittest

import _isolate  # noqa: F401  (first: keeps the suite away from real data)
from netblock import dashboard


class KnownDevicesToleratesBadRuleShapes(unittest.TestCase):
    def test_non_list_ids_and_macs_do_not_crash_or_split_into_characters(self):
        rules = [{"name": "Kid", "ids": 5, "macs": None},
                 {"name": "Tablet", "ids": "192.168.1.50", "macs": "aa:bb:cc:dd:ee:ff"},
                 {"name": "Laptop", "ids": ["192.168.1.9"], "macs": ["11:22:33:44:55:66"]}]
        out = {d["name"]: d for d in dashboard.ai_known_devices([], rules)}
        self.assertEqual(out["Kid"]["ids"], [])
        self.assertEqual(out["Tablet"]["ids"], ["192.168.1.50"])
        self.assertEqual(out["Tablet"]["macs"], ["aa:bb:cc:dd:ee:ff"])
        self.assertEqual(out["Laptop"]["ids"], ["192.168.1.9"])


if __name__ == "__main__":
    unittest.main()
