import tempfile
import unittest
from pathlib import Path

from portaudit.storage import diff_with_last, load_history, save_scan


class TestStorage(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_save_and_load(self):
        save_scan("10.0.0.1", [22, 80], self.dir)
        history = load_history("10.0.0.1", self.dir)
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["ports"], [22, 80])

    def test_diff_detects_changes(self):
        save_scan("10.0.0.1", [22, 80], self.dir)
        diff = diff_with_last("10.0.0.1", [22, 443], self.dir)
        self.assertEqual(diff.opened, [443])
        self.assertEqual(diff.closed, [80])
        self.assertTrue(diff.has_changes)

    def test_diff_no_previous(self):
        diff = diff_with_last("10.0.0.1", [22], self.dir)
        self.assertIsNone(diff.previous_time)
        self.assertFalse(diff.has_changes)

    def test_diff_no_changes(self):
        save_scan("10.0.0.1", [22, 80], self.dir)
        diff = diff_with_last("10.0.0.1", [80, 22], self.dir)
        self.assertFalse(diff.has_changes)

    def test_history_keeps_several_scans(self):
        save_scan("10.0.0.1", [22], self.dir)
        save_scan("10.0.0.1", [22, 80], self.dir)
        self.assertEqual(len(load_history("10.0.0.1", self.dir)), 2)


if __name__ == "__main__":
    unittest.main()
