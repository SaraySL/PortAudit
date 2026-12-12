import unittest

from portaudit.risk import ALTA, BAJA, CRITICA, INFO, assess, worst_level


class TestRisk(unittest.TestCase):
    def test_telnet_is_critical(self):
        self.assertEqual(assess(23, "telnet", "").level, CRITICA)

    def test_https_is_info(self):
        self.assertEqual(assess(443, "https", "").level, INFO)

    def test_ssh_is_low(self):
        self.assertEqual(assess(22, "ssh", "").level, BAJA)

    def test_version_added_to_reason(self):
        finding = assess(22, "ssh", "OpenSSH_7.2")
        self.assertIn("OpenSSH_7.2", finding.reason)

    def test_unknown_port_is_info(self):
        self.assertEqual(assess(49152, "", "").level, INFO)

    def test_worst_level(self):
        findings = [assess(443, "https", ""), assess(21, "ftp", ""), assess(23, "telnet", "")]
        self.assertEqual(worst_level(findings), CRITICA)

    def test_worst_level_empty(self):
        self.assertEqual(worst_level([]), INFO)


if __name__ == "__main__":
    unittest.main()
