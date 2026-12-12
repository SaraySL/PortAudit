import unittest

from portaudit.cve import parse_response

# Trozo de respuesta de la NVD recortado, para probar que lo interpreto bien
SAMPLE = {
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2021-28041",
                "descriptions": [{"lang": "en", "value": "ssh-agent in OpenSSH before 8.5 has a double free."}],
                "metrics": {
                    "cvssMetricV31": [{"cvssData": {"baseScore": 7.1, "baseSeverity": "HIGH"}}]
                },
            }
        },
        {
            "cve": {
                "id": "CVE-2020-0001",
                "descriptions": [{"lang": "en", "value": "Ejemplo sin metrics."}],
                "metrics": {},
            }
        },
    ]
}


class TestParseResponse(unittest.TestCase):
    def test_extracts_id_and_score(self):
        cves = parse_response(SAMPLE)
        self.assertEqual(cves[0].cve_id, "CVE-2021-28041")
        self.assertEqual(cves[0].score, 7.1)
        self.assertEqual(cves[0].severity, "HIGH")

    def test_handles_missing_metrics(self):
        cves = parse_response(SAMPLE)
        self.assertIsNone(cves[1].score)
        self.assertEqual(cves[1].severity, "")

    def test_limit(self):
        self.assertEqual(len(parse_response(SAMPLE, limit=1)), 1)

    def test_empty(self):
        self.assertEqual(parse_response({}), [])


if __name__ == "__main__":
    unittest.main()
