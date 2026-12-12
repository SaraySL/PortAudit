import unittest

from portaudit.banners import identify


class TestIdentify(unittest.TestCase):
    def test_ssh_banner(self):
        service, version = identify(22, "SSH-2.0-OpenSSH_8.9p1 Ubuntu")
        self.assertEqual(service, "ssh")
        self.assertEqual(version, "OpenSSH_8.9p1")

    def test_http_server_header(self):
        service, version = identify(80, "HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n")
        self.assertEqual(service, "http")
        self.assertEqual(version, "nginx/1.18.0")

    def test_ftp_banner(self):
        service, version = identify(21, "220 ProFTPD 1.3.5 Server ready")
        self.assertEqual(service, "ftp")
        self.assertIn("ProFTPD", version)

    def test_known_port_without_banner(self):
        service, version = identify(3306, "")
        self.assertEqual(service, "mysql")
        self.assertEqual(version, "")

    def test_unknown_port(self):
        self.assertEqual(identify(49152, ""), ("", ""))


if __name__ == "__main__":
    unittest.main()
