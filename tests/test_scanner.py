import socket
import threading
import time
import unittest

from portaudit.scanner import is_open, parse_ports, scan


class FakeServer:
    """Pequeño servidor que abre un puerto para poder probar el escáner de verdad."""

    def __init__(self, banner=b""):
        self.banner = banner
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self._run = True
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while self._run:
            try:
                self.sock.settimeout(0.5)
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if self.banner:
                try:
                    conn.sendall(self.banner)
                except OSError:
                    pass
            time.sleep(0.05)
            conn.close()

    def close(self):
        self._run = False
        self.sock.close()


class TestParsePorts(unittest.TestCase):
    def test_single_and_list(self):
        self.assertEqual(parse_ports("22,80,443"), [22, 80, 443])

    def test_range(self):
        self.assertEqual(parse_ports("20-23"), [20, 21, 22, 23])

    def test_mixed_and_sorted_unique(self):
        self.assertEqual(parse_ports("80,20-22,80"), [20, 21, 22, 80])

    def test_invalid(self):
        with self.assertRaises(ValueError):
            parse_ports("100-50")
        with self.assertRaises(ValueError):
            parse_ports("70000")


class TestScan(unittest.TestCase):
    def test_open_port_is_detected(self):
        server = FakeServer()
        try:
            self.assertTrue(is_open("127.0.0.1", server.port))
            self.assertIn(server.port, scan("127.0.0.1", [server.port]))
        finally:
            server.close()

    def test_closed_port(self):
        # Un puerto que casi seguro está cerrado
        self.assertFalse(is_open("127.0.0.1", 1, timeout=0.3))


if __name__ == "__main__":
    unittest.main()
