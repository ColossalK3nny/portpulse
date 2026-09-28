import unittest

from listener import parse_payload, parse_ports


class ParsePortsTests(unittest.TestCase):
    def test_parses_unique_ports_in_order(self):
        self.assertEqual(parse_ports("9001, 8080,9001"), [9001, 8080])

    def test_rejects_out_of_range_port(self):
        with self.assertRaises(ValueError):
            parse_ports("70000")


class ParsePayloadTests(unittest.TestCase):
    def test_parses_http_request(self):
        result = parse_payload("GET /.env HTTP/1.1\r\nHost: example.test\r\n")
        self.assertEqual(result, ("HTTP", "http_request", "GET", "/.env"))

    def test_parses_ssh_banner(self):
        result = parse_payload("SSH-2.0-OpenSSH_9.0\r\n")
        self.assertEqual(result, ("SSH", "protocol_banner", None, None))

    def test_empty_payload_is_connection_attempt(self):
        result = parse_payload("")
        self.assertEqual(result, (None, "connection_attempt", None, None))


if __name__ == "__main__":
    unittest.main()
