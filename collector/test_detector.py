import unittest

from detector import (
    classify_behavior,
    classify_event,
    merge_classification,
    service_for_port,
)
from ufw_ingester import parse_ufw_line


class DetectorTests(unittest.TestCase):
    def test_known_port_has_service_name(self):
        self.assertEqual(service_for_port(6379), "Redis")

    def test_sensitive_port_gets_explainable_score(self):
        score, category, reasons = classify_event(
            source_kind="ufw",
            destination_port=5432,
            event_type="firewall_block",
            flags=["SYN"],
        )
        self.assertEqual(score, 40)
        self.assertEqual(category, "service_scanner")
        self.assertIn("gyakran keresett szolgáltatásport", reasons)

    def test_env_probe_is_high_risk(self):
        score, category, _ = classify_event(
            source_kind="listener",
            destination_port=8080,
            event_type="http_request",
            target="/.env",
        )
        self.assertGreaterEqual(score, 70)
        self.assertEqual(category, "exploit_scanner")

    def test_redis_command_is_database_scanner(self):
        score, category, reasons = classify_event(
            source_kind="listener",
            destination_port=6379,
            event_type="connection_attempt",
            raw_data="CONFIG GET *\r\n",
        )
        self.assertGreaterEqual(score, 60)
        self.assertEqual(category, "database_scanner")
        self.assertIn("automatizált adatbázis-parancsot küldött", reasons)

    def test_many_ports_add_behavior_context(self):
        behavior = classify_behavior(
            event_count=42,
            distinct_ports=37,
            ssh_attempts=0,
            duration_seconds=12,
        )
        score, category, reasons = merge_classification(
            20, "service_scanner", ["gyakran keresett szolgáltatásport"], behavior
        )
        self.assertEqual(score, 80)
        self.assertEqual(category, "port_scanner")
        self.assertIn("37 port, 12 másodperc alatt", reasons)

    def test_repeated_ssh_becomes_brute_force(self):
        score, category, reasons = classify_behavior(
            event_count=25,
            distinct_ports=1,
            ssh_attempts=20,
            duration_seconds=90,
        )
        self.assertEqual(score, 55)
        self.assertEqual(category, "brute_force")
        self.assertIn("20 SSH-próbálkozás 5 percen belül", reasons)


class UfwParserTests(unittest.TestCase):
    def test_parses_blocked_tcp_syn(self):
        event = parse_ufw_line(
            "Sep 28 23:50:01 host kernel: [UFW BLOCK] IN=eth0 OUT= "
            "SRC=203.0.113.10 DST=192.0.2.1 LEN=60 PROTO=TCP "
            "SPT=51000 DPT=6379 SYN"
        )
        self.assertEqual(event["source_ip"], "203.0.113.10")
        self.assertEqual(event["destination_port"], 6379)
        self.assertEqual(event["event_type"], "firewall_block")
        self.assertIn("SYN", event["packet_flags"])

    def test_ignores_unrelated_log_line(self):
        self.assertIsNone(parse_ufw_line("ordinary system log message"))


if __name__ == "__main__":
    unittest.main()
