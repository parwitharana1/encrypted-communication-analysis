import unittest
import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from main import analyze_ip


def connection(host="192.0.2.10", port=443, state="S0", sent=0, proto="tcp"):
    return {
        "id.orig_h": "198.51.100.10",
        "id.resp_h": host,
        "id.resp_p": port,
        "proto": proto,
        "conn_state": state,
        "orig_bytes": sent,
    }


class DetectionTests(unittest.TestCase):
    def test_port_scan_threshold(self):
        events = [connection(port=port) for port in range(8000, 8015)]
        self.assertNotIn("port_scan", analyze_ip(events[:14]))
        self.assertIn("port_scan", analyze_ip(events))
       
    def test_udp_port_scan_threshold(self):
        events = [connection(port=port, proto="udp") for port in range(8000, 8015)]
        self.assertNotIn("port_scan", analyze_ip(events[:14]))
        self.assertIn("port_scan", analyze_ip(events))

    def test_retries_to_one_port_do_not_count_as_distinct_ports(self):
        self.assertNotIn("port_scan", analyze_ip([connection()] * 30))

    def test_host_fanout_threshold(self):
        events = [connection(host=f"192.0.2.{i}") for i in range(1, 21)]
        self.assertNotIn("host_scan", analyze_ip(events[:19]))
        self.assertIn("host_scan", analyze_ip(events))

    def test_upload_threshold(self):
        limit = 100 * 1024 * 1024
        self.assertNotIn("large_upload", analyze_ip([connection(sent=limit - 1)]))
        self.assertIn("large_upload", analyze_ip([connection(sent=limit)]))

    def test_xss(self):
        self.assertIn("xss", analyze_ip([http("/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E")]))

    def test_sql_injection(self):
        self.assertIn("sql_injection", analyze_ip([http("/login", method="POST", request_body="username=admin%27+--+&password=anything")]))

    def test_directory_traversal(self):
        self.assertIn("directory_traversal", analyze_ip([http("/download?file=../secret.txt")]))

    def test_beaconing(self):
        events = [dict(connection(state="SF", port=80), ts=1000+i*60) for i in range(6)]
        self.assertNotIn("beaconing", analyze_ip(events[:4]))
        self.assertIn("beaconing", analyze_ip(events))

    def test_suspicious_http(self):
        self.assertIn("suspicious_http", analyze_ip([http("/fakeurl.htm", method="POST", user_agent="NetSupport Manager/1.3")]))

    def test_brute_force(self):
        events = [http("/login", method="POST", status_code=401) for _ in range(10)]
        self.assertNotIn("brute_force", analyze_ip(events[:9]))
        self.assertIn("brute_force", analyze_ip(events))

    def test_dos(self):
        events = [connection(state="SF", port=80) for _ in range(500)]
        self.assertNotIn("dos", analyze_ip(events[:499]))
        self.assertIn("dos", analyze_ip(events))

    def test_suspicious_dns(self):
        events = [{"id.orig_h": "198.51.100.10", "id.resp_h": "192.0.2.10", "query": f"test{i}.example.invalid", "rcode_name": "NXDOMAIN"} for i in range(50)]
        self.assertNotIn("suspicious_dns", analyze_ip(events[:49]))
        self.assertIn("suspicious_dns", analyze_ip(events))

    def test_normal_traffic(self):
        self.assertEqual({}, analyze_ip([http("/index.html", status_code=200), connection(state="SF")]))

    def test_combined_detections(self):
        events = [http("/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"), http("/login", method="POST", request_body="username=admin%27+--+&password=anything"), http("/download?file=../secret.txt")]
        self.assertTrue({"xss", "sql_injection", "directory_traversal"}.issubset(analyze_ip(events)))
        result = subprocess.run([sys.executable, str(Path(__file__).with_name("main.py"))], input="".join(json.dumps(e)+"\n" for e in events), text=True, capture_output=True, check=True)
        self.assertIn("Risk score: 100/100", result.stdout)
        self.assertIn("Possible XSS", result.stdout)
        self.assertIn("Possible SQL injection", result.stdout)
        self.assertIn("Possible directory traversal", result.stdout)

    def test_end_to_end_normal_traffic(self):
        result = subprocess.run([sys.executable, str(Path(__file__).with_name("main.py"))], input=json.dumps(http("/index.html", status_code=200))+"\n", text=True, capture_output=True, check=True)
        self.assertNotIn("[ALERT]", result.stdout)
        self.assertNotIn("Error:", result.stdout)

    def test_tls_handshake_failure_threshold(self):
        events = [
            {**connection(state="SF"), "tls": {"established": False}}
            for _ in range(10)
        ]
        alert = "tls_handshake_failures:192.0.2.10"

        self.assertNotIn(alert, analyze_ip(events[:9]))
        self.assertIn(alert, analyze_ip(events))

    def test_conn_log(self):
        limit = 1024**3
        event = {
            **connection(host="192.168.1.10", state="SF", sent=1000),
            "ts": 1764547200, # sunday in Edmonton
            "uid": "test-1",
        }
        main_path = Path(__file__).resolve().with_name("main.py")
        with TemporaryDirectory() as directory:
            log_path = Path(directory) / "conn.log"
            for resp_bytes, expect_transfer in ((limit - 1, False), (limit,True)):
                with self.subTest(resp_bytes=resp_bytes):
                    event["resp_bytes"] = resp_bytes
                    log_path.write_text(json.dumps(event) + "\n", encoding="utf-8")
                    result = subprocess.run(
                        [
                            sys.executable,
                            str(main_path),
                            "--conn-log", str(log_path),
                            "--server-ip", event["id.resp_h"],
                            "--business-tz", "America/Edmonton",
                            "--transfer-limit-gib", "1",
                        ],
                        text=True,
                        capture_output=True,
                    )
                    
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("Off-hours connection", result.stdout)
                    if expect_transfer:
                        self.assertIn("Large session transfer (server to client)", result.stdout)
                    else:
                        self.assertNotIn("Large session transfer (server to client)", result.stdout)


def http(uri, method="GET", **fields):
    return {"id.orig_h": "198.51.100.10", "id.resp_h": "192.0.2.10", "method": method, "uri": uri, **fields}

class TLSDetectionTests(unittest.TestCase):

    # Generate simulated encrypted Zeek events
    def sample(self, count=20):

        events = []

        for i in range(count):

            uid = f"C{i}"

            e = dict(
                connection(port=8443, state="SF"),
                uid=uid,
                ts=1000+i,
                orig_pkts=10,
                resp_pkts=10,
                orig_ip_bytes=1500,
                resp_ip_bytes=1500,
                orig_bytes=900,
                resp_bytes=900
            )

            events.extend([
                e,
                dict(
                    uid=uid,
                    version="TLSv13",
                    cipher="TLS_AES_128_GCM_SHA256",
                    established=True
                )
            ])

        return events

    # Test correlation and suspicious HTTPS detection
    def test_tls_join_and_anomaly(self):

        result = analyze_ip(self.sample())

        self.assertIn("https_anomalies", result)
        self.assertNotIn("sql_injection", result)
        self.assertNotIn("xss", result)

    # Test normal encrypted traffic
    def test_normal_tls(self):

        self.assertNotIn(
            "https_anomalies",
            analyze_ip(self.sample(1))
        )

    # Ensure port 443 or 8443 alone is not enough
    def test_port_alone(self):

        self.assertNotIn(
            "https_anomalies",
            analyze_ip(self.sample()[::2])
        )

    # Test missing packet information
    def test_missing_packet_fields(self):

        events = self.sample()

        for e in events:
            e.pop("orig_ip_bytes", None)

        self.assertNotIn(
            "https_anomalies",
            analyze_ip(events)
        )

    # Test outdated TLS versions
    def test_legacy_tls(self):

        self.assertIn(
            "legacy_tls",
            analyze_ip([
                dict(
                    version="TLSv10",
                    cipher="example",
                    established=True
                )
            ])
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
