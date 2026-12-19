"""Regression tests for the CLI and live loopback sockets."""

import csv
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest

BINARY = Path(__file__).resolve().parents[1] / "net-admin"
HEADER = "sl local_address rem_address st tx_queue rx_queue\n"
ROW = "0: 0100007F:0050 0100007F:C350 01 00000002:00000010 00:0 0 1000 0 42\n"


def invoke(*args, check=True):
    return subprocess.run([BINARY, *args], capture_output=True, text=True,
                          timeout=12, check=check)


class FixtureTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        net = self.root / "net"
        net.mkdir()
        for protocol in ("tcp", "tcp6", "udp", "udp6"):
            (net / protocol).write_text(HEADER)
        self.table = net / "tcp"
        self.table.write_text(HEADER + ROW)

    def cli(self, *args, check=True):
        return invoke("--proc-root", self.root, *args, check=check)

    def snapshot(self, *args):
        return json.loads(self.cli("--format", "json", *args).stdout)

    def test_same_endpoint(self):
        self.assertEqual(self.snapshot("--min-port", "1000", "--max-port", "2000")["count"], 0)
        self.assertEqual(self.snapshot("--min-port", "80", "--max-port", "80")["count"], 1)

    def test_empty_and_malformed(self):
        for text in ("", "garbage\n", HEADER + "invalid\n", HEADER + ROW.replace("02:", "zz:")):
            self.table.write_text(text)
            self.assertFalse(self.snapshot()["complete"])
            self.assertNotEqual(self.cli("--strict", check=False).returncode, 0)
        self.table.write_text(HEADER)
        self.assertTrue(self.snapshot()["complete"])

    def test_shared_socket(self):
        for pid, name in [(12, "first"), (14, "second")]:
            proc = self.root / str(pid)
            (proc / "fd").mkdir(parents=True)
            (proc / "comm").write_text(name + "\n")
            (proc / "cmdline").write_bytes(b"worker\x00--option\x00")
            for fd in ["3", "7"]:
                (proc / "fd" / fd).symlink_to("socket:[42]")
        row = self.snapshot("--process-name", "second")["connections"][0]
        self.assertEqual(row["pids"], [12, 14])
        self.assertEqual([o["name"] for o in row["owners"]], ["first", "second"])
        self.assertEqual(row["command"], "")
        self.assertEqual(self.snapshot("--pid", "12", "--process-name", "second")["count"], 0)
        self.assertIn("--option", self.snapshot("--command")["connections"][0]["command"])

    def test_cidr(self):
        self.assertEqual(self.snapshot("--cidr", "127.0.0.0/31")["count"], 1)
        self.assertEqual(self.snapshot("--cidr", "127.0.0.2/31")["count"], 0)
        self.assertEqual(self.snapshot("--cidr", "::/0")["count"], 0)
        self.assertNotEqual(self.cli("--cidr", "10.0.0.0/33", check=False).returncode, 0)

    def test_stream(self):
        data = self.cli("--watch", "1", "--count", "2", "--format", "csv").stdout
        rows = list(csv.DictReader(io.StringIO(data)))
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1]["observations"], "2")
        self.assertGreaterEqual(int(rows[1]["age_seconds"]), 1)

    def test_jsonl(self):
        data = json.loads(self.cli("--format", "jsonl").stdout)
        self.assertTrue(data["complete"])
        self.assertEqual(data["connection"]["rx_queue"], 16)

    def test_metrics_and_threshold(self):
        data = self.cli("--format", "prometheus", "--queue-threshold", "16").stdout
        self.assertIn("net_admin_high_queue_sockets 1\n", data)
        self.assertIn('net_admin_sockets{protocol="tcp",state="ESTABLISHED"} 1', data)
        self.assertIn("HIGH", self.cli("--queue-threshold", "16").stdout)

    def test_export_errors(self):
        target = self.root / "snapshot.json"
        self.cli("--output", target, "--format", "json")
        self.assertEqual(json.loads(target.read_text())["count"], 1)
        self.table.write_text("")
        self.assertNotEqual(self.cli("--output", target, "--strict", check=False).returncode, 0)
        self.assertEqual(json.loads(target.read_text())["count"], 1)
        if Path("/dev/full").exists():
            self.assertNotEqual(self.cli("--output", "/dev/full", check=False).returncode, 0)

    def test_changes(self):
        args = [BINARY, "--proc-root", self.root, "--changes", "--watch", "1",
                "--count", "2", "--format", "jsonl"]
        with subprocess.Popen(args, stdout=subprocess.PIPE, text=True) as process:
            self.assertEqual(json.loads(process.stdout.readline())["connection"]["inode"], 42)
            self.table.write_text(HEADER + ROW.replace(" 42\n", " 45\n"))
            rest, _ = process.communicate(timeout=5)
            events = {json.loads(line)["connection"]["event"] for line in rest.splitlines()}
            self.assertEqual(events, {"removed", "created"})


class LoopbackTests(unittest.TestCase):
    def check_family(self, family, address, prefix):
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            with socket.socket(family, kind) as sock:
                sock.bind((address, 0))
                if kind == socket.SOCK_STREAM:
                    sock.listen()
                port = str(sock.getsockname()[1])
                for backend in ("proc", "auto"):
                    data = invoke("--backend", backend, "--port", port, "--pid", str(os.getpid()),
                                  "--cidr", prefix, "--format", "json")
                    rows = json.loads(data.stdout)["connections"]
                    self.assertTrue(any(r["local_address"] == address and
                                        r["local_port"] == int(port) for r in rows))

    def test_ipv4(self):
        self.check_family(socket.AF_INET, "127.0.0.1", "127.0.0.0/8")

    def test_ipv6(self):
        try:
            with socket.socket(socket.AF_INET6) as sock:
                sock.bind(("::1", 0))
        except OSError:
            self.skipTest("IPv6 loopback unavailable")
        self.check_family(socket.AF_INET6, "::1", "::1/128")


if __name__ == "__main__":
    unittest.main()
