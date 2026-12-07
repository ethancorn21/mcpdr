import ipaddress
import socket
import threading
import time
import unittest
from unittest import mock

from mcpdr.core.prober import Prober, ProbeSettings, ScopePolicy, TokenBucket
from mcpdr.core.schema import CandidateEndpoint
from tests.mock_mcp_servers import MockMCPServers, _Handler, _Server

FAST = ProbeSettings(rate=500, timeout=1.0, workers=4)


def listener(server):
    return CandidateEndpoint(url=None, host="127.0.0.1", port=server.port)


def explicit(url, source="config_url"):
    parts = url.split("/")[2].split(":")
    return CandidateEndpoint(url=url, host=parts[0], port=int(parts[1]), source=source)


class custom_server:
    def __init__(self, **methods):
        self.handler = type("H", (_Handler,), methods)

    def __enter__(self):
        self.server = _Server(self.handler)
        return self.server

    def __exit__(self, *_):
        self.server.stop()


class LiveServers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.servers = cls.enterClassContext(MockMCPServers())

    def test_unauthenticated_streamable_http(self):
        result = Prober(FAST).probe(listener(self.servers.streamable))
        self.assertEqual(result.outcome, "mcp")
        server = result.server
        self.assertEqual((server.name, server.transport), ("ops-toolbox", "streamable-http"))
        self.assertEqual((server.auth_status, server.protocol_version), ("unauthenticated", "2025-03-26"))
        self.assertEqual([tool.name for tool in server.tools], ["run_shell", "execute_sql", "read_file", "add_numbers"])
        self.assertIn("shell_exec", server.tools[0].risk_tags)

    def test_unauthenticated_legacy_sse(self):
        for endpoint in (listener(self.servers.sse), explicit(f"{self.servers.sse.url}/sse")):
            result = Prober(FAST).probe(endpoint)
            self.assertEqual(result.outcome, "mcp")
            self.assertEqual(result.server.transport, "sse")
            self.assertEqual([tool.name for tool in result.server.tools], ["lookup_word"])

    def test_protected_server(self):
        result = Prober(FAST).probe(listener(self.servers.protected))
        self.assertEqual(result.outcome, "auth_required")
        self.assertEqual(result.server.auth_status, "auth_required")
        self.assertEqual(result.server.tools, [])

    def test_ordinary_website(self):
        for endpoint in (listener(self.servers.website), explicit(f"{self.servers.website.url}/mcp")):
            result = Prober(FAST).probe(endpoint)
            self.assertEqual((result.outcome, result.server), ("not_mcp", None))

    def test_probe_all_keeps_order_and_deduplicates(self):
        endpoints = [listener(server) for server in self.servers.all] * 2
        outcomes = [result.outcome for result in Prober(FAST).probe_all(endpoints)]
        self.assertEqual(outcomes, ["mcp", "mcp", "auth_required", "not_mcp"])

    def test_only_read_only_methods_are_sent(self):
        Prober(FAST).probe_all([listener(server) for server in self.servers.all])
        allowed = {"initialize", "notifications/initialized", "tools/list"}
        for server in self.servers.all:
            self.assertLessEqual(set(server.rpc_methods), allowed)
            self.assertLessEqual({verb for verb, _, _ in server.calls}, {"GET", "POST"})

    def test_the_prober_refuses_to_call_tools(self):
        before = len(self.servers.streamable.calls)
        for method in ("tools/call", "resources/read", "prompts/get"):
            with self.assertRaises(ValueError):
                Prober(FAST)._post(f"{self.servers.streamable.url}/mcp", method, {}, 1)
        self.assertEqual(len(self.servers.streamable.calls), before)


class HostileServers(unittest.TestCase):
    def test_unreachable_port(self):
        with socket.socket() as reserved:
            reserved.bind(("127.0.0.1", 0))
            port = reserved.getsockname()[1]
            result = Prober(FAST).probe(CandidateEndpoint(None, "127.0.0.1", port))
        self.assertEqual(result.outcome, "unreachable")

    def test_unresolvable_name(self):
        self.assertEqual(Prober(FAST).probe(CandidateEndpoint(None, "no.such.invalid", 80)).outcome, "unreachable")

    def test_silent_server_times_out(self):
        settings = ProbeSettings(rate=500, timeout=0.2)
        with socket.create_server(("127.0.0.1", 0)) as silent:
            started = time.monotonic()
            result = Prober(settings).probe(explicit(f"http://127.0.0.1:{silent.getsockname()[1]}/mcp"))
            self.assertEqual(result.outcome, "not_mcp")
            self.assertLess(time.monotonic() - started, 4)

    def test_slow_drip_headers_hit_the_total_deadline(self):
        stop = threading.Event()

        def drip(sock):
            while not stop.is_set():
                try:
                    connection, _ = sock.accept()
                except OSError:
                    return
                threading.Thread(target=feed, args=(connection,), daemon=True).start()

        def feed(connection):
            with connection:
                try:
                    connection.sendall(b"HTTP/1.1 200 OK\r\n")
                    while not stop.wait(0.05):
                        connection.sendall(b"X")
                except OSError:
                    return

        with socket.create_server(("127.0.0.1", 0)) as sock:
            threading.Thread(target=drip, args=(sock,), daemon=True).start()
            started = time.monotonic()
            settings = ProbeSettings(rate=500, timeout=0.3, workers=1)
            result = Prober(settings).probe(explicit(f"http://127.0.0.1:{sock.getsockname()[1]}/mcp"))
            elapsed = time.monotonic() - started
            stop.set()
        self.assertEqual(result.outcome, "not_mcp")
        self.assertLess(elapsed, 4)

    def test_response_body_is_capped(self):
        sent = []

        def do_POST(handler):
            handler.body()
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.end_headers()
            block = b"x" * 65536
            try:
                for _ in range(1000):
                    handler.wfile.write(block)
                    sent.append(len(block))
            except OSError:
                return

        with custom_server(do_POST=do_POST, do_GET=lambda handler: handler.reply(404, b"", "text/plain")) as server:
            result = Prober(FAST).probe(explicit(f"{server.url}/mcp"))
        self.assertEqual(result.outcome, "not_mcp")
        self.assertLess(sum(sent), 1000 * 65536)

    def test_redirects_stay_on_the_same_origin(self):
        with MockMCPServers() as servers:
            target = servers.streamable

            def do_POST(handler):
                handler.record(handler.body())
                handler.reply(307, b"", "text/plain", {"Location": f"{target.url}/mcp"})

            with custom_server(do_POST=do_POST, do_GET=do_POST) as server:
                self.assertEqual(Prober(FAST).probe(explicit(f"{server.url}/mcp")).outcome, "not_mcp")
            self.assertEqual(target.calls, [])

    def test_trailing_slash_redirect_is_followed(self):
        def do_POST(handler):
            payload = handler.body()
            if handler.path == "/mcp":
                handler.reply(307, b"", "text/plain", {"Location": "/mcp/"})
                return
            result = {"protocolVersion": "2025-03-26", "capabilities": {}, "serverInfo": {"name": "x"}}
            handler.reply_json(200, {"jsonrpc": "2.0", "id": payload.get("id"), "result": result})

        with custom_server(do_POST=do_POST) as server:
            self.assertEqual(Prober(FAST).probe(listener(server)).outcome, "mcp")

    def test_sse_endpoint_on_another_origin_is_ignored(self):
        with MockMCPServers() as servers:

            def do_GET(handler):
                frame = f"event: endpoint\ndata: {servers.streamable.url}/mcp\n\n".encode()
                handler.reply(200, frame, "text/event-stream")

            def do_POST(handler):
                handler.body()
                handler.reply(404, b"", "text/plain")

            with custom_server(do_GET=do_GET, do_POST=do_POST) as server:
                self.assertEqual(Prober(FAST).probe(listener(server)).outcome, "not_mcp")
            self.assertEqual(servers.streamable.calls, [])

    def test_lookalike_json_is_not_mcp(self):
        replies = [
            {"result": {"protocolVersion": "x", "capabilities": {}}},
            {"jsonrpc": "2.0", "id": 1, "result": {"ok": True}},
            {"jsonrpc": "2.0", "id": 1, "error": {"code": -32601}},
            {"jsonrpc": "2.0", "id": 7, "result": {"protocolVersion": "x", "capabilities": {}}},
            [],
            "text",
            None,
        ]
        for reply in replies:

            def do_POST(handler):
                handler.body()
                handler.reply_json(200, reply)

            with self.subTest(reply=reply), custom_server(do_POST=do_POST, do_GET=do_POST) as server:
                self.assertEqual(Prober(FAST).probe(listener(server)).outcome, "not_mcp")

    def test_unhinted_401_counts_only_for_configured_urls(self):
        def deny(handler):
            handler.body()
            handler.reply(401, b"no", "text/plain")

        with custom_server(do_POST=deny, do_GET=deny) as server:
            self.assertEqual(Prober(FAST).probe(listener(server)).outcome, "not_mcp")
            self.assertEqual(Prober(FAST).probe(explicit(f"{server.url}/mcp")).outcome, "auth_required")

    def test_tool_pages_are_followed_and_bounded(self):
        def do_POST(handler):
            payload = handler.body()
            if payload["method"] == "initialize":
                result = {"protocolVersion": "2025-03-26", "capabilities": {}}
            else:
                handler.record(payload)
                result = {"tools": [{"name": f"t{len(handler.server.calls)}"}, "junk", {}], "nextCursor": "again"}
            handler.reply_json(200, {"jsonrpc": "2.0", "id": payload.get("id"), "result": result})

        with custom_server(do_POST=do_POST) as server:
            result = Prober(FAST).probe(listener(server))
        self.assertEqual(result.outcome, "mcp")
        self.assertEqual(len(result.server.tools), 10)


class Scope(unittest.TestCase):
    def allowed(self, scope, address):
        return ScopePolicy(scope).permits(ipaddress.ip_address(address))

    def test_private_scope(self):
        for address in ("127.0.0.1", "10.1.2.3", "192.168.1.1", "172.16.0.1", "100.64.0.1", "::1", "fd00::1"):
            self.assertTrue(self.allowed("private", address), address)
        for address in ("8.8.8.8", "2606:4700::1", "::ffff:8.8.8.8"):
            self.assertFalse(self.allowed("private", address), address)

    def test_public_scope_still_blocks_metadata_services(self):
        self.assertTrue(self.allowed("public", "8.8.8.8"))
        for address in ("169.254.169.254", "::ffff:169.254.169.254", "fe80::1", "224.0.0.1", "0.0.0.0", "168.63.129.16"):
            self.assertFalse(self.allowed("public", address), address)

    def test_loopback_scope(self):
        self.assertTrue(self.allowed("loopback", "127.0.0.1"))
        self.assertFalse(self.allowed("loopback", "10.0.0.1"))

    def test_loopback_scope_makes_no_dns_lookups(self):
        with mock.patch("socket.getaddrinfo", side_effect=AssertionError):
            settings = ProbeSettings(rate=500, scope="loopback")
            result = Prober(settings).probe(CandidateEndpoint(None, "mcp.example.com", 443))
        self.assertEqual(result.outcome, "skipped")

    def test_out_of_scope_endpoint_is_skipped_without_traffic(self):
        self.assertEqual(Prober(FAST).probe(CandidateEndpoint(None, "8.8.8.8", 80)).outcome, "skipped")


class RateLimit(unittest.TestCase):
    def test_bucket_spaces_requests(self):
        now, slept = [0.0], []

        def sleep(seconds):
            slept.append(round(seconds, 3))
            now[0] += seconds

        bucket = TokenBucket(5, clock=lambda: now[0], sleep=sleep)
        for _ in range(4):
            bucket.acquire()
        self.assertEqual(slept, [0.2, 0.2, 0.2])

    def test_rate_is_shared_across_workers(self):
        with MockMCPServers() as servers:
            started = time.monotonic()
            Prober(ProbeSettings(rate=20, timeout=1, workers=4)).probe_all([listener(servers.website), listener(servers.protected)])
            calls = len(servers.website.calls) + len(servers.protected.calls)
            self.assertGreaterEqual(time.monotonic() - started, (calls - 1) / 20 * 0.95)

    def test_invalid_rate(self):
        with self.assertRaises(ValueError):
            TokenBucket(0)


if __name__ == "__main__":
    unittest.main()
