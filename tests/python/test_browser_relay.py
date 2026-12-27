"""The browser relay: a browser with no way to the ticket, served over a
loopback port (`--browser-listen`).

Tested at these seams:

  - the tunnel, one request at a time over a socketpair with the host faked, so
    every rule is checked without a network: which requests get a ticket, what
    reaches the host and what comes back, how the answer is framed, and what a
    host that drops its connection or its body does to the tunnel;
  - the CONNECT that opens a tunnel: realm hosts only, nothing else on the
    port, a host with a certificate nobody here trusts passed through unread,
    and a browser without the relay's client certificate turned away;
  - two joined connections, which is what a websocket and a passed-through
    tunnel become;
  - the relay's own certificates, made with the real openssl command: what is
    kept, who can read it, and that the authority signs for the realm alone;
  - the listener as a process, with real TLS on both sides and certificates made
    for the run, so the handshake a browser will meet is the one tested.

Hermetic like the rest of the suite: fake gssapi, no KDC, no realm host.
"""
import base64
import hashlib
import http.client
import http.server
import importlib.util
import json
import os
import pathlib
import re
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BRIDGE = ROOT / "client" / "bridge" / "mcp-krb-bridge.py"
sys.path.insert(0, str(HERE))
import fake_gssapi  # noqa: E402

REALM = ".example.internal"
HOST = "app.example.internal"
# The longest name DNS allows: 253 characters.
LONGEST = ".".join(("a" * 63, "b" * 63, "c" * 63, "d" * 61))


def load_bridge():
    os.environ.pop("MCP_KRB_NOAUTH", None)       # the real (fake-gssapi) auth path
    fake_gssapi.reset()
    sys.modules["gssapi"] = fake_gssapi
    spec = importlib.util.spec_from_file_location("mcp_krb_bridge_for_browser", str(BRIDGE))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def ticket_for(header):
    """The service a Negotiate header was made for, as the fake gssapi names it."""
    scheme, _, token = header.partition(" ")
    assert scheme == "Negotiate", header
    return base64.b64decode(token).decode().split(":")[1]


def tcp_pair():
    """Two connected TCP sockets on loopback: what a real connection to a host
    is, which a Unix socketpair is not."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    near = socket.socket()
    near.connect(listener.getsockname())
    far, _ = listener.accept()
    listener.close()
    for s in (near, far):
        s.settimeout(10)
    return near, far


def read_exactly(sock, n):
    got = b""
    while len(got) < n:
        chunk = sock.recv(n - len(got))
        if not chunk:
            break
        got += chunk
    return got


def read_head(sock):
    """One answer's head, read byte by byte so nothing behind it is taken."""
    got = b""
    while not got.endswith(b"\r\n\r\n"):
        chunk = sock.recv(1)
        if not chunk:
            break
        got += chunk
    return got


def untrusted(message):
    error = ssl.SSLCertVerificationError(1, "certificate verify failed: " + message)
    error.verify_message = message
    return error


# --- the host, faked ----------------------------------------------------------

class FakePeek:
    """The read buffer of an answer: what the host sent right behind its head."""

    def __init__(self, ahead):
        self.ahead = ahead

    def peek(self):
        return self.ahead


class FakeResponse:
    """An answer whose body arrives in pieces, one per read1 call, as a stream
    from a real host does. It has no read(): a relay that waited for a full
    buffer would fail here instead of stalling a live stream in production. For
    a 101 the pieces are what the host sent right behind it."""

    def __init__(self, status, reason, headers, *pieces):
        self.status, self.reason = status, reason
        self._headers, self._pieces = list(headers), list(pieces)
        self.fp = FakePeek(b"".join(pieces))

    def getheaders(self):
        return list(self._headers)

    def read1(self, _n=-1):
        return self._pieces.pop(0) if self._pieces else b""

    def close(self):
        pass


class FakeSock:
    """What a tunnel touches of an open connection to its host."""

    def __init__(self):
        self.timeout = None

    def settimeout(self, seconds):
        self.timeout = seconds


class FakeHost:
    """Stands in for http.client.HTTPSConnection. Unlike the git relay's, one of
    these lives as long as its tunnel, so it records every request it was sent
    and how often it had been closed by then. Like the real one, `sock` tells
    whether it is connected."""
    made = []
    replies = []        # one per request; the last one answers every later request
    failures = []       # one per request, in order: an exception to raise, or None
    refusals = []       # one per connect, in order: an exception to raise, or None
    sockets = []        # real sockets to hand out as `sock`, where a test needs one

    def __init__(self, host, port, context=None, timeout=None):
        self.host, self.port, self.context, self.timeout = host, port, context, timeout
        self.requests, self.closes, self.connects, self.sock = [], 0, 0, None
        FakeHost.made.append(self)

    def connect(self):
        refusal = FakeHost.refusals.pop(0) if FakeHost.refusals else None
        if refusal:
            raise refusal
        self.connects += 1
        self.sock = FakeHost.sockets.pop(0) if FakeHost.sockets else FakeSock()

    def request(self, method, path, body=None, headers=None):
        assert self.sock is not None, "a request on a connection that was never opened"
        failure = FakeHost.failures.pop(0) if FakeHost.failures else None
        if failure:
            raise failure
        self.requests.append({"method": method, "path": path,
                              "body": None if body is None else b"".join(body),
                              "headers": dict(headers or {}), "closes": self.closes})

    def getresponse(self):
        reply = FakeHost.replies.pop(0) if len(FakeHost.replies) > 1 else FakeHost.replies[0]
        return FakeResponse(*reply)

    def close(self):
        self.closes += 1
        self.sock = None


OK = (200, "OK", [("Content-Type", "text/plain"), ("Content-Length", "2")], b"ok")
ASKS = (401, "Unauthorized", [("WWW-Authenticate", "Negotiate"), ("Content-Length", "4")], b"nope")
GONE = http.client.RemoteDisconnected("Remote end closed connection without response")


class Hermetic(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.mod = load_bridge()

    def setUp(self):
        real = self.mod.http.client.HTTPSConnection
        self.mod.http.client.HTTPSConnection = FakeHost
        self.addCleanup(setattr, self.mod.http.client, "HTTPSConnection", real)
        real_log = self.mod.log
        self.mod.log = lambda *a: self.logged.append(" ".join(str(x) for x in a))
        self.addCleanup(setattr, self.mod, "log", real_log)
        self.fresh()

    def fresh(self):
        """Forget what earlier requests left behind. Subtests start from here."""
        fake_gssapi.reset()
        FakeHost.made, FakeHost.replies, FakeHost.failures = [], [OK], []
        FakeHost.refusals, FakeHost.sockets = [], []
        self.logged = []

    def exchange(self, raw, serve):
        """Feed raw bytes to `serve(server_socket)` as a browser would; return
        (everything it wrote, the exception that ended it or None)."""
        client, server = socket.socketpair()
        client.sendall(raw)
        client.shutdown(socket.SHUT_WR)
        errors = []

        def run():
            try:
                serve(server)
            except BaseException as exc:             # SystemExit included
                errors.append(exc)
            finally:
                server.close()

        t = threading.Thread(target=run)
        t.start()
        out = b""
        while True:
            try:
                chunk = client.recv(65536)
            except ConnectionResetError:    # closed with bytes of ours still unread
                break
            if not chunk:
                break
            out += chunk
        t.join(5)
        client.close()
        return out, (errors[0] if errors else None)

    def get(self, *extra, method="GET", path="/dash/index.html?tab=2"):
        lines = ["%s %s HTTP/1.1" % (method, path), "Host: " + HOST,
                 "User-Agent: Edge", "Cookie: sid=abc", "Accept-Encoding: gzip, br"]
        return ("\r\n".join(lines + list(extra)) + "\r\n\r\n").encode("latin-1")

    def post(self, *extra, body=b"hello world", path="/api/save"):
        head = ["POST %s HTTP/1.1" % path, "Host: " + HOST, "Content-Type: application/json",
                "Content-Length: %d" % len(body)] + list(extra)
        return ("\r\n".join(head) + "\r\n\r\n").encode("latin-1") + body


class TheTunnel(Hermetic):
    """`_BrowserTunnel`, everything after the handshake."""

    def tunnel(self, raw, port=443, fail=False, verbose=True):
        def serve(server):
            t = self.mod._BrowserTunnel(server, HOST, port, None, realm=REALM, verbose=verbose)
            while t.serve_one():
                pass
        out, error = self.exchange(raw, serve)
        if not fail:
            self.assertIsNone(error)
        return out, error

    # -- what reaches the host --------------------------------------------------

    def test_a_request_reaches_the_host_as_the_browser_wrote_it_with_a_ticket(self):
        out, _ = self.tunnel(self.get("Proxy-Connection: keep-alive", "Sec-Fetch-Site: none"))
        self.assertEqual(1, len(FakeHost.made))
        up = FakeHost.made[0]
        self.assertEqual((HOST, 443), (up.host, up.port))
        req = up.requests[0]
        self.assertEqual(("GET", "/dash/index.html?tab=2"), (req["method"], req["path"]))
        h = req["headers"]
        self.assertEqual("HTTP@" + HOST, ticket_for(h["Authorization"]),
                         "the ticket is for the tunnel's own host")
        self.assertEqual(HOST, h["Host"], "the default port is not spelled out")
        self.assertEqual(("Edge", "sid=abc", "gzip, br", "none"),
                         (h["User-Agent"], h["Cookie"], h["Accept-Encoding"], h["Sec-Fetch-Site"]))
        self.assertNotIn("Proxy-Connection", h)
        self.assertNotIn("Content-Length", h, "a request without a body gains no length")
        self.assertIsNone(req["body"])
        self.assertTrue(out.startswith(b"HTTP/1.1 200 OK\r\n"), out)
        self.assertTrue(out.endswith(b"Content-Length: 2\r\nConnection: keep-alive\r\n\r\nok"), out)
        self.assertEqual(["browser: GET %s/dash/index.html -> 200" % HOST], self.logged,
                         "one line per request, without the query string")

    def test_a_request_that_went_well_leaves_no_line_unless_that_was_switched_on(self):
        # Which pages a person opens is theirs. The log is for what went wrong.
        out, _ = self.tunnel(self.get() + self.post(), verbose=False)
        self.assertEqual(2, out.count(b"HTTP/1.1 200 OK\r\n"), out)
        self.assertEqual([], self.logged)

    # -- what the relay answers itself -------------------------------------------

    def test_asked_whether_it_serves_this_browser_the_relay_answers_itself(self):
        # OPTIONS * asks the server at this end of the tunnel, and that is the
        # relay. The kit's installer sends it once the browser's certificate is
        # in place. No browser does.
        out, _ = self.tunnel(b"OPTIONS * HTTP/1.1\r\nHost: " + HOST.encode() + b"\r\n\r\n"
                             + self.get())
        self.assertTrue(out.startswith(b"HTTP/1.1 200 OK\r\n"), out)
        self.assertIn(b"\r\nServer: mcp-krb-bridge\r\n", out)
        self.assertEqual(1, out.count(b"HTTP/1.1 "), "and the tunnel ends there")
        self.assertEqual([], FakeHost.made[0].requests, "nothing of it reached the host")
        self.assertEqual([], fake_gssapi.contexts, "and no ticket was made for it")
        self.assertEqual([], self.logged)

    def test_only_the_whole_server_form_is_answered_here(self):
        # A page's own OPTIONS (a preflight) names a path and belongs to the host.
        out, _ = self.tunnel(self.get("Sec-Fetch-Site: same-origin", method="OPTIONS",
                                      path="/api/save"))
        self.assertEqual(["/api/save"], [r["path"] for r in FakeHost.made[0].requests])
        self.assertNotIn(b"mcp-krb-bridge", out)

    def test_an_answer_made_here_says_so_and_a_hosts_own_answer_does_not(self):
        # The installer tells the relay's refusal from a host's by this line.
        FakeHost.replies = [(403, "Forbidden", [("Server", "nginx"), ("Content-Length", "2")],
                             b"no")]
        out, _ = self.tunnel(self.get())
        self.assertTrue(out.startswith(b"HTTP/1.1 403 "), out)
        self.assertIn(b"\r\nServer: nginx\r\n", out)
        self.assertNotIn(b"mcp-krb-bridge", out)

        self.fresh()
        out, _ = self.tunnel(b"GET http://elsewhere.example/ HTTP/1.1\r\nHost: elsewhere\r\n\r\n")
        self.assertTrue(out.startswith(b"HTTP/1.1 400 "), out)
        self.assertIn(b"\r\nServer: mcp-krb-bridge\r\n", out)

    def test_another_port_is_kept_and_named_in_host(self):
        self.tunnel(self.get(), port=8443)
        up = FakeHost.made[0]
        self.assertEqual(8443, up.port)
        self.assertEqual(HOST + ":8443", up.requests[0]["headers"]["Host"])

    def test_a_host_header_that_names_another_host_changes_nothing(self):
        # Where a request goes was settled by the CONNECT. Nothing inside the
        # tunnel can point it elsewhere, and the ticket stays the tunnel's.
        self.tunnel(b"GET / HTTP/1.1\r\nHost: other.example.internal\r\n\r\n")
        req = FakeHost.made[0].requests[0]
        self.assertEqual(HOST, FakeHost.made[0].host)
        self.assertEqual(HOST, req["headers"]["Host"])
        self.assertEqual("HTTP@" + HOST, ticket_for(req["headers"]["Authorization"]))

    def test_a_request_that_is_not_a_path_is_refused(self):
        out, _ = self.tunnel(b"GET https://elsewhere.example.com/ HTTP/1.1\r\nHost: x\r\n\r\n")
        self.assertTrue(out.startswith(b"HTTP/1.1 400 "), out)
        self.assertEqual([], FakeHost.made[0].requests)

    def test_one_connection_to_the_host_serves_the_whole_tunnel(self):
        out, _ = self.tunnel(self.get() + self.get(path="/app.js"))
        self.assertEqual(2, out.count(b"HTTP/1.1 200 OK\r\n"), out)
        self.assertEqual(1, len(FakeHost.made), "the connection to the host is kept")
        self.assertEqual(1, FakeHost.made[0].connects)
        first, second = FakeHost.made[0].requests
        self.assertEqual(0, second["closes"], "and not opened again between requests")
        self.assertNotEqual(first["headers"]["Authorization"], second["headers"]["Authorization"],
                            "every request carries a header of its own: a host refuses a "
                            "second use as a replay")

    def test_the_host_has_seconds_to_be_reached_and_minutes_to_answer(self):
        self.tunnel(self.get())
        up = FakeHost.made[0]
        self.assertEqual(self.mod._CONNECT_WAIT, up.timeout)
        self.assertLess(up.timeout, 60)

    def test_connection_close_ends_the_tunnel(self):
        out, _ = self.tunnel(self.get("Connection: close") + self.get())
        self.assertEqual(1, out.count(b"HTTP/1.1 200 OK\r\n"), out)

    def test_a_body_with_a_length_reaches_the_host_on_a_new_connection(self):
        self.tunnel(self.get() + self.post())
        req = FakeHost.made[0].requests[1]
        self.assertEqual(b"hello world", req["body"])
        self.assertEqual("11", req["headers"]["Content-Length"])
        self.assertEqual(1, req["closes"],
                         "a body cannot be sent twice, so it never rides a connection the "
                         "host may have closed")

    def test_a_chunked_body_reaches_the_host_intact(self):
        self.tunnel(b"PROPFIND /dav/f HTTP/1.1\r\nHost: " + HOST.encode() + b"\r\n"
                    b"Transfer-Encoding: chunked\r\nContent-Length: 999\r\n\r\n"
                    b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
        req = FakeHost.made[0].requests[0]
        self.assertEqual(("PROPFIND", b"hello world"), (req["method"], req["body"]),
                         "a body travels with any method that declares one")
        self.assertNotIn("Content-Length", req["headers"],
                         "a length beside a chunked body is not passed on")
        self.assertNotIn("Transfer-Encoding", req["headers"])

    def test_a_post_without_a_body_says_so(self):
        self.tunnel(self.post(body=b""))
        req = FakeHost.made[0].requests[0]
        self.assertIsNone(req["body"])
        self.assertEqual("0", req["headers"]["Content-Length"])

    def test_a_body_framed_in_a_way_that_cannot_be_carried_ends_the_tunnel(self):
        # Read one way here and another by the host, such a body would let one
        # request hide inside another.
        head = b"POST /api/save HTTP/1.1\r\nHost: " + HOST.encode() + b"\r\n"
        cases = {
            "a coding besides chunked": b"Transfer-Encoding: gzip, chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            "a length with a sign": b"Content-Length: -5\r\n\r\nhello",
            "two lengths in one": b"Content-Length: 5, 5\r\n\r\nhello",
            "a chunk size with a sign": b"Transfer-Encoding: chunked\r\n\r\n-5\r\nhello\r\n0\r\n\r\n",
            "a chunk size that is no number": b"Transfer-Encoding: chunked\r\n\r\nzz\r\nhello\r\n0\r\n\r\n",
        }
        for what, rest in cases.items():
            with self.subTest(what):
                self.fresh()
                out, error = self.tunnel(head + rest, fail=True)
                self.assertIsInstance(error, ValueError)
                self.assertNotIn(b"HTTP/1.1 200", out)
                self.assertEqual([], [r for up in FakeHost.made for r in up.requests])

    # -- who gets a ticket ------------------------------------------------------

    def test_the_pages_own_authorization_travels_and_no_ticket_is_added(self):
        self.tunnel(self.get("Authorization: Bearer page-token", "Sec-Fetch-Site: same-origin"))
        self.assertEqual("Bearer page-token",
                         FakeHost.made[0].requests[0]["headers"]["Authorization"])
        self.assertEqual([], fake_gssapi.contexts, "no ticket was even made")
        self.assertIn("own Authorization", self.logged[-1])

    def test_a_request_another_site_caused_gets_no_ticket(self):
        cases = {
            "a script's fetch": ("GET", "cors", "empty"),
            "an image": ("GET", "no-cors", "image"),
            "a form posted here": ("POST", "navigate", "document"),
            "a frame": ("GET", "navigate", "iframe"),
            "a preflight": ("OPTIONS", "cors", "empty"),
            "a websocket": ("GET", "websocket", "websocket"),
        }
        for what, (method, mode, dest) in cases.items():
            with self.subTest(what):
                self.fresh()
                self.tunnel(self.get("Sec-Fetch-Site: cross-site", "Sec-Fetch-Mode: " + mode,
                                     "Sec-Fetch-Dest: " + dest, method=method))
                req = FakeHost.made[0].requests[0]
                self.assertNotIn("Authorization", req["headers"])
                self.assertEqual([], fake_gssapi.contexts)
                self.assertEqual("sid=abc", req["headers"]["Cookie"],
                                 "the request itself still goes: cookies are the browser's "
                                 "to decide")
                self.assertIn("another site asked", self.logged[-1])

    def test_a_link_followed_from_another_site_gets_a_ticket(self):
        self.tunnel(self.get("Sec-Fetch-Site: cross-site", "Sec-Fetch-Mode: navigate",
                             "Sec-Fetch-Dest: document", "Sec-Fetch-User: ?1"))
        self.assertIn("Authorization", FakeHost.made[0].requests[0]["headers"])

    def test_requests_from_the_site_itself_and_from_the_user_get_a_ticket(self):
        for site in ("same-origin", "none"):
            for request in (self.get, self.post):
                with self.subTest(site=site, request=request.__name__):
                    self.fresh()
                    self.tunnel(request("Sec-Fetch-Site: " + site, "Sec-Fetch-Mode: cors"))
                    self.assertIn("Authorization", FakeHost.made[0].requests[0]["headers"])

    def test_a_sibling_site_reads_with_a_ticket_and_changes_things_only_from_the_realm(self):
        # same-site reaches as far as the registrable domain, which can be wider
        # than the realm: corp.example.com has the sibling www.example.com.
        self.tunnel(self.get("Sec-Fetch-Site: same-site", "Sec-Fetch-Mode: no-cors"))
        self.assertIn("Authorization", FakeHost.made[0].requests[0]["headers"])
        cases = {
            "https://login.example.internal": True,
            "https://login.example.internal:8443": True,
            "https://www.example.com": False,
            "https://example.internal.evil.com": False,
            "http://login.example.internal": False,      # a page that came in cleartext
            "null": False,
            None: False,
        }
        for origin, ticket in cases.items():
            with self.subTest(origin=origin):
                self.fresh()
                extra = ["Sec-Fetch-Site: same-site"] + (["Origin: " + origin] if origin else [])
                self.tunnel(self.post(*extra))
                headers = FakeHost.made[0].requests[0]["headers"]
                self.assertEqual(ticket, "Authorization" in headers)
                if not ticket:
                    self.assertIn("a page outside the realm asked", self.logged[-1])

    def test_a_client_that_does_not_say_where_it_came_from_reads_and_changes_nothing(self):
        for method, ticket in (("GET", True), ("HEAD", True), ("POST", False), ("PUT", False),
                               ("DELETE", False), ("PATCH", False)):
            with self.subTest(method):
                self.fresh()
                self.tunnel(self.get(method=method))
                self.assertEqual(ticket,
                                 "Authorization" in FakeHost.made[0].requests[0]["headers"])

    def test_a_label_this_relay_does_not_know_gets_no_ticket(self):
        self.tunnel(self.get("Sec-Fetch-Site: same-party"))
        self.assertNotIn("Authorization", FakeHost.made[0].requests[0]["headers"])

    # -- what comes back --------------------------------------------------------

    def test_a_redirect_is_passed_on_and_nothing_follows_it(self):
        FakeHost.replies = [(302, "Found", [("Location", "https://elsewhere.example.com/x"),
                                           ("Content-Length", "0")])]
        out, _ = self.tunnel(self.get())
        self.assertTrue(out.startswith(b"HTTP/1.1 302 Found\r\n"), out)
        self.assertIn(b"Location: https://elsewhere.example.com/x\r\n", out)
        self.assertEqual(1, len(FakeHost.made))
        self.assertEqual(1, len(FakeHost.made[0].requests), "following it is the browser's job")

    def test_of_the_challenges_only_negotiate_is_kept_from_the_browser(self):
        FakeHost.replies = [(401, "Unauthorized",
                             [("WWW-Authenticate", "Negotiate"),
                              ("WWW-Authenticate", 'Basic realm="files"'),
                              ("Content-Length", "4")], b"nope")]
        out, _ = self.tunnel(self.get())
        self.assertTrue(out.startswith(b"HTTP/1.1 401 Unauthorized\r\n"), out)
        self.assertNotIn(b"Negotiate", out)
        self.assertIn(b'WWW-Authenticate: Basic realm="files"\r\n', out)
        self.assertTrue(out.endswith(b"\r\n\r\nnope"), out)

    def test_cookies_set_by_the_host_all_arrive(self):
        FakeHost.replies = [(200, "OK", [("Set-Cookie", "a=1; Secure"), ("Set-Cookie", "b=2"),
                                        ("Content-Length", "0")])]
        out, _ = self.tunnel(self.get())
        self.assertIn(b"Set-Cookie: a=1; Secure\r\nSet-Cookie: b=2\r\n", out)

    def test_a_header_the_host_folded_reaches_the_browser_as_one_line(self):
        FakeHost.replies = [(200, "OK", [("X-Note", "first\r\n Set-Cookie: stolen=1"),
                                        ("Content-Length", "0")])]
        out, _ = self.tunnel(self.get())
        self.assertIn(b"X-Note: first  Set-Cookie: stolen=1\r\n", out)
        self.assertNotIn(b"\r\n Set-Cookie", out)
        self.assertNotIn(b"\r\nSet-Cookie", out)

    def test_a_stream_reaches_the_browser_piece_by_piece(self):
        FakeHost.replies = [(200, "OK", [("Content-Type", "text/event-stream")],
                             b"data: one\n\n", b"data: two\n\n")]
        out, _ = self.tunnel(self.get())
        self.assertIn(b"Transfer-Encoding: chunked\r\n", out)
        self.assertTrue(out.endswith(b"\r\n\r\nb\r\ndata: one\n\n\r\nb\r\ndata: two\n\n\r\n0\r\n\r\n"), out)

    def test_an_answer_without_a_body_is_given_none_and_the_tunnel_stays_aligned(self):
        FakeHost.replies = [(304, "Not Modified", [("ETag", '"v1"')]), OK]
        out, _ = self.tunnel(self.get("If-None-Match: \"v1\"") + self.get(path="/next"))
        self.assertEqual(b'HTTP/1.1 304 Not Modified\r\nETag: "v1"\r\nConnection: keep-alive\r\n\r\n'
                         b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n"
                         b"Connection: keep-alive\r\n\r\nok", out)

    def test_a_head_keeps_the_length_it_describes_and_has_no_body(self):
        FakeHost.replies = [(200, "OK", [("Content-Length", "5120")])]
        out, _ = self.tunnel(self.get(method="HEAD") + self.get(method="HEAD"))
        self.assertEqual(2 * (b"HTTP/1.1 200 OK\r\nContent-Length: 5120\r\n"
                              b"Connection: keep-alive\r\n\r\n"), out)

    # -- no ticket --------------------------------------------------------------

    def no_ticket(self):
        def expired(_host):
            # The real library words it over two spaces and can end it in a NUL.
            raise fake_gssapi.GSSError("Unspecified GSS failure.  Ticket expired\x00")
        real = self.mod.negotiate_header
        self.mod.negotiate_header = expired
        self.addCleanup(setattr, self.mod, "negotiate_header", real)

    def test_without_a_ticket_a_host_that_asks_for_one_gets_the_relays_own_page(self):
        self.no_ticket()
        FakeHost.replies = [ASKS]
        out, _ = self.tunnel(self.get() + self.get(), verbose=False)
        self.assertTrue(out.startswith(b"HTTP/1.1 503 "), out)
        for said in (b"kinit", HOST.encode(), b"Ticket expired"):
            self.assertIn(said, out)
        self.assertNotIn(b"nope", out)
        self.assertNotIn(b"\x00", out, "a browser takes a text page with a NUL in it for a "
                                       "download, and shows an error of its own instead")
        self.assertIn(b"\r\nX-Content-Type-Options: nosniff\r\n", out)
        self.assertEqual(1, out.count(b"HTTP/1.1 "), "the tunnel ends with that page")
        self.assertNotIn("Authorization", FakeHost.made[0].requests[0]["headers"])
        self.assertEqual(1, len(self.logged), "this is logged whatever the setting")
        self.assertTrue(self.logged[-1].endswith(
            "-> 401, no ticket: Unspecified GSS failure. Ticket expired"), self.logged[-1])

    def test_without_a_ticket_a_host_that_asks_for_none_answers_as_usual(self):
        self.no_ticket()
        out, _ = self.tunnel(self.get())
        self.assertTrue(out.startswith(b"HTTP/1.1 200 OK\r\n"), out)
        self.assertTrue(self.logged[-1].endswith(
            "-> 200, no ticket: Unspecified GSS failure. Ticket expired"), self.logged[-1])

    def test_a_refusal_of_a_good_ticket_is_the_hosts_to_explain(self):
        FakeHost.replies = [ASKS]
        out, _ = self.tunnel(self.get())
        self.assertTrue(out.startswith(b"HTTP/1.1 401 "), out)
        self.assertTrue(out.endswith(b"nope"), out)

    def test_a_request_another_site_caused_is_not_told_about_tickets(self):
        self.no_ticket()
        FakeHost.replies = [ASKS]
        out, _ = self.tunnel(self.get("Sec-Fetch-Site: cross-site", "Sec-Fetch-Mode: cors",
                                      "Sec-Fetch-Dest: empty"))
        self.assertTrue(out.startswith(b"HTTP/1.1 401 "), out)
        self.assertNotIn(b"kinit", out)

    # -- a host that fails ------------------------------------------------------

    def test_a_kept_connection_the_host_closed_is_tried_once_more(self):
        FakeHost.failures = [None, GONE]
        out, _ = self.tunnel(self.get() + self.get(path="/app.js"), verbose=False)
        self.assertEqual(2, out.count(b"HTTP/1.1 200 OK\r\n"), out)
        first, second = FakeHost.made[0].requests
        self.assertEqual(("/app.js", 1), (second["path"], second["closes"]),
                         "on a connection opened again")
        self.assertEqual(3, len(fake_gssapi.contexts), "and with a header made again")
        self.assertEqual(3, len({c.serial for c in fake_gssapi.contexts}))
        self.assertIn("once more", self.logged[-1], "the log says a request went twice")

    def test_a_new_connection_that_fails_is_not_tried_again(self):
        # Nothing says the host never saw the request, so it is not repeated.
        FakeHost.failures = [GONE]
        out, _ = self.tunnel(self.get() + self.get(), verbose=False)
        self.assertTrue(out.startswith(b"HTTP/1.1 502 "), out)
        self.assertIn(HOST.encode(), out)
        self.assertEqual(1, out.count(b"HTTP/1.1 "), "said as an answer, and the tunnel ends")
        self.assertEqual([], FakeHost.made[0].requests)
        self.assertEqual(1, len(fake_gssapi.contexts))
        self.assertIn("failed", self.logged[-1])

    def test_a_host_that_cannot_be_reached_is_said_on_a_page(self):
        FakeHost.refusals = [socket.gaierror(-2, "Name or service not known")]
        out, _ = self.tunnel(self.get() + self.get(), verbose=False)
        self.assertTrue(out.startswith(b"HTTP/1.1 502 "), out)
        self.assertIn(b"Name or service not known", out)
        self.assertEqual([], fake_gssapi.contexts, "no ticket is made for a host that is not there")
        self.assertIn("failed", self.logged[-1])

    def test_a_host_that_stays_gone_is_reported_after_the_one_retry(self):
        FakeHost.failures = [None, GONE]
        FakeHost.refusals = [None, ConnectionRefusedError("refused")]
        out, _ = self.tunnel(self.get() + self.get(path="/app.js"))
        self.assertEqual(1, out.count(b"HTTP/1.1 200 OK\r\n"), out)
        self.assertEqual(1, out.count(b"HTTP/1.1 502 "), out)
        self.assertIn(b"refused", out)
        self.assertEqual(1, len(FakeHost.made[0].requests))

    def test_a_body_is_never_sent_twice(self):
        FakeHost.failures = [None, GONE]
        out, _ = self.tunnel(self.get() + self.post("Sec-Fetch-Site: same-origin", path="/api/pay"))
        self.assertEqual(1, out.count(b"HTTP/1.1 502 "), out)
        self.assertEqual(["/dash/index.html?tab=2"],
                         [r["path"] for r in FakeHost.made[0].requests])
        self.assertEqual(2, len(fake_gssapi.contexts), "one header per request, none for a retry")

    def test_a_body_cut_short_ends_the_tunnel(self):
        # Carrying on would let the browser read the next answer as the rest of
        # this one.
        FakeHost.replies = [(200, "OK", [("Content-Length", "10")], b"four"), OK]
        out, error = self.tunnel(self.get() + self.get(path="/next"), fail=True)
        self.assertIsInstance(error, ValueError)
        self.assertEqual(1, out.count(b"HTTP/1.1 "), out)
        self.assertEqual(1, len(FakeHost.made[0].requests))

    def test_an_interim_answer_ends_the_tunnel(self):
        # The answer proper is still on its way down the kept connection. Left
        # there, it would be handed to the next request.
        FakeHost.replies = [(103, "Early Hints", [("Link", "</app.css>; rel=preload")]), OK]
        out, _ = self.tunnel(self.get() + self.get(path="/next"))
        self.assertTrue(out.startswith(b"HTTP/1.1 502 "), out)
        self.assertEqual(1, out.count(b"HTTP/1.1 "), out)
        self.assertEqual(1, len(FakeHost.made[0].requests))

    def test_a_101_nobody_asked_for_ends_the_tunnel(self):
        FakeHost.replies = [(101, "Switching Protocols", [("Upgrade", "websocket")]), OK]
        out, _ = self.tunnel(self.get() + self.get(path="/next"))
        self.assertTrue(out.startswith(b"HTTP/1.1 502 "), out)


class AWebsocket(Hermetic):
    """A request to switch to a websocket, and what the tunnel is afterwards."""

    UPGRADE = ("Connection: keep-alive, Upgrade", "Upgrade: websocket",
               "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==", "Sec-WebSocket-Version: 13",
               "Sec-Fetch-Site: same-origin", "Sec-Fetch-Mode: websocket")
    AGREED = (101, "Switching Protocols",
              [("Upgrade", "websocket"), ("Connection", "Upgrade"),
               ("Sec-WebSocket-Accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")], b"<host first>")

    def test_one_the_host_agrees_to_is_carried_both_ways_until_either_side_ends(self):
        browser, server = tcp_pair()
        relay_end, host_end = tcp_pair()
        for s in (browser, server, relay_end, host_end):
            self.addCleanup(s.close)
        FakeHost.sockets, FakeHost.replies = [relay_end], [self.AGREED]
        tunnel = self.mod._BrowserTunnel(server, HOST, 443, None, realm=REALM, verbose=True)
        done = []
        t = threading.Thread(target=lambda: done.append(tunnel.serve_one()))
        t.start()
        # A browser waits for the answer before it sends a frame. Bytes that
        # come right behind the request are carried all the same.
        browser.sendall(self.get(*self.UPGRADE, path="/live?room=4") + b"<browser first>")

        head = read_head(browser)
        self.assertTrue(head.startswith(b"HTTP/1.1 101 Switching Protocols\r\n"), head)
        for line in (b"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n",
                     b"Connection: Upgrade\r\n", b"Upgrade: websocket\r\n"):
            self.assertEqual(1, head.count(line), head)
        self.assertEqual(b"<host first>", read_exactly(browser, 12),
                         "what the host sent right behind its answer is not lost")
        self.assertEqual(b"<browser first>", read_exactly(host_end, 15))
        host_end.sendall(b"host frame")
        self.assertEqual(b"host frame", read_exactly(browser, 10))
        browser.sendall(b"browser frame")
        self.assertEqual(b"browser frame", read_exactly(host_end, 13))

        browser.close()
        t.join(5)
        self.assertEqual([False], done, "the tunnel is over when the websocket is")

        req = FakeHost.made[0].requests[0]
        self.assertEqual(("GET", "/live?room=4"), (req["method"], req["path"]))
        h = req["headers"]
        self.assertEqual(("Upgrade", "websocket", "dGhlIHNhbXBsZSBub25jZQ=="),
                         (h["Connection"], h["Upgrade"], h["Sec-WebSocket-Key"]))
        self.assertEqual("HTTP@" + HOST, ticket_for(h["Authorization"]))
        self.assertEqual(["browser: GET %s/live -> 101" % HOST], self.logged)

    def test_one_the_host_declines_is_answered_like_any_request(self):
        FakeHost.replies = [(403, "Forbidden", [("Content-Length", "2")], b"no"), OK]

        def serve(server):
            t = self.mod._BrowserTunnel(server, HOST, 443, None, realm=REALM)
            while t.serve_one():
                pass
        out, error = self.exchange(self.get(*self.UPGRADE, path="/live") + self.get(), serve)
        self.assertIsNone(error)
        self.assertTrue(out.startswith(b"HTTP/1.1 403 Forbidden\r\n"), out)
        self.assertEqual(1, out.count(b"HTTP/1.1 200 OK\r\n"), "and the tunnel goes on")

    def test_an_upgrade_to_anything_else_is_not_carried(self):
        def serve(server):
            t = self.mod._BrowserTunnel(server, HOST, 443, None, realm=REALM, verbose=True)
            while t.serve_one():
                pass
        self.exchange(self.get("Connection: Upgrade, HTTP2-Settings", "Upgrade: h2c"), serve)
        h = FakeHost.made[0].requests[0]["headers"]
        self.assertNotIn("Upgrade", h)
        self.assertNotIn("Connection", h)
        self.assertIn("upgrade to h2c is not carried", self.logged[-1])


class JoinedConnections(unittest.TestCase):
    """`_join`: what a websocket and a passed-through tunnel are carried by."""

    @classmethod
    def setUpClass(cls):
        cls.mod = load_bridge()

    def join(self, **how):
        near, a = tcp_pair()
        b, far = tcp_pair()
        for s in (near, a, b, far):
            self.addCleanup(s.close)
        ended = []

        def run():
            try:
                ended.append(self.mod._join(a, b, **how))
            finally:
                a.close()               # as every caller does once the two are done
                b.close()

        t = threading.Thread(target=run)
        t.start()
        self.addCleanup(t.join, 5)
        return near, far, t, ended

    def test_bytes_go_both_ways_and_what_was_already_read_goes_first(self):
        near, far, t, ended = self.join(to_a=b"[for near]", to_b=b"[for far]")
        far.sendall(b"one")
        near.sendall(b"two")
        self.assertEqual(b"[for near]one", read_exactly(near, 13))
        self.assertEqual(b"[for far]two", read_exactly(far, 12))
        near.close()
        self.assertEqual(b"", far.recv(10), "one side ending ends the other")
        t.join(5)
        self.assertEqual(["closed"], ended)

    def test_a_large_transfer_arrives_whole_past_a_slow_reader(self):
        near, far, t, ended = self.join()
        payload = os.urandom(8 * 1024 * 1024 + 17)

        def send():
            near.sendall(payload)
            near.close()

        sender = threading.Thread(target=send)
        sender.start()
        got = hashlib.sha256()
        total = 0
        while True:
            if total < 256 * 1024:
                time.sleep(0.01)        # slow at first, so bytes have to be held back
            chunk = far.recv(65536)
            if not chunk:
                break
            got.update(chunk)
            total += len(chunk)
        sender.join(10)
        t.join(5)
        self.assertEqual(len(payload), total)
        self.assertEqual(hashlib.sha256(payload).hexdigest(), got.hexdigest())
        self.assertEqual(["closed"], ended)

    def test_two_sides_with_nothing_to_say_are_let_go(self):
        near, far, t, ended = self.join(idle=0.3)
        t.join(5)
        self.assertEqual(["idle"], ended)

    def test_a_tls_connection_is_never_read_and_written_by_two_threads(self):
        src = BRIDGE.read_text(encoding="utf-8")
        block = src[src.index("def _join("):src.index("def _realm_origin(")]
        self.assertNotIn("Thread(", block)
        self.assertIn("select.select(", block)


class FakeIdentity:
    """Stands in for the relay's certificates: hands out itself as the TLS
    context, answers no handshake, and says what it was asked."""

    def __init__(self, mod, admit=True, error=None):
        self.mod, self.admit, self.error = mod, admit, error
        self.asked, self.wrapped = [], []

    def context_for(self, host):
        self.asked.append(host)
        if self.error:
            raise self.mod.RelayIdentityError(self.error)
        return self

    def wrap_socket(self, conn, server_side=False):
        self.wrapped.append(server_side)
        return conn

    def admits(self, _tls):
        return self.admit


class TheConnect(Hermetic):
    """`_BrowserRelay.open`: what the port accepts before any tunnel exists."""

    def relay(self, identity=None, suffix=REALM):
        identity = identity or FakeIdentity(self.mod)
        return self.mod._BrowserRelay(identity, "the-context", suffix, verbose=True), identity

    def connect(self, raw, identity=None, suffix=REALM):
        relay, identity = self.relay(identity, suffix)
        tunnels = []
        out, error = self.exchange(raw, lambda server: tunnels.append(relay.open(server)))
        self.assertIsNone(error)
        return out, identity, tunnels[0]

    def live(self, relay):
        """A connection the test talks over step by step, as a browser does
        once its CONNECT has been answered."""
        browser, server = tcp_pair()
        self.addCleanup(browser.close)
        done = []

        def run():
            done.append(relay.open(server))
            if done[0] is None:
                server.close()

        t = threading.Thread(target=run)
        t.start()
        self.addCleanup(server.close)
        self.addCleanup(t.join, 5)
        return browser, t, done

    def test_a_realm_host_gets_a_tunnel_that_ends_here(self):
        out, identity, tunnel = self.connect(b"CONNECT APP.example.internal:443 HTTP/1.1\r\n"
                                             b"Host: APP.example.internal:443\r\n\r\n")
        self.assertEqual(b"HTTP/1.1 200 Connection established\r\n\r\n", out)
        self.assertEqual([HOST], identity.asked, "a certificate for the name that was checked")
        self.assertEqual([True], identity.wrapped, "the handshake is answered on this side")
        self.assertEqual((HOST, 443), (tunnel.host, tunnel.port))
        self.assertEqual(1, len(FakeHost.made))
        self.assertEqual("the-context", FakeHost.made[0].context)
        self.assertIs(FakeHost.made[0], tunnel.up,
                      "the connection that showed the host's certificate is the one used")
        self.assertEqual(1, tunnel.up.connects)

    def test_a_port_is_kept(self):
        _out, _identity, tunnel = self.connect(b"CONNECT app.example.internal:8443 HTTP/1.1\r\n\r\n")
        self.assertEqual(8443, tunnel.port)

    def test_a_host_outside_the_realm_gets_none(self):
        for target in (b"www.example.com:443", b"example.internal.evil.com:443",
                       b"evil.com/app.example.internal:443", b"127.0.0.1:443"):
            with self.subTest(target):
                self.fresh()
                out, identity, tunnel = self.connect(b"CONNECT " + target + b" HTTP/1.1\r\n\r\n")
                self.assertTrue(out.startswith(b"HTTP/1.1 403 "), out)
                self.assertEqual(([], [], None, []),
                                 (identity.asked, identity.wrapped, tunnel, FakeHost.made),
                                 "no certificate, no handshake, and no connection anywhere")
                self.assertIn("refused a tunnel", self.logged[-1])

    def test_a_name_dressed_up_as_a_realm_host_is_reached_as_what_was_checked(self):
        # The part after the @ is the host a URL parser sees. Whatever was
        # checked is what is connected to, never the text as it arrived.
        _out, _identity, tunnel = self.connect(b"CONNECT evil.com@app.example.internal:443 HTTP/1.1\r\n\r\n")
        self.assertEqual(HOST, tunnel.host)
        self.assertEqual(HOST, FakeHost.made[0].host)

    def test_anything_but_connect_is_refused(self):
        for raw in (b"GET http://app.example.internal/ HTTP/1.1\r\nHost: app.example.internal\r\n\r\n",
                    b"GET / HTTP/1.1\r\nHost: app.example.internal\r\n\r\n"):
            with self.subTest(raw):
                self.fresh()
                out, identity, tunnel = self.connect(raw)
                self.assertTrue(out.startswith(b"HTTP/1.1 405 "), out)
                self.assertEqual(([], None, []), (identity.wrapped, tunnel, FakeHost.made))

    def test_bytes_sent_ahead_of_the_answer_are_refused(self):
        out, identity, tunnel = self.connect(b"CONNECT app.example.internal:443 HTTP/1.1\r\n\r\n"
                                             b"GET / HTTP/1.1\r\nHost: app.example.internal\r\n\r\n")
        self.assertTrue(out.startswith(b"HTTP/1.1 400 "), out)
        self.assertEqual(([], None, []), (identity.wrapped, tunnel, FakeHost.made))

    def test_a_port_that_is_no_number_is_refused(self):
        out, _identity, tunnel = self.connect(b"CONNECT app.example.internal:https HTTP/1.1\r\n\r\n")
        self.assertTrue(out.startswith(b"HTTP/1.1 400 "), out)
        self.assertIsNone(tunnel)

    def test_little_is_read_from_a_caller_nobody_knows_yet(self):
        relay, _identity = self.relay()
        cases = {"a long line": b"CONNECT app.example.internal:443 HTTP/1.1\r\nX-Pad: " + b"a" * 70000,
                 "many headers": b"CONNECT app.example.internal:443 HTTP/1.1\r\n" + b"X-Pad: a\r\n" * 40}
        for what, raw in cases.items():
            with self.subTest(what):
                self.fresh()
                out, error = self.exchange(raw + b"\r\n\r\n", relay.open)
                self.assertIsInstance(error, ValueError)
                self.assertEqual((b"", []), (out, FakeHost.made))

    # -- a host whose certificate this workstation does not trust -------------

    def far_side(self):
        """Stand in for the plain TCP connection a passed-through tunnel opens."""
        relay_end, host_end = tcp_pair()
        self.addCleanup(relay_end.close)
        self.addCleanup(host_end.close)
        asked = []

        def create_connection(address, timeout=None):
            asked.append(address)
            return relay_end

        real = socket.create_connection
        socket.create_connection = create_connection
        self.addCleanup(setattr, socket, "create_connection", real)
        return host_end, asked

    def test_a_host_with_a_certificate_nobody_here_trusts_is_passed_through_unread(self):
        FakeHost.refusals = [untrusted("self-signed certificate")]
        host_end, asked = self.far_side()
        relay, identity = self.relay()
        browser, t, done = self.live(relay)
        browser.sendall(b"CONNECT pve.example.internal:8006 HTTP/1.1\r\n\r\n")
        self.assertEqual(b"HTTP/1.1 200 Connection established\r\n\r\n", read_head(browser))
        browser.sendall(b"\x16\x03\x01 the browser's own hello")
        self.assertEqual(b"\x16\x03\x01 the browser's own hello", read_exactly(host_end, 27))
        host_end.sendall(b"\x16\x03\x03 the host's own certificate")
        self.assertEqual(b"\x16\x03\x03 the host's own certificate", read_exactly(browser, 30))
        browser.close()
        t.join(5)

        self.assertEqual([None], done)
        self.assertEqual([("pve.example.internal", 8006)], asked)
        self.assertEqual(([], []), (identity.asked, identity.wrapped),
                         "the relay makes no certificate for it and answers no handshake")
        self.assertEqual([], fake_gssapi.contexts, "and no ticket goes near it")
        self.assertEqual([], FakeHost.made[0].requests)
        self.assertEqual(1, len(self.logged))
        for said in ("pve.example.internal:8006", "self-signed certificate", "passed through unread"):
            self.assertIn(said, self.logged[0])

    def test_what_was_wrong_with_a_certificate_is_remembered_for_a_while(self):
        FakeHost.refusals = [untrusted("self-signed certificate")]
        relay, _identity = self.relay()
        for _ in range(2):
            self.far_side()
            browser, t, _done = self.live(relay)
            browser.sendall(b"CONNECT pve.example.internal:8006 HTTP/1.1\r\n\r\n")
            self.assertEqual(b"HTTP/1.1 200 Connection established\r\n\r\n", read_head(browser))
            browser.close()
            t.join(5)
        self.assertEqual(1, len(FakeHost.made), "the host is asked for its certificate once")
        self.assertEqual(1, len(self.logged), "and the log says it once")

    def test_a_host_that_cannot_be_reached_still_gets_a_tunnel_to_say_so_in(self):
        # The browser shows a page of the relay's only inside a tunnel. Refusing
        # the CONNECT would leave it with an error of its own and no reason.
        FakeHost.refusals = [ConnectionRefusedError(111, "Connection refused")]
        out, identity, tunnel = self.connect(b"CONNECT app.example.internal:443 HTTP/1.1\r\n\r\n")
        self.assertEqual(b"HTTP/1.1 200 Connection established\r\n\r\n", out)
        self.assertEqual([True], identity.wrapped)
        self.assertIsNone(tunnel.up.sock)

    # -- who is served ----------------------------------------------------------

    def test_a_browser_that_does_not_show_the_certificate_is_told_so_and_sent_nowhere(self):
        relay, identity = self.relay(FakeIdentity(self.mod, admit=False))
        browser, t, done = self.live(relay)
        browser.sendall(b"CONNECT app.example.internal:443 HTTP/1.1\r\n\r\n")
        self.assertEqual(b"HTTP/1.1 200 Connection established\r\n\r\n", read_head(browser))
        browser.sendall(self.get())
        head = read_head(browser)
        self.assertTrue(head.startswith(b"HTTP/1.1 403 "), head)
        self.assertIn(b"\r\nServer: mcp-krb-bridge\r\n", head, "the refusal is the relay's own")
        page = browser.recv(65536)
        for said in (b"certificate", b"mcp-krb browser relay client", HOST.encode()):
            self.assertIn(said, page)
        t.join(5)
        self.assertEqual([None], done)
        self.assertEqual([], FakeHost.made[0].requests, "nothing of the request reached the host")
        self.assertEqual(1, FakeHost.made[0].closes)
        self.assertEqual([], fake_gssapi.contexts)
        self.assertIn("showed no certificate", self.logged[-1])

    def test_a_name_the_relay_cannot_sign_for_gets_no_tunnel(self):
        out, identity, tunnel = self.connect(
            b"CONNECT app.example.internal:443 HTTP/1.1\r\n\r\n",
            identity=FakeIdentity(self.mod, error="the authority does not sign for it"))
        self.assertTrue(out.startswith(b"HTTP/1.1 502 "), out)
        self.assertIn(b"does not sign", out)
        self.assertEqual(([], None), (identity.wrapped, tunnel))
        self.assertEqual(1, FakeHost.made[0].closes)


class TheListener(Hermetic):

    def test_it_does_not_start_without_knowing_the_realm(self):
        # With no suffix the check would let every host through, and this
        # listener would answer for any name a browser sent it.
        with self.assertRaises(SystemExit) as stopped:
            self.mod.serve_browser_port(0, "no-such-directory", host_suffix=None)
        self.assertIn("realm", str(stopped.exception))

    @unittest.skipIf(os.name == "nt", "the relay runs where the ticket is, which is never Windows")
    def test_it_does_not_start_without_its_certificates(self):
        empty = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, empty, ignore_errors=True)
        with self.assertRaises(SystemExit) as stopped:
            self.mod.serve_browser_port(0, empty, host_suffix=".example.internal")
        self.assertIn("--browser-init", str(stopped.exception))

    def test_the_port_is_bound_on_loopback_alone(self):
        src = BRIDGE.read_text(encoding="utf-8")
        block = src[src.index("def _serve_loopback"):src.index("def _pump")]
        self.assertIn("srv.bind(('127.0.0.1', port))", block)
        self.assertEqual(1, block.count(".bind("))

    def test_an_answer_is_not_held_back_for_an_acknowledgement(self):
        # Measured through a real tunnel: a small request took 80 ms without
        # this and 30 ms with it, which is what it takes with no relay at all.
        src = BRIDGE.read_text(encoding="utf-8")
        block = src[src.index("def _serve_loopback"):src.index("def _pump")]
        self.assertIn("conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)", block)

    def test_no_switch_takes_the_client_certificate_away(self):
        # The certificate is what keeps every other account on the machine off
        # the ticket. A flag that drops it would be set once and forgotten.
        r = subprocess.run([sys.executable, str(BRIDGE), "--help"],
                           env=dict(os.environ, MCP_KRB_NOAUTH="1"),
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(0, r.returncode, r.stderr)
        flags = sorted(set(re.findall(r"--browser-[a-z-]+", r.stdout)))
        self.assertEqual(["--browser-client", "--browser-dir", "--browser-init",
                          "--browser-listen", "--browser-log-requests", "--browser-renew"], flags)


# --- with the real openssl command --------------------------------------------

OPENSSL = shutil.which("openssl")
NEEDS_OPENSSL = unittest.skipIf(
    OPENSSL is None or os.name == "nt",
    "needs the openssl command and a system the relay runs on (it is never Windows)")

CERT_CONFIG = """[req]
distinguished_name = dn
x509_extensions = ext
prompt = no
[dn]
CN = %s
[ext]
subjectAltName = DNS:%s
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = %s
"""


def self_signed(folder, name, valid_for="localhost", usage="serverAuth"):
    """A self-signed certificate that can sign nothing. Returns (crt, key)."""
    cfg = os.path.join(folder, name + ".cnf")
    key, crt = os.path.join(folder, name + ".key"), os.path.join(folder, name + ".crt")
    pathlib.Path(cfg).write_text(CERT_CONFIG % (name, valid_for, usage), encoding="ascii")
    made = subprocess.run([OPENSSL, "req", "-x509", "-newkey", "ec", "-pkeyopt",
                           "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
                           "-config", cfg, "-keyout", key, "-out", crt],
                          capture_output=True, text=True, timeout=60)
    assert made.returncode == 0, made.stderr
    return crt, key


def der_of(crt):
    return ssl.PEM_cert_to_DER_cert(pathlib.Path(crt).read_text(encoding="ascii").strip())


# The names of the relay's two authorities as they stand in a certificate, each
# whole: the byte in front of a name is its length, 35 and 38 characters.
ROOT_NAME = rb"[\x0c\x13]\x23mcp-krb browser relay root [0-9a-f]{8}"
SIGNING_NAME = rb"[\x0c\x13]\x26mcp-krb browser relay signing [0-9a-f]{8}"


@NEEDS_OPENSSL
class TheCertificates(unittest.TestCase):
    """`browser_init` and `_RelayIdentity`: what the relay shows a browser."""

    @classmethod
    def setUpClass(cls):
        cls.mod = load_bridge()

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.dir = os.path.join(self.tmp, "relay")
        self.logged = []
        real_log = self.mod.log
        self.mod.log = lambda *a: self.logged.append(" ".join(str(x) for x in a))
        self.addCleanup(setattr, self.mod, "log", real_log)

    def init(self, realm=REALM, **how):
        return self.mod.browser_init(self.dir, realm, **how)

    def client(self, name="client"):
        crt, key = self_signed(self.tmp, name, usage="clientAuth")
        return pathlib.Path(crt).read_text(encoding="ascii"), crt, key

    def identity(self):
        pem, crt, key = self.client()
        self.init(client=pem)
        return self.mod._RelayIdentity(self.dir, REALM), crt, key

    def handshake(self, server_context, name, trusted, client=None):
        """One TLS handshake over a socketpair. Returns what each side ended
        with: its connection, or the exception that stopped it."""
        near, far = socket.socketpair()
        self.addCleanup(near.close)
        self.addCleanup(far.close)
        near.settimeout(10)
        far.settimeout(10)
        ended = {}

        def serve():
            try:
                ended["server"] = server_context.wrap_socket(far, server_side=True)
            except Exception as exc:
                ended["server"] = exc

        t = threading.Thread(target=serve)
        t.start()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(trusted)
        if client:
            ctx.load_cert_chain(*client)
        try:
            ended["client"] = ctx.wrap_socket(near, server_hostname=name)
        except Exception as exc:
            ended["client"] = exc
            near.close()
        t.join(10)
        for side in ended.values():
            if isinstance(side, ssl.SSLSocket):
                self.addCleanup(side.close)
        return ended

    # -- what is made and kept --------------------------------------------------

    def test_the_first_run_makes_them_and_the_next_keeps_them(self):
        first = self.init()
        self.assertTrue(first["made"])
        self.assertEqual("example.internal", first["realm"])
        self.assertEqual(os.path.join(self.dir, "root.crt"), first["root"])
        self.assertIsNone(first["replaced_root_sha1"])
        self.assertIsNone(first["client_sha256"])
        self.assertGreater(first["days_left"], 700)
        root = der_of(first["root"])
        self.assertEqual((hashlib.sha1(root).hexdigest(), hashlib.sha256(root).hexdigest()),
                         (first["root_sha1"], first["root_sha256"]))
        again = self.init()
        self.assertFalse(again["made"])
        self.assertEqual(first["root_sha256"], again["root_sha256"])
        self.assertIsNone(again["replaced_root_sha1"])

    def test_one_key_is_kept_and_only_its_owner_can_read_it(self):
        made = []
        real = shutil.rmtree

        def keys_before_it_goes(path, *a, **k):
            for name in os.listdir(path):
                with open(os.path.join(path, name), "rb") as fh:
                    if b"PRIVATE KEY" in fh.read():
                        made.append(name)
            return real(path, *a, **k)

        shutil.rmtree = keys_before_it_goes
        try:
            self.init()
        finally:
            shutil.rmtree = real
        self.assertEqual(["ca.key", "site.key"], sorted(made),
                         "the key of the trusted certificate was never in a file")
        self.assertEqual(["ca.crt", "ca.key", "realm", "root.crt"], sorted(os.listdir(self.dir)))
        self.assertEqual(0o600, stat.S_IMODE(os.stat(os.path.join(self.dir, "ca.key")).st_mode))
        self.assertEqual(0o700, stat.S_IMODE(os.stat(self.dir).st_mode))

    def test_they_are_made_again_on_request_for_another_realm_and_before_they_end(self):
        first = self.init()
        renewed = self.init(renew=True)
        self.assertTrue(renewed["made"])
        self.assertNotEqual(first["root_sha256"], renewed["root_sha256"])
        self.assertEqual(first["root_sha1"], renewed["replaced_root_sha1"],
                         "the caller is told which certificate to stop trusting")
        moved = self.init(realm=".other.internal")
        self.assertEqual((True, "other.internal"), (moved["made"], moved["realm"]))
        real = self.mod._days_left
        self.mod._days_left = lambda _crt: 12
        self.addCleanup(setattr, self.mod, "_days_left", real)
        self.assertTrue(self.init(realm=".other.internal")["made"])

    def test_a_realm_that_is_no_domain_name_is_refused(self):
        for realm in ("", ".", "exa mple.internal", "example.internal\nnameConstraints=x", "*.internal"):
            with self.subTest(realm):
                with self.assertRaises(self.mod.RelayIdentityError):
                    self.init(realm=realm)
                self.assertFalse(os.path.exists(os.path.join(self.dir, "root.crt")))

    def test_a_realm_with_a_long_name_gets_them_like_any_other(self):
        # A certificate's own name holds 64 characters at most, and a domain may
        # be as long as a DNS name gets. So the domain is in neither authority's
        # name: it is in their name limit, which has room for it.
        for domain in ("network.example.internal", "a" * 55 + ".internal", LONGEST):
            with self.subTest(characters=len(domain)):
                told = self.init(realm="." + domain)
                self.assertEqual((True, domain), (told["made"], told["realm"]))
                root = der_of(told["root"])
                signing = der_of(os.path.join(self.dir, "ca.crt"))
                # The top certificate is its own issuer, so its name is in it
                # twice and once in the certificate below, beside that one's own.
                self.assertEqual(2, len(re.findall(ROOT_NAME, root)))
                self.assertEqual(1, len(re.findall(ROOT_NAME, signing)))
                self.assertEqual(1, len(re.findall(SIGNING_NAME, signing)))
                for crt in (root, signing):
                    self.assertEqual(1, crt.count(domain.encode("ascii")),
                                     "the domain is in the name limit and nowhere else")

    def test_the_browsers_certificate_is_stored_as_one_certificate(self):
        pem, crt, _key = self.client()
        other, _crt, _key = self.client("other")
        told = self.init(client=pem + "\nnoise\n" + other)
        self.assertEqual(hashlib.sha256(der_of(crt)).hexdigest(), told["client_sha256"])
        stored = pathlib.Path(self.dir, "client.crt").read_text(encoding="ascii")
        self.assertEqual(1, stored.count("BEGIN CERTIFICATE"))
        with self.assertRaises(self.mod.RelayIdentityError):
            self.init(client="not a certificate")

    # -- what the relay will not start with ------------------------------------

    def test_it_serves_nobody_until_it_knows_the_browsers_certificate(self):
        self.init()
        with self.assertRaises(self.mod.RelayIdentityError) as refused:
            self.mod._RelayIdentity(self.dir, REALM)
        self.assertIn("client.crt", str(refused.exception))
        self.assertIn("--browser-init", str(refused.exception))

    def test_a_signing_key_others_can_read_is_refused(self):
        pem, _crt, _key = self.client()
        self.init(client=pem)
        os.chmod(os.path.join(self.dir, "ca.key"), 0o640)
        with self.assertRaises(self.mod.RelayIdentityError) as refused:
            self.mod._RelayIdentity(self.dir, REALM)
        self.assertIn("chmod 600", str(refused.exception))

    def test_a_key_that_is_not_the_certificates_is_refused(self):
        pem, _crt, _key = self.client()
        self.init(client=pem)
        _crt, stray = self_signed(self.tmp, "stray")
        shutil.copyfile(stray, os.path.join(self.dir, "ca.key"))
        os.chmod(os.path.join(self.dir, "ca.key"), 0o600)
        with self.assertRaises(self.mod.RelayIdentityError) as refused:
            self.mod._RelayIdentity(self.dir, REALM)
        self.assertIn("not the key", str(refused.exception))

    def test_certificates_made_for_another_realm_are_refused(self):
        pem, _crt, _key = self.client()
        self.init(client=pem)
        with self.assertRaises(self.mod.RelayIdentityError) as refused:
            self.mod._RelayIdentity(self.dir, ".other.internal")
        self.assertIn("example.internal", str(refused.exception))

    # -- what it shows a browser ------------------------------------------------

    def test_a_realm_host_gets_a_certificate_for_its_name_alone_and_for_days(self):
        identity, crt, key = self.identity()
        root = os.path.join(self.dir, "root.crt")
        context = identity.context_for("git.example.internal")
        ended = self.handshake(context, "git.example.internal", root, client=(crt, key))
        shown = ended["client"].getpeercert()
        self.assertEqual((("DNS", "git.example.internal"),), shown["subjectAltName"])
        days = (ssl.cert_time_to_seconds(shown["notAfter"]) - time.time()) / 86400
        self.assertTrue(6 < days <= 7.1, days)
        self.assertIs(context, identity.context_for("git.example.internal"),
                      "made once and kept for the run")
        wrong = self.handshake(context, "other.example.internal", root, client=(crt, key))
        self.assertIsInstance(wrong["client"], ssl.SSLCertVerificationError)

    def test_a_browser_that_was_not_given_the_top_certificate_refuses_the_relay(self):
        identity, crt, key = self.identity()
        stranger, _key = self_signed(self.tmp, "stranger")
        ended = self.handshake(identity.context_for(HOST), HOST, stranger, client=(crt, key))
        self.assertIsInstance(ended["client"], ssl.SSLCertVerificationError)

    def test_a_caller_is_handed_the_certificate_to_trust_and_not_only_its_place(self):
        # The installer runs on the other side of WSL, where a path here means
        # nothing, so what it has to give a browser comes in the answer itself.
        told = self.init()
        self.assertEqual(pathlib.Path(told["root"]).read_text(encoding="ascii"), told["root_pem"])
        der = ssl.PEM_cert_to_DER_cert(told["root_pem"].strip())
        self.assertEqual(told["root_sha256"], hashlib.sha256(der).hexdigest())
        self.assertEqual(told["root_sha1"], hashlib.sha1(der).hexdigest())

    def test_the_authority_signs_for_no_name_outside_the_realm(self):
        identity, crt, key = self.identity()
        with self.assertRaises(self.mod.RelayIdentityError) as refused:
            identity.context_for("www.example.com")
        self.assertIn("limited to example.internal", str(refused.exception))
        # And if its key signed one all the same, no checker would take it.
        forged = self.mod._make_site(identity.work, identity.csr, identity.ca_crt,
                                     identity.ca_key, "www.example.com")
        chain = os.path.join(self.tmp, "forged.pem")
        pathlib.Path(chain).write_text(
            pathlib.Path(forged).read_text(encoding="ascii")
            + pathlib.Path(identity.ca_crt).read_text(encoding="ascii"), encoding="ascii")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(chain, identity.site_key)
        ended = self.handshake(context, "www.example.com", os.path.join(self.dir, "root.crt"))
        self.assertIsInstance(ended["client"], ssl.SSLCertVerificationError)
        self.assertIn("permitted subtree violation", ended["client"].verify_message)

    def test_a_name_that_is_no_host_name_never_reaches_openssl(self):
        identity, _crt, _key = self.identity()
        real = self.mod._openssl
        self.mod._openssl = lambda *a, **k: self.fail("openssl was run")
        self.addCleanup(setattr, self.mod, "_openssl", real)
        for name in ("", "a b.example.internal", "x.example.internal\nsubjectAltName=DNS:evil.com",
                     "*.example.internal", "a..example.internal", "-a.example.internal",
                     "APP.example.internal", "a/../b.example.internal", "a" * 64 + ".example.internal"):
            with self.subTest(name):
                with self.assertRaises(self.mod.RelayIdentityError):
                    identity.context_for(name)

    # -- whom it serves ---------------------------------------------------------

    def test_the_one_certificate_is_admitted_and_no_other(self):
        identity, crt, key = self.identity()
        root = os.path.join(self.dir, "root.crt")
        context = identity.context_for(HOST)

        ours = self.handshake(context, HOST, root, client=(crt, key))
        self.assertTrue(identity.admits(ours["server"]))

        none = self.handshake(context, HOST, root)
        self.assertIsInstance(none["server"], ssl.SSLSocket,
                              "a browser with no certificate finishes the handshake, to be "
                              "told why on a page")
        self.assertFalse(identity.admits(none["server"]))

        _pem, other_crt, other_key = self.client("other")
        other = self.handshake(context, HOST, root, client=(other_crt, other_key))
        self.assertIsInstance(other["server"], ssl.SSLError,
                              "another certificate ends the handshake itself")

    def test_a_handshake_cannot_be_cut_short_by_an_earlier_one(self):
        identity, _crt, _key = self.identity()
        context = identity.context_for(HOST)
        self.assertTrue(context.options & ssl.OP_NO_TICKET)
        self.assertEqual(0, context.num_tickets)
        self.assertEqual(ssl.CERT_OPTIONAL, context.verify_mode)
        self.assertEqual(ssl.TLSVersion.TLSv1_2, context.minimum_version)


# --- the listener as a process, over real TLS ---------------------------------

@NEEDS_OPENSSL
class OverRealTls(unittest.TestCase):
    """The realm here is `localhost`: one name that resolves everywhere, held by
    a stand-in host with a certificate of its own. MCP_KRB_NOAUTH keeps gssapi
    out of the child process; who gets a ticket is the hermetic tests' subject."""

    def stand_in(self, crt, key):
        """A host that answers over TLS with this certificate, and agrees to a
        websocket on /live, where it sends back what it is sent with the case of
        every letter swapped. Returns its port and the list its requests are
        noted in."""
        seen = []

        class Host(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                seen.append((self.path, dict(self.headers)))
                if self.path == "/live" and self.headers.get("Upgrade") == "websocket":
                    self.send_response(101, "Switching Protocols")
                    self.send_header("Upgrade", "websocket")
                    self.send_header("Connection", "Upgrade")
                    self.end_headers()
                    self.wfile.write(b"ready;")
                    while True:
                        data = self.connection.recv(65536)
                        if not data:
                            break
                        self.connection.sendall(data.swapcase())
                    self.close_connection = True
                    return
                body = b"hello from " + self.path.encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_a):
                pass

        host = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Host)
        host.daemon_threads = True
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, key)
        host.socket = ctx.wrap_socket(host.socket, server_side=True)
        threading.Thread(target=host.serve_forever, daemon=True).start()
        self.addCleanup(host.server_close)
        self.addCleanup(host.shutdown)
        return host.server_address[1], seen

    def bridge(self, *args):
        return [sys.executable, str(BRIDGE)] + list(args) + [
            "--browser-dir", self.dir, "--allow-host-suffix", "localhost"]

    def relay_trusting(self, ca):
        """A relay process told to trust this certificate. Returns its port."""
        relay = subprocess.Popen(self.bridge("--browser-listen", "0", "--ca", ca),
                                 env=self.env, stderr=subprocess.PIPE, text=True)
        self.addCleanup(relay.wait)
        self.addCleanup(relay.stderr.close)
        self.addCleanup(relay.terminate)
        line = relay.stderr.readline()
        self.assertIn("listening on 127.0.0.1:", line)
        return int(line.rsplit(":", 1)[1])

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.dir = os.path.join(self.tmp, "relay")
        self.env = dict(os.environ, MCP_KRB_NOAUTH="1")
        self.host_crt, host_key = self_signed(self.tmp, "host")
        self.client_crt, self.client_key = self_signed(self.tmp, "client", usage="clientAuth")
        made = subprocess.run(self.bridge("--browser-init", "--browser-client", self.client_crt),
                              env=self.env, capture_output=True, text=True, timeout=120)
        self.assertEqual(0, made.returncode, made.stderr)
        self.told = json.loads(made.stdout)
        self.host_port, self.seen = self.stand_in(self.host_crt, host_key)
        self.relay_port = self.relay_trusting(self.host_crt)

    def connect(self, relay_port, host_port):
        """What a browser does first: ask for a tunnel."""
        raw = socket.create_connection(("127.0.0.1", relay_port), timeout=20)
        self.addCleanup(raw.close)
        target = b"localhost:%d" % host_port
        raw.sendall(b"CONNECT " + target + b" HTTP/1.1\r\nHost: " + target + b"\r\n\r\n")
        self.assertEqual(b"HTTP/1.1 200 Connection established\r\n\r\n", read_head(raw))
        return raw, target

    def tunnel(self, relay_port, host_port, certificate=True):
        """Then a handshake it will only finish with a certificate it trusts for
        the name. It trusts what the relay said to trust and nothing else, and
        offers h2 first, as a browser does."""
        raw, target = self.connect(relay_port, host_port)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(self.told["root"])
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        if certificate:
            ctx.load_cert_chain(*(certificate if certificate is not True
                                  else (self.client_crt, self.client_key)))
        tls = ctx.wrap_socket(raw, server_hostname="localhost")
        self.addCleanup(tls.close)
        return tls, target

    def answer(self, sock):
        """One whole answer: its head, and as much body as the head declares."""
        buf = b""
        while True:
            head, gap, body = buf.partition(b"\r\n\r\n")
            lengths = [line.split(b":")[1] for line in head.split(b"\r\n")
                       if line.lower().startswith(b"content-length:")]
            if gap and len(body) >= int(lengths[0] if lengths else 0):
                return buf
            chunk = sock.recv(65536)
            if not chunk:
                return buf
            buf += chunk

    def test_a_browsers_tunnel_from_handshake_to_answer(self):
        tls, target = self.tunnel(self.relay_port, self.host_port)
        self.assertEqual("http/1.1", tls.selected_alpn_protocol())
        self.assertEqual((("DNS", "localhost"),), tls.getpeercert()["subjectAltName"])

        for path in (b"/one?x=1", b"/two"):
            tls.sendall(b"GET " + path + b" HTTP/1.1\r\nHost: " + target + b"\r\nCookie: sid=abc\r\n\r\n")
            answer = self.answer(tls)
            self.assertTrue(answer.startswith(b"HTTP/1.1 200 OK\r\n"), answer)
            self.assertTrue(answer.endswith(b"\r\n\r\nhello from " + path), answer)

        self.assertEqual(["/one?x=1", "/two"], [path for path, _h in self.seen])
        headers = self.seen[0][1]
        self.assertEqual(target.decode(), headers["Host"])
        self.assertEqual("sid=abc", headers["Cookie"])
        self.assertNotIn("Authorization", headers)

    def test_a_websocket_through_two_tls_connections(self):
        tls, target = self.tunnel(self.relay_port, self.host_port)
        tls.sendall(b"GET /live HTTP/1.1\r\nHost: " + target + b"\r\nConnection: Upgrade\r\n"
                    b"Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
                    b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
        head = read_head(tls)
        self.assertTrue(head.startswith(b"HTTP/1.1 101 "), head)
        self.assertEqual(b"ready;", read_exactly(tls, 6))
        for word in (b"one", b"x" * 100000, b"Three"):
            tls.sendall(word)
            self.assertEqual(word.swapcase(), read_exactly(tls, len(word)))

    def test_a_host_outside_the_realm_is_refused_before_any_handshake(self):
        raw = socket.create_connection(("127.0.0.1", self.relay_port), timeout=20)
        self.addCleanup(raw.close)
        raw.sendall(b"CONNECT www.example.com:443 HTTP/1.1\r\nHost: www.example.com:443\r\n\r\n")
        self.assertTrue(self.answer(raw).startswith(b"HTTP/1.1 403 "))
        self.assertEqual([], self.seen)

    # Any account on the machine can reach the port. Only the one that holds
    # the client certificate's key gets anything through it.

    def test_a_caller_without_the_certificate_is_told_so_and_reaches_nothing(self):
        tls, target = self.tunnel(self.relay_port, self.host_port, certificate=False)
        tls.sendall(b"GET /private HTTP/1.1\r\nHost: " + target + b"\r\nCookie: sid=abc\r\n\r\n")
        answer = self.answer(tls)
        self.assertTrue(answer.startswith(b"HTTP/1.1 403 "), answer)
        self.assertIn(b"certificate", answer)
        self.assertEqual([], self.seen)

    def test_what_the_installer_asks_is_answered_only_to_the_certificates_holder(self):
        # setup.ps1 asks twice before it points a browser here: with the
        # certificate it must be served, and without it it must be refused by the
        # relay itself. Neither question goes to a host.
        ask = b"OPTIONS * HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        tls, _target = self.tunnel(self.relay_port, self.host_port)
        tls.sendall(ask)
        served = self.answer(tls)
        self.assertTrue(served.startswith(b"HTTP/1.1 200 OK\r\n"), served)
        self.assertIn(b"\r\nServer: mcp-krb-bridge\r\n", served)

        tls, _target = self.tunnel(self.relay_port, self.host_port, certificate=False)
        tls.sendall(ask)
        refused = self.answer(tls)
        self.assertTrue(refused.startswith(b"HTTP/1.1 403 "), refused)
        self.assertIn(b"\r\nServer: mcp-krb-bridge\r\n", refused)
        self.assertEqual([], self.seen)

    def test_a_caller_with_a_certificate_of_its_own_gets_no_further_than_the_handshake(self):
        stranger = self_signed(self.tmp, "stranger", usage="clientAuth")
        try:
            tls, target = self.tunnel(self.relay_port, self.host_port, certificate=stranger)
            tls.sendall(b"GET /private HTTP/1.1\r\nHost: " + target + b"\r\n\r\n")
            answer = self.answer(tls)
        except (ssl.SSLError, ConnectionError):
            answer = b""
        self.assertEqual(b"", answer)
        self.assertEqual([], self.seen)

    def test_one_more_connection_than_it_serves_at_once_is_told_so(self):
        held = []
        for _ in range(256):
            s = socket.create_connection(("127.0.0.1", self.relay_port), timeout=20)
            self.addCleanup(s.close)
            held.append(s)
        late = socket.create_connection(("127.0.0.1", self.relay_port), timeout=20)
        self.addCleanup(late.close)
        self.assertTrue(self.answer(late).startswith(b"HTTP/1.1 503 "))
        held.pop().close()
        time.sleep(0.5)
        self.tunnel(self.relay_port, self.host_port)       # a place came free

    # The browser no longer sees the certificate of a host the relay answers
    # for, so the check of it is the relay's to make. A host that fails it is
    # not answered for: the browser is handed its tunnel unread, meets the
    # host's own certificate and judges it as it would with no relay.

    def passed_through(self, relay_port, host_port, host_crt, seen):
        raw, target = self.connect(relay_port, host_port)
        strict = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        strict.load_verify_locations(self.told["root"])
        strict.load_cert_chain(self.client_crt, self.client_key)
        with self.assertRaises(ssl.SSLCertVerificationError):
            strict.wrap_socket(raw, server_hostname="localhost")
        self.assertEqual([], seen, "nothing was sent to it: no request, no cookie, no ticket")

        # And a person who looks at the warning sees the host's own certificate.
        raw, target = self.connect(relay_port, host_port)
        curious = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        curious.check_hostname = False
        curious.verify_mode = ssl.CERT_NONE
        tls = curious.wrap_socket(raw, server_hostname="localhost")
        self.addCleanup(tls.close)
        self.assertEqual(der_of(host_crt), tls.getpeercert(binary_form=True))
        tls.sendall(b"GET /direct HTTP/1.1\r\nHost: " + target + b"\r\n\r\n")
        self.assertTrue(self.answer(tls).endswith(b"hello from /direct"))
        self.assertEqual(["/direct"], [path for path, _h in seen])

    def test_a_host_with_a_certificate_the_relay_does_not_trust_is_not_answered_for(self):
        crt, key = self_signed(self.tmp, "untrusted")
        port, seen = self.stand_in(crt, key)
        self.passed_through(self.relay_port, port, crt, seen)

    def test_a_host_whose_certificate_names_another_host_is_not_answered_for(self):
        crt, key = self_signed(self.tmp, "misnamed", valid_for="elsewhere.localhost")
        port, seen = self.stand_in(crt, key)
        self.passed_through(self.relay_trusting(crt), port, crt, seen)


if __name__ == "__main__":
    unittest.main()
