"""The browser relay: a browser with no way to the ticket, served over a
loopback port (`--browser-listen`).

Tested at these seams:

  - the tunnel, one request at a time over a socketpair with the host faked, so
    every rule is checked without a network: which requests get a ticket, what
    reaches the host and what comes back, how the answer is framed, and what a
    host that drops its connection or its body does to the tunnel;
  - the CONNECT that opens a tunnel: realm hosts only, nothing else on the
    port, a host with a certificate nobody here trusts passed through unread,
    a browser without the relay's client certificate turned away, and what
    the log holds of a handshake;
  - the places on the port: who is served when every one is taken;
  - the way to a host for a caller nobody knows yet, which ends with the caller;
  - two joined connections, which is what a websocket and a passed-through
    tunnel become;
  - the relay's own certificates, made with the real openssl command: what is
    kept, who can read it, and that the authority signs for the realm alone;
  - the listener as a process, with real TLS on both sides and certificates made
    for the run, so the handshake a browser will meet is the one tested.

Hermetic like the rest of the suite: fake gssapi, no KDC, no realm host.
"""
import base64
import errno
import hashlib
import http.client
import http.server
import importlib.util
import json
import os
import pathlib
import re
import select
import shutil
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
import types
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
    noted = None        # a list that is told what happens to a host, where a test gives one
    watched = []        # whose connection and place each reach for a new caller was given

    def __init__(self, host, port, context=None, timeout=None):
        self.host, self.port, self.context, self.timeout = host, port, context, timeout
        self.requests, self.closes, self.connects, self.sock = [], 0, 0, None
        FakeHost.made.append(self)

    @staticmethod
    def reached(host, port, context, wait, conn, place):
        """Stands in for the bridge's `_dial_tls`, its way to a host for a
        caller nobody knows yet: the host made last is reached as its
        connect() says."""
        up = FakeHost.made[-1]
        assert (host, port, context, wait) == (up.host, up.port, up.context, up.timeout)
        FakeHost.watched.append((conn.fileno(), place))
        up.connect()
        return up.sock

    def connect(self):
        if FakeHost.noted is not None:
            FakeHost.noted.append("the host is reached")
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
        if FakeHost.noted is not None:
            FakeHost.noted.append("the host is let go of")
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
        real_way = self.mod._dial_tls
        self.mod._dial_tls = FakeHost.reached
        self.addCleanup(setattr, self.mod, "_dial_tls", real_way)
        real_log = self.mod.log
        self.mod.log = lambda *a: self.logged.append(" ".join(str(x) for x in a))
        self.addCleanup(setattr, self.mod, "log", real_log)
        self.fresh()

    def fresh(self):
        """Forget what earlier requests left behind. Subtests start from here."""
        fake_gssapi.reset()
        FakeHost.made, FakeHost.replies, FakeHost.failures = [], [OK], []
        FakeHost.refusals, FakeHost.sockets, FakeHost.noted = [], [], None
        FakeHost.watched = []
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


class Handshaken(socket.socket):
    """What the fake identity hands back for a connection: the connection, with
    a handshake that is over as soon as it is asked for, or that ends the way
    the test says."""
    ends = noted = None

    def do_handshake(self):
        if self.noted is not None:
            self.noted.append("the handshake")
        if self.ends:
            raise self.ends


class FakeIdentity:
    """Stands in for the relay's certificates: hands out itself as the TLS
    context, answers no handshake, and says what it was asked. `handshake` is
    how the handshake ends, and `taking` how taking the connection over does,
    where a test wants either to fail. `noted` is a list that is told each
    step."""

    def __init__(self, mod, admit=True, error=None, handshake=None, taking=None, noted=None):
        self.mod, self.admit, self.error = mod, admit, error
        self.handshake, self.taking, self.noted = handshake, taking, noted
        self.asked, self.wrapped = [], []

    def context_for(self, host):
        self.asked.append(host)
        if self.noted is not None:
            self.noted.append("a certificate is made")
        if self.error:
            raise self.mod.RelayIdentityError(self.error)
        return self

    def wrap_socket(self, conn, server_side=False, do_handshake_on_connect=True):
        self.wrapped.append(server_side)
        assert not do_handshake_on_connect, "the handshake has to be a step of its own"
        # As TLS does it: the connection is taken over, and the socket it came
        # in is left empty.
        waits = conn.gettimeout()
        taken = Handshaken(fileno=conn.detach())
        if self.taking:
            taken.close()
            raise self.taking
        taken.settimeout(waits)
        taken.ends, taken.noted = self.handshake, self.noted
        return taken

    def admits(self, _tls):
        return self.admit


class FakePlace:
    """Stands in for a caller's place on the port: notes what it is told, and
    says the place went to another caller from the step the test names."""

    def __init__(self, noted, gone_from=None):
        self.noted, self.gone_from, self.told, self.sock = noted, gone_from, 0, None

    def _answer(self, what):
        self.noted.append(what)
        self.told += 1
        return self.gone_from is None or self.told < self.gone_from

    def waits(self, sock):
        assert sock.fileno() >= 0, "the connection is no longer in this socket, so it cannot be ended"
        self.sock = sock
        return self._answer("waited for")

    def kept(self):
        # The listener may end the connection it was last told of until it
        # hears this. A socket closed before that could by then be another's.
        assert self.sock is None or self.sock.fileno() >= 0, "closed before its place was told"
        self.sock = None
        return self._answer("kept")


def tls_error(kind, reason, said):
    """An error as TLS raises it, with the short name it carries."""
    error = kind(1, "[SSL: %s] %s (_ssl.c:1001)" % (reason, said))
    error.reason = reason
    return error


class TheConnect(Hermetic):
    """`_BrowserRelay.open`: what the port accepts before any tunnel exists."""

    def relay(self, identity=None, suffix=REALM):
        identity = identity or FakeIdentity(self.mod)
        return self.mod._BrowserRelay(identity, "the-context", suffix, verbose=True), identity

    def connect(self, raw, identity=None, suffix=REALM, place=None):
        relay, identity = self.relay(identity, suffix)
        tunnels = []

        def serve(server):
            tunnels.append(relay.open(server, place))
            if tunnels[0] is not None:
                tunnels[0].conn.close()         # nothing more is asked through it here

        out, error = self.exchange(raw, serve)
        self.assertIsNone(error)
        return out, identity, tunnels[0]

    def live(self, relay, place=None):
        """A connection the test talks over step by step, as a browser does
        once its CONNECT has been answered."""
        browser, server = tcp_pair()
        self.addCleanup(browser.close)
        done = []

        def run():
            done.append(relay.open(server, place))
            if done[0] is None:
                server.close()

        t = threading.Thread(target=run)
        t.start()
        self.addCleanup(lambda: [tunnel.conn.close() for tunnel in done if tunnel])
        self.addCleanup(server.close)
        self.addCleanup(t.join, 5)
        return browser, t, done

    def noting(self, **how):
        """A relay whose steps are noted in one list in the order they happen:
        what it does for a caller, and what it tells the caller's place."""
        noted = []
        FakeHost.noted = noted
        relay, _identity = self.relay(FakeIdentity(self.mod, noted=noted, **how))
        return relay, noted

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

        def dial(host, port, wait, conn, place):
            asked.append((host, port))
            return relay_end

        real = self.mod._dial
        self.mod._dial = dial
        self.addCleanup(setattr, self.mod, "_dial", real)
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

    def test_no_more_hosts_are_remembered_than_so_many(self):
        # The names are the caller's to choose, and nobody knows it yet.
        real = self.mod._SITES
        self.mod._SITES = 3
        self.addCleanup(setattr, self.mod, "_SITES", real)
        relay, _identity = self.relay()

        def passed_through(name):
            FakeHost.refusals = [untrusted("self-signed certificate")]
            self.far_side()
            browser, t, _done = self.live(relay)
            browser.sendall(b"CONNECT %s.example.internal:443 HTTP/1.1\r\n\r\n" % name.encode())
            self.assertEqual(self.GRANTED, read_head(browser))
            browser.close()
            t.join(5)

        for name in "abcd":
            passed_through(name)
        self.assertEqual(["b", "c", "d"], [host.split(".")[0] for host, _port in relay._unread])
        made = len(FakeHost.made)
        passed_through("d")
        self.assertEqual(made, len(FakeHost.made), "one that is remembered is not asked again")
        passed_through("a")
        self.assertEqual(made + 1, len(FakeHost.made), "one that was let go of is")

        # One that is asked again because its time is over counts from then on.
        self.assertEqual(["c", "d", "a"], [host.split(".")[0] for host, _port in relay._unread])
        host = ("c.example.internal", 443)
        relay._unread[host] = (0, relay._unread[host][1])
        passed_through("c")
        passed_through("e")
        self.assertEqual(["a", "c", "e"], [host.split(".")[0] for host, _port in relay._unread])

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
        # After Cancel, Firefox shows none and does not ask again, and the
        # installer cannot change that. So the page says first what can.
        self.assertLess(page.index(b"Authentication Decisions"), page.index(b"installer"))
        t.join(5)
        self.assertEqual([None], done)
        self.assertEqual([], FakeHost.made[0].requests, "nothing of the request reached the host")
        self.assertEqual(1, FakeHost.made[0].closes)
        self.assertEqual([], fake_gssapi.contexts)
        self.assertIn("showed no certificate", self.logged[-1])

    def test_nothing_is_kept_of_what_a_browser_without_the_certificate_asks(self):
        # Measured before this was so: a request of 250 long headers made the
        # relay hold 16 MiB for each caller that sent one and left it there.
        relay, _identity = self.relay(FakeIdentity(self.mod, admit=False))
        browser, t, _done = self.live(relay)
        browser.sendall(b"CONNECT app.example.internal:443 HTTP/1.1\r\n\r\n")
        self.assertEqual(self.GRANTED, read_head(browser))
        header = b"X-Pad: " + b"a" * 60000 + b"\r\n"
        tracemalloc.start()
        self.addCleanup(tracemalloc.stop)
        browser.sendall(b"GET / HTTP/1.1\r\n")
        for _ in range(200):                                # 12 MB of them
            browser.sendall(header)
        browser.sendall(b"\r\n")
        self.assertTrue(read_head(browser).startswith(b"HTTP/1.1 403 "), "and it is told why")
        t.join(5)
        _now, most = tracemalloc.get_traced_memory()
        self.assertLess(most, 1 << 20, "held at most, in bytes")

    def test_a_request_without_an_end_is_not_read_without_an_end(self):
        relay, _identity = self.relay(FakeIdentity(self.mod, admit=False))
        head = b"GET / HTTP/1.1\r\n" + b"X-Pad: a\r\n" * 300
        for what, asked in {"more headers than are read": head + b"\r\n",
                            "it closed before the end": head[:200]}.items():
            with self.subTest(what):
                self.fresh()
                rd = self.mod._HttpReader(None)
                rd.buf.extend(asked)
                rd.conn = type("Closed", (), {"recv": lambda _self, _n: b""})()
                if asked.endswith(b"\r\n\r\n"):
                    with self.assertRaises(ValueError):
                        self.mod._drop_head(rd)
                else:
                    self.assertFalse(self.mod._drop_head(rd), "nobody is there to be told")

    def test_a_name_the_relay_cannot_sign_for_gets_no_tunnel(self):
        out, identity, tunnel = self.connect(
            b"CONNECT app.example.internal:443 HTTP/1.1\r\n\r\n",
            identity=FakeIdentity(self.mod, error="the authority does not sign for it"))
        self.assertTrue(out.startswith(b"HTTP/1.1 502 "), out)
        self.assertIn(b"does not sign", out)
        self.assertEqual(([], None), (identity.wrapped, tunnel))
        self.assertEqual(1, FakeHost.made[0].closes)

    # -- what the log holds of a handshake --------------------------------------

    GRANTED = b"HTTP/1.1 200 Connection established\r\n\r\n"

    def test_a_caller_that_leaves_its_handshake_leaves_no_line(self):
        # A browser does it on every page: asked for a certificate, it drops
        # the handshake and comes back with the certificate in hand. And any
        # account on the machine can begin a handshake and leave, as often as
        # it likes. Each way of leaving is here as it arrives from TLS.
        left = {
            "its connection ended, as TLS names that when told an end is an end":
                dict(handshake=tls_error(ssl.SSLZeroReturnError, "ZERO_RETURN",
                                         "TLS/SSL connection has been closed (EOF)")),
            "its connection ended, as TLS names that otherwise":
                dict(handshake=tls_error(ssl.SSLEOFError, "UNEXPECTED_EOF_WHILE_READING",
                                         "EOF occurred in violation of protocol")),
            "it was reset":
                dict(handshake=ConnectionResetError(errno.ECONNRESET, "Connection reset by peer")),
            "nothing came for the whole wait":
                dict(handshake=socket.timeout("The handshake operation timed out")),
            "it was reset before TLS had the connection":
                dict(taking=ConnectionResetError(errno.ECONNRESET, "Connection reset by peer")),
            "it was reset before TLS had the connection, with bytes sent":
                dict(taking=ssl.SSLError(errno.ENOTCONN, "Closed before TLS handshake with data "
                                                         "in recv buffer.")),
        }
        for how, ends in left.items():
            with self.subTest(how):
                self.fresh()
                out, _identity, tunnel = self.connect(
                    b"CONNECT app.example.internal:443 HTTP/1.1\r\n\r\n",
                    identity=FakeIdentity(self.mod, **ends))
                self.assertEqual((self.GRANTED, None), (out, tunnel))
                self.assertEqual([], self.logged)
                self.assertEqual(1, FakeHost.made[0].closes, "the host is let go of")

    def test_a_caller_that_leaves_after_it_without_a_request_leaves_none_either(self):
        # Firefox opens spare connections ahead of its requests and lets go
        # of one that is asked for a certificate, sometimes with the handshake
        # done. Nobody was refused anything then.
        for what, sent in {"it asked for nothing": b"",
                           "it left in the middle of asking": self.get()[:40]}.items():
            with self.subTest(what):
                self.fresh()
                relay, _identity = self.relay(FakeIdentity(self.mod, admit=False))
                browser, t, done = self.live(relay)
                browser.sendall(b"CONNECT app.example.internal:443 HTTP/1.1\r\n\r\n")
                self.assertEqual(self.GRANTED, read_head(browser))
                browser.sendall(sent)
                browser.close()
                t.join(5)
                self.assertEqual(([None], []), (done, self.logged))

    def test_a_handshake_one_side_refuses_leaves_one(self):
        refused = {
            "the caller does not trust the relay's certificate":
                tls_error(ssl.SSLError, "TLSV1_ALERT_UNKNOWN_CA", "tlsv1 alert unknown ca"),
            "the caller showed a certificate that is not the one served here":
                tls_error(ssl.SSLCertVerificationError, "CERTIFICATE_VERIFY_FAILED",
                          "certificate verify failed: self-signed certificate"),
            "the caller sent something that is no handshake":
                tls_error(ssl.SSLError, "HTTP_REQUEST", "http request"),
        }
        for how, ends in refused.items():
            with self.subTest(how):
                self.fresh()
                out, _identity, tunnel = self.connect(
                    b"CONNECT app.example.internal:443 HTTP/1.1\r\n\r\n",
                    identity=FakeIdentity(self.mod, handshake=ends))
                self.assertEqual((self.GRANTED, None), (out, tunnel))
                self.assertEqual(["browser: the handshake for app.example.internal was refused: "
                                  + ends.reason], self.logged)
                self.assertEqual(1, FakeHost.made[0].closes)

    def test_an_error_that_is_neither_is_not_passed_over(self):
        relay, _identity = self.relay(FakeIdentity(
            self.mod, handshake=OSError(errno.EBADF, "Bad file descriptor")))
        _out, error = self.exchange(b"CONNECT app.example.internal:443 HTTP/1.1\r\n\r\n", relay.open)
        self.assertIsInstance(error, OSError)
        self.assertEqual(errno.EBADF, error.errno)
        self.assertEqual(1, FakeHost.made[0].closes)

    # -- whose place the listener may give to a new caller -----------------------
    #
    # When every place on the port is taken, the listener ends a caller it is
    # only waiting for. So this is where it is said, step by step, whether a
    # caller is being waited for. The first wait, for the CONNECT, is said by
    # the listener itself.

    def test_a_caller_is_waited_for_until_it_has_shown_the_certificate(self):
        relay, noted = self.noting()
        place = FakePlace(noted)
        browser, t, done = self.live(relay, place)
        browser.sendall(b"CONNECT app.example.internal:443 HTTP/1.1\r\n\r\n")
        self.assertEqual(self.GRANTED, read_head(browser))
        t.join(5)
        self.assertIsNotNone(done[0])
        self.assertEqual(["kept", "the host is reached", "kept", "a certificate is made",
                          "waited for", "the handshake", "kept"], noted,
                         "and once it has shown the certificate it is never waited for again")
        self.assertEqual([(done[0].conn.fileno(), place)], FakeHost.watched,
                         "its host is reached with an eye on it (see TheWayToAHost)")

    def test_a_caller_that_shows_no_certificate_is_waited_for_to_its_end(self):
        relay, noted = self.noting(admit=False)
        browser, t, done = self.live(relay, FakePlace(noted))
        browser.sendall(b"CONNECT app.example.internal:443 HTTP/1.1\r\n\r\n")
        self.assertEqual(self.GRANTED, read_head(browser))
        browser.sendall(self.get())
        self.assertTrue(read_head(browser).startswith(b"HTTP/1.1 403 "))
        t.join(5)
        self.assertEqual([None], done)
        self.assertEqual(["kept", "the host is reached", "kept", "a certificate is made",
                          "waited for", "the handshake", "kept",
                          "the host is let go of", "waited for", "kept"], noted,
                         "and no host is held for it while it is")

    def test_a_tunnel_passed_through_unread_is_waited_for_from_its_last_byte_on(self):
        # Nobody can be asked who is at the browser's end of such a tunnel.
        FakeHost.refusals = [untrusted("self-signed certificate")]
        host_end, _asked = self.far_side()
        relay, noted = self.noting()
        browser, t, done = self.live(relay, FakePlace(noted))
        browser.sendall(b"CONNECT pve.example.internal:8006 HTTP/1.1\r\n\r\n")
        self.assertEqual(self.GRANTED, read_head(browser))
        browser.sendall(b"hello")
        self.assertEqual(b"hello", read_exactly(host_end, 5))
        host_end.sendall(b"certificate")
        self.assertEqual(b"certificate", read_exactly(browser, 11))
        browser.close()
        t.join(5)
        self.assertEqual([None], done)
        self.assertEqual(["kept", "the host is reached", "the host is let go of"], noted[:3])
        self.assertEqual(["waited for"] * (len(noted) - 4) + ["kept"], noted[3:],
                         "and kept is said when its connection is closed")
        self.assertGreaterEqual(len(noted), 7, "waited for again each time bytes went through")

    def test_a_caller_that_left_while_its_host_was_reached_is_over(self):
        def on_the_way_to_the_host():
            FakeHost.refusals = [self.mod._CallerLeft()]

        def on_the_way_to_a_host_passed_through_unread():
            FakeHost.refusals = [untrusted("self-signed certificate")]

            def dial(host, port, wait, conn, place):
                raise self.mod._CallerLeft()

            real = self.mod._dial
            self.mod._dial = dial
            self.addCleanup(setattr, self.mod, "_dial", real)

        for left in (on_the_way_to_the_host, on_the_way_to_a_host_passed_through_unread):
            for verbose in (False, True):
                with self.subTest(left.__name__, verbose=verbose):
                    self.fresh()
                    left()
                    relay, identity = self.relay()
                    relay.verbose = verbose
                    noted = []
                    out, error = self.exchange(b"CONNECT app.example.internal:443 HTTP/1.1\r\n\r\n",
                                               lambda conn: relay.handle(conn, FakePlace(noted)))
                    self.assertEqual((b"", None), (out, error), "nothing is said to nobody")
                    self.assertEqual(([], []), (identity.asked, identity.wrapped),
                                     "no certificate is made and no handshake answered")
                    self.assertEqual("kept", noted[-1], "its place is told of the end")
                    said = [line for line in self.logged if "passed through unread" not in line]
                    self.assertEqual(["browser: connection ended: the caller did not wait for "
                                      "its host to be reached"] if verbose else [], said,
                                     "which is no event")

    def test_a_caller_whose_place_went_to_a_new_one_goes_no_further(self):
        # (the step its place went at, what it had been sent, what had been done for it)
        for gone_from, sent, done_for_it in (
                (1, b"", []),
                (2, b"", ["the host is reached", "the host is let go of"]),
                (3, self.GRANTED, ["the host is reached", "a certificate is made",
                                   "the host is let go of"]),
                (4, self.GRANTED, ["the host is reached", "a certificate is made",
                                   "the handshake", "the host is let go of"])):
            with self.subTest(gone_from=gone_from):
                self.fresh()
                noted = []
                FakeHost.noted = noted
                out, _identity, tunnel = self.connect(
                    b"CONNECT app.example.internal:443 HTTP/1.1\r\n\r\n",
                    identity=FakeIdentity(self.mod, noted=noted),
                    place=FakePlace(noted, gone_from))
                self.assertEqual((sent, None), (out, tunnel))
                self.assertEqual(done_for_it,
                                 [step for step in noted if step not in ("kept", "waited for")])
                self.assertEqual([], self.logged, "which is the listener's to say, and not here")

    def test_a_caller_without_the_certificate_whose_place_went_is_told_nothing_more(self):
        relay, noted = self.noting(admit=False)
        browser, t, done = self.live(relay, FakePlace(noted, gone_from=5))
        browser.sendall(b"CONNECT app.example.internal:443 HTTP/1.1\r\n\r\n")
        self.assertEqual(self.GRANTED, read_head(browser))
        self.assertEqual(b"", read_head(browser), "its request is not waited for any more")
        t.join(5)
        self.assertEqual([None], done)


WHERE_THE_RELAY_RUNS = unittest.skipIf(
    os.name == "nt",
    "a caller is ended, and a reach watched, the way the systems the relay runs on do it, "
    "and it never runs on Windows")


@WHERE_THE_RELAY_RUNS
class ThePlaces(Hermetic):
    """`_serve_places`: who is served when every place on the port is taken.

    Any account on the machine can open connections to the port and leave them
    alone. Measured before this was so: with every place taken that way, the
    browser was refused until they went away."""

    def setUp(self):
        super().setUp()
        self.place_of = {}              # the port a caller connected from -> its place
        self.a_caller_has(0)            # what it does have is the subject of two tests below

    def a_caller_has(self, seconds):
        """For what it is waited for, before it can be ended."""
        self.addCleanup(setattr, self.mod, "_GIVE_WAY_AFTER", self.mod._GIVE_WAY_AFTER)
        self.mod._GIVE_WAY_AFTER = seconds

    def port(self, limit, handler=None):
        """A listener with this many places. Returns its port."""
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(16)

        def serve():
            try:
                self.mod._serve_places(srv, handler or self.shows_itself, limit)
            except OSError:
                pass                    # the test is over and closed the listener

        def stop():
            try:
                srv.shutdown(socket.SHUT_RDWR)          # ends the accept it sits in
            except OSError:
                pass
            srv.close()

        threading.Thread(target=serve, daemon=True).start()
        self.addCleanup(stop)
        return srv.getsockname()[1]

    def shows_itself(self, conn, place):
        """The simplest caller there is. Until it has sent something it is only
        waited for. Its first bytes show who it is, and from then on it is
        answered until it leaves."""
        self.place_of[conn.getpeername()[1]] = place
        try:
            conn.settimeout(60)         # longer than a caller here waits for anything
            said = conn.recv(100)
            if said and place.kept():
                while said:
                    conn.sendall(b"served " + said)
                    said = conn.recv(100)
        except OSError:
            pass
        finally:
            place.kept()
            conn.close()

    def never_shows_itself(self, conn, place):
        """A caller that cannot be asked who it is, as at the end of a tunnel
        passed through unread: it is waited for from its last byte on."""
        try:
            conn.settimeout(60)
            said = conn.recv(100)
            while said and place.waits(conn):
                conn.sendall(b"passed " + said)
                said = conn.recv(100)
        except OSError:
            pass
        finally:
            place.kept()
            conn.close()

    def caller(self, port):
        s = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.addCleanup(s.close)
        return s

    def say(self, caller, words):
        """Send, and return the answer: `served` or `passed` and the words."""
        caller.sendall(words)
        return read_exactly(caller, 7 + len(words))

    def everything(self, caller):
        got = b""
        while True:
            chunk = caller.recv(65536)
            if not chunk:
                return got
            got += chunk

    def test_a_caller_that_is_only_waited_for_gives_its_place_to_a_new_one(self):
        port = self.port(2)
        first, second = self.caller(port), self.caller(port)
        third = self.caller(port)
        self.assertEqual(b"served hello", self.say(third, b"hello"))
        self.assertEqual(b"", first.recv(100), "the one waited for longest was ended")
        self.assertEqual(b"served still here", self.say(second, b"still here"))

    def test_a_caller_that_was_ended_is_told_so_the_next_time_it_asks(self):
        port = self.port(1)
        first = self.caller(port)
        second = self.caller(port)
        self.assertEqual(b"served x", self.say(second, b"x"))
        self.assertEqual(b"", first.recv(100))
        gone = self.place_of[first.getsockname()[1]]
        here = self.place_of[second.getsockname()[1]]
        self.assertEqual((False, False), (gone.kept(), gone.waits(first)),
                         "so its handler does nothing more for it")
        self.assertTrue(here.kept())

    def test_a_caller_that_has_shown_who_it_is_keeps_its_place(self):
        port = self.port(2)
        known = [self.caller(port), self.caller(port)]
        for caller in known:
            self.assertEqual(b"served me", self.say(caller, b"me"))
        told = self.everything(self.caller(port))
        self.assertTrue(told.startswith(b"HTTP/1.1 503 "), told)
        self.assertIn(b"this port serves 2 connections at once and all are in use", told)
        for caller in known:
            self.assertEqual(b"served again", self.say(caller, b"again"))
        self.assertEqual([], self.logged, "nobody was ended")

        # And a place that comes free is given to the next caller as it is.
        known[0].close()
        for _ in range(200):
            new = self.caller(port)
            try:
                if self.say(new, b"new") == b"served new":
                    break
            except OSError:
                pass
            time.sleep(0.01)            # the one that left is not gone from the listener yet
        else:
            self.fail("the place of a caller that left was not given to a new one")
        self.assertEqual(b"served still", self.say(known[1], b"still"))
        self.assertEqual([], self.logged)

    # Measured before the next two were so: 300 callers at a time, each asking for
    # a name nobody had asked for, filled the port with callers that waited for a
    # certificate to be made and could not be ended. The one caller that could be
    # was the browser, in its handshake. It was served 0 times of 64.

    def test_a_caller_has_a_moment_from_its_last_byte_on_before_it_can_be_ended(self):
        self.a_caller_has(0.5)
        port = self.port(1, self.never_shows_itself)
        first = self.caller(port)
        time.sleep(0.3)
        spoke = time.monotonic()
        self.assertEqual(b"passed 1", self.say(first, b"1"))
        second = self.caller(port)
        self.assertEqual(b"", first.recv(100))
        self.assertGreaterEqual(time.monotonic() - spoke, 0.5)
        self.assertEqual(b"passed 2", self.say(second, b"2"))

    def test_a_place_that_comes_free_is_waited_for_and_nobody_is_ended(self):
        self.a_caller_has(60)
        port = self.port(2)
        known, shaking_hands = self.caller(port), self.caller(port)
        self.assertEqual(b"served me", self.say(known, b"me"))
        leaves = threading.Timer(0.3, known.close)
        self.addCleanup(leaves.join)
        leaves.start()
        self.assertEqual(b"served new", self.say(self.caller(port), b"new"))
        self.assertEqual(b"served still here", self.say(shaking_hands, b"still here"))
        self.assertEqual([], self.logged)

    def test_the_one_waited_for_longest_goes_first(self):
        port = self.port(3, self.never_shows_itself)
        a, b, c = self.caller(port), self.caller(port), self.caller(port)
        for caller in (a, b, c, a):             # so the one heard from last is the first
            self.assertEqual(b"passed 1", self.say(caller, b"1"))
        d = self.caller(port)
        self.assertEqual(b"", b.recv(100))
        e = self.caller(port)
        self.assertEqual(b"", c.recv(100))
        self.assertEqual(b"passed 2", self.say(a, b"2"), "and not the one that came first")
        for caller in (d, e):
            self.assertEqual(b"passed here", self.say(caller, b"here"))

    def test_places_are_neither_lost_nor_made_over_many_rounds(self):
        port = self.port(3, self.never_shows_itself)
        callers = [self.caller(port) for _ in range(3)]
        for _ in range(60):
            callers.append(self.caller(port))
            self.assertEqual(b"passed in", self.say(callers[-1], b"in"))
            self.assertEqual(b"", callers[-4].recv(100))
        for caller in callers[-3:]:
            self.assertEqual(b"passed here", self.say(caller, b"here"))

    def test_that_callers_were_ended_is_said_once_and_then_once_in_a_while(self):
        # Whoever can end callers at will must not get a line in the log for each.
        real = self.mod._GIVE_WAY_SAID
        self.mod._GIVE_WAY_SAID = 0.5
        self.addCleanup(setattr, self.mod, "_GIVE_WAY_SAID", real)
        port = self.port(1, self.never_shows_itself)
        callers = [self.caller(port)]

        def one_more():
            callers.append(self.caller(port))
            self.assertEqual(b"passed in", self.say(callers[-1], b"in"))
            self.assertEqual(b"", callers[-2].recv(100))

        for _ in range(3):
            one_more()
        self.assertEqual(1, len(self.logged), self.logged)
        for said in ("all 1 places were taken", "had not shown who they are", "this one: 1."):
            self.assertIn(said, self.logged[0])
        # The two after the first are said when the time has come, with no caller to say it for.
        time.sleep(0.9)
        self.assertEqual(2, len(self.logged), self.logged)
        self.assertIn("this one: 2.", self.logged[1])
        one_more()
        time.sleep(0.9)
        self.assertEqual(3, len(self.logged), self.logged)
        self.assertIn("this one: 1.", self.logged[2])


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
        block = src[src.index("def _serve_places"):src.index("def _pump")]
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


def client_hello(name):
    """The first bytes of a real handshake for this name."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    out = ssl.MemoryBIO()
    half = ctx.wrap_bio(ssl.MemoryBIO(), out, server_hostname=name)
    try:
        half.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()


class NoHost:
    """A connection to a host that nothing is asked of."""
    sock = None

    def close(self):
        pass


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

    # -- what it keeps for the hosts it answers for ---------------------------------
    #
    # A certificate is made for any name in the realm, before the caller has
    # shown who it is and whether or not a host has that name. So the names are
    # anybody's to choose, as many as they like. Measured before this was so:
    # each new name left 33 KiB in memory and three files, for as long as the
    # relay ran.

    def test_what_it_keeps_does_not_grow_with_what_it_is_asked_for(self):
        identity, _crt, _key = self.identity()
        real = self.mod._SITES
        self.assertEqual(256, real, "the hosts SECURITY.md says it keeps a certificate ready for")
        self.mod._SITES = 3
        self.addCleanup(setattr, self.mod, "_SITES", real)

        def kept_for(name):
            return identity.context_for(name + ".example.internal")

        a, _b, c = kept_for("a"), kept_for("b"), kept_for("c")
        self.assertIs(a, kept_for("a"))                     # used again
        kept_for("d")
        self.assertEqual(["c", "a", "d"], [name.split(".")[0] for name in identity._made],
                         "the one unused longest was let go")
        self.assertIs(a, kept_for("a"))
        self.assertIs(c, kept_for("c"))
        for n in range(6):
            kept_for("made-up-%d" % n)
        self.assertEqual(3, len(identity._made))
        # A host that was let go gets a certificate like the first when it is asked for again.
        ended = self.handshake(kept_for("a"), "a.example.internal",
                               os.path.join(self.dir, "root.crt"))
        self.assertEqual((("DNS", "a.example.internal"),),
                         ended["client"].getpeercert()["subjectAltName"])

    def test_a_certificate_is_made_again_a_day_before_it_ends(self):
        identity, _crt, _key = self.identity()
        real, later = self.mod.time, [0]
        self.mod.time = types.SimpleNamespace(time=lambda: time.time() + later[0])
        self.addCleanup(setattr, self.mod, "time", real)
        first = identity.context_for(HOST)
        later[0] = 6 * 86400 - 60
        self.assertIs(first, identity.context_for(HOST))
        later[0] = 6 * 86400 + 60
        self.assertIsNot(first, identity.context_for(HOST))

    def test_a_host_that_has_one_does_not_wait_while_another_is_made(self):
        # They are made one at a time, and for any name a caller thinks of.
        identity, _crt, _key = self.identity()
        there = identity.context_for(HOST)
        real, signed = self.mod._openssl, []
        being_made, go_on = threading.Event(), threading.Event()

        def takes_long(args, stdin=None):
            if args[0] == "x509":
                signed.append(args)
                being_made.set()
                go_on.wait(20)
            return real(args, stdin)

        self.mod._openssl = takes_long
        self.addCleanup(setattr, self.mod, "_openssl", real)
        self.addCleanup(go_on.set)
        got = {"new": [], "there": []}

        def ask(host, into):
            t = threading.Thread(target=lambda: got[into].append(identity.context_for(host)),
                                 daemon=True)
            t.start()
            return t

        first = ask("new.example.internal", "new")
        self.assertTrue(being_made.wait(10))
        second = ask("new.example.internal", "new")
        ask(HOST, "there").join(5)
        self.assertEqual([there], got["there"])
        self.assertEqual([], got["new"])

        go_on.set()
        first.join(20)
        second.join(20)
        self.assertEqual(2, len(got["new"]))
        self.assertIs(got["new"][0], got["new"][1])
        self.assertEqual(1, len(signed), "it is made once for all who ask in the meantime")

    def test_no_file_is_kept_for_a_host(self):
        identity, crt, key = self.identity()
        there = sorted(os.listdir(identity.work))
        self.assertEqual(["site.cnf", "site.csr", "site.key"], there)

        context = identity.context_for(HOST)
        self.assertEqual(there, sorted(os.listdir(identity.work)))
        ended = self.handshake(context, HOST, os.path.join(self.dir, "root.crt"), client=(crt, key))
        self.assertTrue(identity.admits(ended["server"]), "and it answers without them")

        # Nor for a name it signed and then found it may not answer for.
        with self.assertRaises(self.mod.RelayIdentityError):
            identity.context_for("www.example.com")
        self.assertEqual(there, sorted(os.listdir(identity.work)))

        # Nor when signing stops half way.
        real = self.mod._openssl

        def stops_half_way(args, stdin=None):
            if args[0] == "x509":
                pathlib.Path(args[args.index("-out") + 1]).write_text("half a certificate")
                raise self.mod.RelayIdentityError("openssl x509 failed: no space left on device")
            return real(args, stdin)

        self.mod._openssl = stops_half_way
        self.addCleanup(setattr, self.mod, "_openssl", real)
        with self.assertRaises(self.mod.RelayIdentityError):
            identity.context_for("new.example.internal")
        self.assertEqual(there, sorted(os.listdir(identity.work)))
        self.assertNotIn("new.example.internal", identity._made)

    # -- what its log holds of a handshake, with real TLS ---------------------------

    def meets(self, identity, caller):
        """One caller from its CONNECT on, met by the relay with its real
        certificates and no host behind them. `caller` is handed the connection
        once its tunnel is granted. Returns once the relay is done with it."""
        relay = self.mod._BrowserRelay(identity, None, REALM)
        relay._reach = lambda host, port, conn, place: (NoHost(), None)
        browser, server = tcp_pair()
        self.addCleanup(browser.close)
        self.addCleanup(server.close)
        t = threading.Thread(target=relay.handle, args=(server,))
        t.start()
        self.addCleanup(t.join, 10)
        browser.sendall(b"CONNECT " + HOST.encode() + b":443 HTTP/1.1\r\n\r\n")
        self.assertEqual(b"HTTP/1.1 200 Connection established\r\n\r\n", read_head(browser))
        caller(browser)
        t.join(10)
        self.assertFalse(t.is_alive(), "the relay is done with a caller that left")

    def asked_for_a_certificate(self, browser):
        """Begin a handshake and take all of the relay's side of it, which asks
        for a certificate."""
        browser.sendall(client_hello(HOST))
        self.assertTrue(browser.recv(65536))
        browser.settimeout(0.3)
        try:
            while browser.recv(65536):
                pass
        except socket.timeout:
            pass

    def test_a_caller_that_leaves_its_handshake_leaves_no_line(self):
        identity, _crt, _key = self.identity()

        def at_once(browser):
            browser.close()

        def after_part_of_a_hello(browser):
            browser.sendall(client_hello(HOST)[:20])
            browser.close()

        def once_asked_for_a_certificate(browser):      # what a browser does
            self.asked_for_a_certificate(browser)
            browser.close()

        def with_a_reset(browser):
            self.asked_for_a_certificate(browser)
            browser.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            browser.close()

        for leaves in (at_once, after_part_of_a_hello, once_asked_for_a_certificate, with_a_reset):
            with self.subTest(leaves.__name__):
                self.logged = []
                self.meets(identity, leaves)
                self.assertEqual([], self.logged)

    def test_a_caller_that_leaves_after_it_without_a_request_leaves_none_either(self):
        identity, _crt, _key = self.identity()

        def done(browser):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.load_verify_locations(os.path.join(self.dir, "root.crt"))
            return ctx.wrap_socket(browser, server_hostname=HOST)

        def at_once(browser):
            done(browser).close()

        def with_the_closing_message(browser):
            tls = done(browser)
            try:
                tls.unwrap()
            except OSError:                     # the relay sends none back
                pass
            tls.close()

        def with_a_reset(browser):
            tls = done(browser)
            tls.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            tls.close()

        for leaves in (at_once, with_the_closing_message, with_a_reset):
            with self.subTest(leaves.__name__):
                self.logged = []
                self.meets(identity, leaves)
                self.assertEqual([], self.logged)

    def test_a_handshake_one_side_refuses_leaves_one(self):
        identity, _crt, _key = self.identity()
        root = os.path.join(self.dir, "root.crt")
        stranger = self_signed(self.tmp, "stranger", usage="clientAuth")

        def shaking_hands(trusted, shows=None):
            def caller(browser):
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.load_verify_locations(trusted)
                if shows:
                    ctx.load_cert_chain(*shows)
                try:
                    tls = ctx.wrap_socket(browser, server_hostname=HOST)
                except (ssl.SSLError, OSError):
                    return
                try:
                    tls.recv(1)                 # where a refusal by the relay arrives
                except (ssl.SSLError, OSError):
                    pass
                finally:
                    tls.close()
            return caller

        def speaking_no_tls(browser):
            browser.sendall(b"GET / HTTP/1.1\r\nHost: " + HOST.encode() + b"\r\n\r\n")
            try:
                while browser.recv(65536):
                    pass
            except OSError:
                pass

        refused = {"the caller does not trust the relay's certificate": shaking_hands(stranger[0]),
                   "the caller shows another certificate": shaking_hands(root, shows=stranger),
                   "the caller sends something that is no handshake": speaking_no_tls}
        for how, caller in refused.items():
            with self.subTest(how):
                self.logged = []
                self.meets(identity, caller)
                self.assertEqual(1, len(self.logged), self.logged)
                self.assertIn("browser: the handshake for %s was refused: " % HOST, self.logged[0])


@NEEDS_OPENSSL
class TheWayToAHost(unittest.TestCase):
    """`_dial` and `_dial_tls`: how the relay reaches a host for a caller that
    has not shown who it is. A host may take all the time the relay has for
    it, so the way there keeps an eye on the caller and ends when it does.

    Measured before this was so: 256 callers that asked for a host which takes
    a connection and then says nothing kept the browser out for 19 seconds,
    and could be sent again as often as wanted."""

    @classmethod
    def setUpClass(cls):
        cls.mod = load_bridge()

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        # The caller, the relay's end of its connection, and its place.
        self.caller, self.conn = tcp_pair()
        self.addCleanup(self.caller.close)
        self.addCleanup(self.conn.close)
        self.place = self.mod._Place()

    def listener(self, room=8):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(room)
        self.addCleanup(srv.close)
        return srv

    def takes_no_connection(self):
        """The address of a host that does not even take a connection: a
        listener with no room left, whose next callers the system leaves
        waiting."""
        srv = self.listener(0)
        first = socket.create_connection(srv.getsockname(), timeout=5)
        self.addCleanup(first.close)
        next_one = socket.socket()
        self.addCleanup(next_one.close)
        next_one.setblocking(False)
        next_one.connect_ex(srv.getsockname())
        if select.select([], [next_one], [], 0.3)[1]:
            self.skipTest("this system takes a connection for a listener that has no room for it")
        return srv.getsockname()

    def tls_host(self, crt, key):
        """A host that answers a handshake with this certificate and then
        sends back what it is sent. Returns its port."""
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, key)
        srv = self.listener()

        def serve():
            while True:
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return                      # the test is over
                try:
                    conn.settimeout(10)
                    tls = ctx.wrap_socket(conn, server_side=True)
                    tls.sendall(tls.recv(100))
                    conn = tls
                except (ssl.SSLError, OSError):
                    pass
                finally:
                    conn.close()

        threading.Thread(target=serve, daemon=True).start()
        return srv.getsockname()[1]

    def trusting(self, crt):
        """The context the relay reaches hosts with, as serve_browser_port makes it."""
        return ssl.create_default_context(cafile=crt)

    def named(self, name, addresses, noted=None):
        """Have this name, and no other, looked up as these addresses."""
        def looked_up(host, port, *_rest):
            self.assertEqual((name, 443), (host, port))
            if noted is not None:
                noted.append("the name is looked up")
            return [(family, socket.SOCK_STREAM, 6, "", address) for family, address in addresses]

        real = socket.getaddrinfo
        socket.getaddrinfo = looked_up
        self.addCleanup(setattr, socket, "getaddrinfo", real)

    def outcome(self, way, *args):
        """What `way(*args)` returned or raised, and the seconds it took. It
        runs in a thread of its own, so that one without an end fails its test
        and does not hold up the run."""
        came_of_it = []

        def go():
            try:
                came_of_it.append(way(*args))
            except Exception as exc:
                came_of_it.append(exc)

        began = time.monotonic()
        t = threading.Thread(target=go, daemon=True)
        t.start()
        t.join(5)
        self.assertFalse(t.is_alive(), "it goes on without an end")
        return came_of_it[0], time.monotonic() - began

    def stops(self, reach):
        """Run `reach(conn, place)` once for each way a caller stops waiting
        for its host, a moment after it began."""
        places = self.mod._Places()
        self.addCleanup(setattr, self.mod, "_GIVE_WAY_AFTER", self.mod._GIVE_WAY_AFTER)
        self.mod._GIVE_WAY_AFTER = 0

        def leaves(caller):
            caller.close()

        def is_ended_for_a_new_caller(_caller):
            self.assertTrue(places.give_way(), "it is one that can be ended")

        def says_something_before_it_has_its_answer(caller):
            caller.sendall(b"GET / HTTP/1.1\r\n")

        for way in (leaves, is_ended_for_a_new_caller, says_something_before_it_has_its_answer):
            with self.subTest(way.__name__):
                caller, conn = tcp_pair()
                self.addCleanup(caller.close)
                self.addCleanup(conn.close)
                place = self.mod._Place(places)
                later = threading.Timer(0.2, way, (caller,))
                later.start()
                self.addCleanup(later.join)
                ended, took = self.outcome(reach, conn, place)
                place.kept()
                self.assertIsInstance(ended, self.mod._CallerLeft)
                self.assertGreater(took, 0.1, "it stopped when the caller did")

    # -- the connection ---------------------------------------------------------

    def test_it_connects_as_a_plain_connect_does(self):
        srv = self.listener()
        sock = self.mod._dial("127.0.0.1", srv.getsockname()[1], 5, self.conn, self.place)
        self.addCleanup(sock.close)
        far, _ = srv.accept()
        self.addCleanup(far.close)
        self.assertEqual(0, sock.gettimeout(), "whoever asked for it sets its own waits")
        self.assertTrue(sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY),
                        "an answer is not held back for an acknowledgement")
        sock.settimeout(5)
        far.settimeout(5)
        sock.sendall(b"over")
        self.assertEqual(b"over", read_exactly(far, 4))

    def test_a_port_nobody_listens_on_is_said_as_it_is(self):
        gone = self.listener()
        port = gone.getsockname()[1]
        gone.close()
        with self.assertRaises(ConnectionRefusedError):
            self.mod._dial("127.0.0.1", port, 5, self.conn, self.place)

    def test_the_next_address_of_a_name_is_tried_when_one_fails(self):
        srv, gone = self.listener(), self.listener()
        answers, nobody = srv.getsockname(), gone.getsockname()
        gone.close()
        silent = self.takes_no_connection()
        name, inet = "many.example.internal", socket.AF_INET
        for what, bad in {"nobody listens there": (inet, nobody),
                          "nothing comes back from there": (inet, silent),
                          "this system has no such kind of address": (9999, answers)}.items():
            with self.subTest(what):
                self.named(name, [bad, (inet, answers)])
                sock = self.mod._dial(name, 443, 0.3, self.conn, self.place)
                self.addCleanup(sock.close)
                self.assertEqual(answers, sock.getpeername())

        # When none answers, the last one's reason is the one given.
        for addresses, reason in (([(inet, silent), (inet, nobody)], ConnectionRefusedError),
                                  ([(inet, nobody), (inet, silent)], socket.timeout),
                                  ([], OSError)):
            with self.subTest(reason.__name__):
                self.named(name, addresses)
                with self.assertRaises(reason):
                    self.mod._dial(name, 443, 0.3, self.conn, self.place)

    def test_a_caller_is_not_waited_for_while_the_name_is_looked_up(self):
        # The system does the looking up, and ending the caller would not stop
        # that: its place would not come free.
        srv, name = self.listener(), "app.example.internal"
        address = (socket.AF_INET, srv.getsockname())
        noted = []
        self.named(name, [address], noted)
        self.mod._dial(name, 443, 5, self.conn, FakePlace(noted)).close()
        self.assertEqual(["kept", "the name is looked up", "waited for"], noted)

        for gone_from, steps in ((1, ["kept"]),
                                 (2, ["kept", "the name is looked up", "waited for"])):
            with self.subTest("its place went", gone_from=gone_from):
                noted.clear()
                with self.assertRaises(self.mod._CallerLeft):
                    self.mod._dial(name, 443, 5, self.conn, FakePlace(noted, gone_from))
                self.assertEqual(steps, noted)
        srv.settimeout(0.2)
        srv.accept()[0].close()                 # the first caller's, whose place it kept
        with self.assertRaises(socket.timeout):
            srv.accept()                        # and nobody connected for the other two

    def test_a_host_that_takes_no_connection_is_waited_for_as_long_as_said(self):
        host, port = self.takes_no_connection()
        ended, took = self.outcome(self.mod._dial, host, port, 0.4, self.conn, self.place)
        self.assertIsInstance(ended, socket.timeout)
        self.assertGreater(took, 0.3)

    def test_it_ends_with_the_caller_while_the_host_takes_no_connection(self):
        host, port = self.takes_no_connection()
        self.stops(lambda conn, place: self.mod._dial(host, port, 30, conn, place))

    # -- the handshake on top of it ---------------------------------------------

    def test_a_host_is_reached_with_its_certificate_checked(self):
        crt, key = self_signed(self.tmp, "host")
        port = self.tls_host(crt, key)
        tls = self.mod._dial_tls("localhost", port, self.trusting(crt), 5, self.conn, self.place)
        self.addCleanup(tls.close)
        self.assertEqual((("DNS", "localhost"),), tls.getpeercert()["subjectAltName"])
        tls.settimeout(5)
        tls.sendall(b"over the handshake")
        self.assertEqual(b"over the handshake", read_exactly(tls, 18))

    def test_what_is_wrong_with_a_hosts_certificate_is_said_as_tls_says_it(self):
        # Which is what the relay goes by when it hands a tunnel on unread.
        host = self_signed(self.tmp, "host")
        other = self_signed(self.tmp, "other")
        misnamed = self_signed(self.tmp, "misnamed", valid_for="elsewhere.localhost")
        wrong = {"nobody here trusts it": (self.tls_host(*host), other[0], "self.signed"),
                 "it names another host": (self.tls_host(*misnamed), misnamed[0], "ostname mismatch")}
        for what, (port, trusted, said) in wrong.items():
            with self.subTest(what):
                with self.assertRaises(ssl.SSLCertVerificationError) as refused:
                    self.mod._dial_tls("localhost", port, self.trusting(trusted), 5, self.conn,
                                       self.place)
                self.assertRegex(refused.exception.verify_message, said)

    def test_a_host_that_speaks_no_tls_is_an_error_of_tls_and_not_of_its_certificate(self):
        # So the relay takes it for a host it cannot reach, and never for one
        # to hand a tunnel on to.
        plain = self.listener()

        def serve():
            conn, _ = plain.accept()
            conn.settimeout(10)
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            conn.close()

        threading.Thread(target=serve, daemon=True).start()
        with self.assertRaises(ssl.SSLError) as refused:
            self.mod._dial_tls("127.0.0.1", plain.getsockname()[1], ssl.create_default_context(),
                               5, self.conn, self.place)
        self.assertNotIsInstance(refused.exception, ssl.SSLCertVerificationError)

    def test_a_host_that_does_not_answer_the_handshake_is_waited_for_as_long_as_said(self):
        silent = self.listener()            # takes the connection and says nothing
        ended, took = self.outcome(self.mod._dial_tls, "127.0.0.1", silent.getsockname()[1],
                                   ssl.create_default_context(), 0.4, self.conn, self.place)
        self.assertIsInstance(ended, socket.timeout)
        self.assertGreater(took, 0.3)

    def test_it_ends_with_the_caller_while_the_host_does_not_answer_the_handshake(self):
        silent = self.listener()
        self.stops(lambda conn, place: self.mod._dial_tls(
            "127.0.0.1", silent.getsockname()[1], ssl.create_default_context(), 30, conn, place))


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

    # Any account can also open every place the port has. One that only sits on
    # a place gives it to a new caller. One that showed the certificate keeps it.

    def test_callers_that_sit_on_every_place_do_not_keep_the_browser_out(self):
        # The three places a caller can sit in without the certificate: with its
        # tunnel granted and no handshake, with the handshake done and no
        # request, and with nothing sent at all.
        granted, _target = self.connect(self.relay_port, self.host_port)
        shaken, _target = self.tunnel(self.relay_port, self.host_port, certificate=False)
        silent = socket.create_connection(("127.0.0.1", self.relay_port), timeout=20)
        self.addCleanup(silent.close)
        time.sleep(0.3)             # by now the relay waits for each of the three
        idle = [granted, shaken, silent]
        for _ in range(253):
            s = socket.create_connection(("127.0.0.1", self.relay_port), timeout=20)
            self.addCleanup(s.close)
            idle.append(s)

        for path in (b"/one", b"/two", b"/three"):
            tls, target = self.tunnel(self.relay_port, self.host_port)
            tls.sendall(b"GET " + path + b" HTTP/1.1\r\nHost: " + target + b"\r\n\r\n")
            self.assertTrue(self.answer(tls).endswith(b"hello from " + path))

        ended = []
        for at, s in enumerate(idle):
            s.setblocking(False)
            try:
                if s.recv(1) == b"":
                    ended.append(at)
            except (BlockingIOError, ssl.SSLWantReadError):
                pass
        self.assertEqual([0, 1, 2], ended,
                         "one was ended for each: those that had been waited for longest")

    def test_callers_whose_host_does_not_answer_do_not_keep_the_browser_out(self):
        # A caller can sit on a place without sitting still: it asks for a host
        # that takes its connection and then says nothing, and the relay waits
        # for that host on its behalf.
        silent = socket.socket()
        silent.bind(("127.0.0.1", 0))
        silent.listen(300)
        self.addCleanup(silent.close)
        target = b"localhost:%d" % silent.getsockname()[1]
        asking = []
        for at in range(256):
            s = socket.create_connection(("127.0.0.1", self.relay_port), timeout=20)
            self.addCleanup(s.close)
            s.sendall(b"CONNECT " + target + b" HTTP/1.1\r\nHost: " + target + b"\r\n\r\n")
            asking.append(s)
            if at < 3:
                time.sleep(0.1)     # so it is certain which three have waited longest
        time.sleep(0.5)             # by now the relay is reaching the host for each of them

        for path in (b"/one", b"/two", b"/three"):
            tls, target = self.tunnel(self.relay_port, self.host_port)
            tls.sendall(b"GET " + path + b" HTTP/1.1\r\nHost: " + target + b"\r\n\r\n")
            self.assertTrue(self.answer(tls).endswith(b"hello from " + path))

        ended = []
        for at, s in enumerate(asking):
            s.setblocking(False)
            try:
                if s.recv(1) == b"":
                    ended.append(at)
            except BlockingIOError:
                pass
        self.assertEqual([0, 1, 2], ended, "one was ended for each, and told nothing")

    def test_one_more_than_it_serves_at_once_is_told_so_when_all_showed_the_certificate(self):
        held = [self.tunnel(self.relay_port, self.host_port) for _ in range(256)]

        def served(tunnels):
            for tls, target in tunnels:
                tls.sendall(b"GET /kept HTTP/1.1\r\nHost: " + target + b"\r\n\r\n")
                self.assertTrue(self.answer(tls).endswith(b"hello from /kept"))

        served(held)            # so the relay has seen the certificate on every one
        late = socket.create_connection(("127.0.0.1", self.relay_port), timeout=20)
        self.addCleanup(late.close)
        self.assertTrue(self.answer(late).startswith(b"HTTP/1.1 503 "))
        served(held)            # and nobody was ended for the one more
        held.pop()[0].close()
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
