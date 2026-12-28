#!/usr/bin/env python3
"""mcp-krb-bridge - stdio <-> Streamable-HTTP MCP bridge with Kerberos (SPNEGO) SSO.

Claude Code cannot speak HTTP Negotiate to a Kerberized MCP server; this bridge
can. Claude Code runs it as a plain stdio MCP server, and every JSON-RPC message
is forwarded to the remote endpoint with an `Authorization: Negotiate` header
minted from the Kerberos ticket the user already holds from logging in to a
FreeIPA-enrolled machine. No passwords, no API keys, no per-dev secrets.

Usage:
    mcp-krb-bridge https://mcp.example.internal/mcp [--ca /path/to/ca.pem]

Dependencies:
    Linux:   python3 + python3-gssapi (both already present on ipa-client machines)
    macOS:   python3 + `pip install gssapi` (the wheel links the system
             GSS.framework, the same Heimdal behind kinit, so both read one
             credential cache; nothing is bundled)
    Windows: python3 + `pip install pyspnego` (uses the native SSPI of the login session)

Environment:
    MCP_KRB_NOAUTH=1   skip the Authorization header entirely (local testing only)

Behavior notes:
  - A fresh SPNEGO token is minted per HTTP request (after the first request the
    HTTP/host service ticket is cached in the ccache, so this is local crypto,
    not a KDC round trip).
  - Streamable HTTP sessions (Mcp-Session-Id) are tracked; if the server loses
    the session (HTTP 404), the bridge transparently re-initializes and retries.
  - SSE-encoded POST responses are parsed and each event is forwarded, so
    progress notifications during long tool calls work.
  - Unsolicited server->client push (the standalone GET stream) is not opened;
    plain tool servers do not need it.
"""

import argparse
import atexit
import base64
import collections
import errno
import hmac
import json
import os
import select
import shutil
import ssl
import sys
import threading
import time
import hashlib
import http.client
import re
import signal
import socket
import stat
import struct
import subprocess
import tempfile
import unicodedata
import xml.etree.ElementTree as ET
from urllib.parse import quote, unquote, urlsplit


def log(*parts):
    print('[mcp-krb-bridge]', *parts, file=sys.stderr, flush=True)


NOAUTH = os.environ.get('MCP_KRB_NOAUTH') == '1'

# --- Kerberos token minting -------------------------------------------------
if NOAUTH:
    def check_credentials():
        pass

    def negotiate_header(host):
        return None
else:
    try:
        import gssapi

        _SPNEGO_OID = gssapi.OID.from_int_seq('1.3.6.1.5.5.2')
        # Explicitly without delegate_to_peer: never forward the user's TGT to the
        # server, so a compromised server cannot impersonate the user onward. This
        # equals python-gssapi's safe default; stated explicitly for auditability.
        #
        # SECURITY.md [CL1], and this stopped being belt-and-braces the day
        # [D1] shipped. Enabling on-behalf-of forwarding requires workstation
        # tickets to be forwardable, and a forwardable ticket is exactly what a
        # client would need in order to hand over a TGT instead of the narrow
        # evidence credential.
        #
        # The server refuses a forwarded TGT (delegation.is_narrow_evidence), so
        # a client that did this would be denied rather than quietly widening
        # what the server can reach. That is the server's guarantee, not ours.
        # This list is how the shipped client stays on the right side of the line
        # in the first place: adding delegate_to_peer here would turn every user
        # of this bridge into the case the server has to reject. A test asserts
        # it is absent, in the declared flags and on the context actually built.
        _INIT_FLAGS = [gssapi.RequirementFlag.mutual_authentication,
                       gssapi.RequirementFlag.out_of_sequence_detection]

        def check_credentials():
            gssapi.Credentials(usage='initiate')

        def negotiate_header(host):
            name = gssapi.Name('HTTP@' + host, gssapi.NameType.hostbased_service)
            ctx = gssapi.SecurityContext(name=name, usage='initiate', mech=_SPNEGO_OID,
                                         flags=_INIT_FLAGS)
            return 'Negotiate ' + base64.b64encode(ctx.step()).decode()

    except ImportError:
        try:
            import spnego

            def check_credentials():
                pass  # SSPI draws from the interactive logon session

            def negotiate_header(host):
                ctx = spnego.client(hostname=host, service='HTTP')
                return 'Negotiate ' + base64.b64encode(ctx.step()).decode()

        except ImportError:
            log('missing Kerberos support: install python3-gssapi (Linux), '
                'run `pip install gssapi` (macOS), '
                'or `pip install pyspnego` (Windows)')
            sys.exit(2)


class Bridge:
    def __init__(self, url, cafile=None):
        u = urlsplit(url)
        if u.scheme not in ('http', 'https'):
            sys.exit('mcp-krb-bridge: URL must be http:// or https://')
        self.https = u.scheme == 'https'
        self.host = u.hostname
        if not self.https and self.host not in ('localhost', '127.0.0.1', '::1'):
            sys.exit('mcp-krb-bridge: refusing http:// to a non-local host. Use https://.')
        self.port = u.port or (443 if self.https else 80)
        self.path = u.path or '/'
        if u.query:
            self.path += '?' + u.query
        self.ssl_ctx = ssl.create_default_context(cafile=cafile) if self.https else None
        self.session_id = None
        self.protocol_version = None
        self.init_request = None        # raw initialize message, replayed if the session dies
        self.initialized_note = None    # raw notifications/initialized, replayed after re-init
        self.generation = 0             # bumped on every successful session recovery
        self.out_lock = threading.Lock()
        self.recover_lock = threading.Lock()

    # --- plumbing -----------------------------------------------------------

    def _connect(self):
        if self.https:
            return http.client.HTTPSConnection(self.host, self.port, context=self.ssl_ctx)
        return http.client.HTTPConnection(self.host, self.port)

    def _post(self, raw):
        headers = {
            'Content-Type': 'application/json',
            'Accept': 'application/json, text/event-stream',
        }
        auth = negotiate_header(self.host)
        if auth:
            headers['Authorization'] = auth
        if self.session_id:
            headers['Mcp-Session-Id'] = self.session_id
        if self.protocol_version:
            headers['MCP-Protocol-Version'] = self.protocol_version
        conn = self._connect()
        conn.request('POST', self.path, body=raw.encode('utf-8'), headers=headers)
        return conn, conn.getresponse()

    def _emit(self, text):
        with self.out_lock:
            sys.stdout.write(text + '\n')
            sys.stdout.flush()

    def _emit_error(self, msg_id, message):
        if msg_id is None:
            log('error (notification, nothing to answer):', message)
            return
        self._emit(json.dumps({'jsonrpc': '2.0', 'id': msg_id,
                               'error': {'code': -32000, 'message': message}}))

    def _forward_body(self, body, emit):
        """Parse one JSON-RPC payload from the server; emit it as a single line."""
        try:
            obj = json.loads(body)
        except ValueError:
            log('dropping non-JSON payload from server:', body[:200])
            return
        # Sniff the negotiated protocol version off any initialize result.
        if isinstance(obj, dict):
            result = obj.get('result')
            if isinstance(result, dict) and 'protocolVersion' in result:
                self.protocol_version = result['protocolVersion']
        if emit:
            self._emit(json.dumps(obj, separators=(',', ':')))

    def _consume_sse(self, resp, emit):
        """Forward every `data:` event on an SSE response until the server closes it."""
        data_lines = []
        while True:
            line = resp.readline()
            if not line:
                break
            line = line.decode('utf-8', 'replace').rstrip('\r\n')
            if line == '':
                if data_lines:
                    self._forward_body('\n'.join(data_lines), emit)
                    data_lines = []
            elif line.startswith(':'):
                continue  # SSE keepalive comment
            elif line.startswith('data:'):
                chunk = line[5:]
                if chunk.startswith(' '):
                    chunk = chunk[1:]
                data_lines.append(chunk)
            # event:/id:/retry: fields carry nothing we need
        if data_lines:
            self._forward_body('\n'.join(data_lines), emit)

    def _read_response(self, resp, emit):
        ctype = (resp.getheader('Content-Type') or '').split(';')[0].strip().lower()
        if ctype == 'text/event-stream':
            self._consume_sse(resp, emit)
        else:
            body = resp.read().decode('utf-8', 'replace')
            if body.strip():
                self._forward_body(body, emit)

    # --- request lifecycle --------------------------------------------------

    def handle(self, raw):
        try:
            msg = json.loads(raw)
        except ValueError:
            log('dropping non-JSON stdin line:', raw[:200])
            return
        method = msg.get('method') if isinstance(msg, dict) else None
        msg_id = msg.get('id') if isinstance(msg, dict) else None
        if method == 'initialize':
            self.init_request = raw
        elif method == 'notifications/initialized':
            self.initialized_note = raw
        try:
            self._roundtrip(raw, msg_id, method)
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            log('transport error:', exc)
            self._emit_error(msg_id, 'bridge transport error: %s' % exc)
        except Exception as exc:  # gssapi/spnego failures land here
            log('error:', exc)
            self._emit_error(msg_id, 'bridge error: %s' % exc)

    def _roundtrip(self, raw, msg_id, method, allow_recover=True):
        generation = self.generation
        conn, resp = self._post(raw)
        try:
            sid = resp.getheader('Mcp-Session-Id')
            if sid:
                self.session_id = sid
            status = resp.status
            if status in (202, 204):
                resp.read()
                return
            if status == 404 and self.session_id and allow_recover and method != 'initialize':
                resp.read()
                log('session lost (HTTP 404) - re-initializing')
                self._recover_session(generation)
                self._roundtrip(raw, msg_id, method, allow_recover=False)
                return
            if status == 401:
                resp.read()
                hint = ('Kerberos authentication rejected (HTTP 401). Check `klist`; '
                        'if the ticket is missing or expired run `kinit` (or log in '
                        'again), then reconnect this MCP server.')
                log(hint)
                self._emit_error(msg_id, hint)
                return
            if status < 200 or status >= 300:
                body = resp.read().decode('utf-8', 'replace')[:300]
                self._emit_error(msg_id, 'HTTP %s from MCP server: %s' % (status, body))
                return
            self._read_response(resp, emit=True)
        finally:
            conn.close()

    def _recover_session(self, seen_generation):
        with self.recover_lock:
            if self.generation != seen_generation:
                return  # another thread already recovered the session
            if not self.init_request:
                raise RuntimeError('cannot recover session: no cached initialize request')
            self.session_id = None
            conn, resp = self._post(self.init_request)
            try:
                sid = resp.getheader('Mcp-Session-Id')
                if sid:
                    self.session_id = sid
                if resp.status != 200:
                    raise RuntimeError('re-initialize failed: HTTP %s' % resp.status)
                self._read_response(resp, emit=False)  # swallow: client already initialized
            finally:
                conn.close()
            if self.initialized_note:
                conn, resp = self._post(self.initialized_note)
                try:
                    resp.read()
                finally:
                    conn.close()
            self.generation += 1
            log('session re-established (%s)' % (self.session_id or 'stateless'))

    def close(self):
        """Best-effort session teardown on shutdown."""
        if not self.session_id:
            return
        try:
            headers = {'Mcp-Session-Id': self.session_id}
            auth = negotiate_header(self.host)
            if auth:
                headers['Authorization'] = auth
            conn = self._connect()
            conn.request('DELETE', self.path, headers=headers)
            conn.getresponse().read()
            conn.close()
        except Exception:
            pass



# ---------------------------------------------------------------------------
# Fetching a file, for content that must arrive byte-exact.
#
# An MCP tool cannot deliver such a file: every tool result is text bound for a
# context window, and a model reproducing a source file will occasionally
# reformat it or lose a trailing newline. Invisible in prose, a silent
# corruption in code. So the bytes are fetched here and never reach the model.
#
# Both the URL and the destination arrive from model output, so every default
# is restrictive. See SECURITY.md.
# ---------------------------------------------------------------------------

DEFAULT_MAX_BYTES = 8 * 1024 * 1024
_WINDOWS_PATH = re.compile(r'^[A-Za-z]:[\\/]')


class FetchRefused(Exception):
    """Policy said no. Exit 5, never write anything."""


def _realm_suffix():
    """Default host allowlist: the Kerberos realm, lowercased, as a domain."""
    try:
        with open('/etc/krb5.conf', encoding='utf-8', errors='replace') as fh:
            for line in fh:
                if 'default_realm' in line and '=' in line:
                    return '.' + line.split('=', 1)[1].strip().lower()
    except OSError:
        pass
    return None


def _check_url(url, host_suffix):
    u = urlsplit(url)
    if u.scheme != 'https':
        raise FetchRefused('refusing %s:// - a Negotiate header in cleartext is '
                           'observable. Use https://.' % (u.scheme or 'empty'))
    if not u.hostname:
        raise FetchRefused('no host in URL')
    host = u.hostname.lower()
    if host_suffix and not (host == host_suffix.lstrip('.') or host.endswith(host_suffix)):
        raise FetchRefused('host %s is outside the allowed suffix %s. Pass '
                           '--allow-host-suffix to widen it deliberately.' % (host, host_suffix))
    return u


def _check_dest(dest, force, allow_outside):
    # A path shaped like C:\... reaches a WSL process as an ordinary relative
    # filename, colon and backslashes included, and creates a file by that
    # literal name while exiting 0. Refuse it rather than write nowhere.
    #
    # Only off native Windows, where such a path is simply correct. The hazard
    # is the WSL boundary, not the syntax, and refusing it on Windows would
    # reject every absolute path the platform has.
    if os.name != 'nt' and _WINDOWS_PATH.match(dest):
        raise FetchRefused('%s looks like a Windows path. Inside WSL that creates a '
                           'file named literally that, in the current directory. Use a '
                           'relative path, or translate it with `wslpath -u`.' % dest)
    parent = os.path.dirname(os.path.abspath(dest)) or '.'
    if not os.path.isdir(parent):
        raise FetchRefused('no such directory: %s' % parent)
    if not allow_outside:
        cwd = os.path.realpath(os.getcwd())
        real_parent = os.path.realpath(parent)
        if real_parent != cwd and not real_parent.startswith(cwd + os.sep):
            raise FetchRefused('%s is outside the working directory. Pass '
                               '--allow-outside if that is deliberate.' % dest)
    if os.path.islink(dest):
        raise FetchRefused('%s is a symlink; refusing to write through it' % dest)
    if os.path.isdir(dest):
        raise FetchRefused('%s is a directory' % dest)
    if os.path.exists(dest) and not force:
        raise FetchRefused('%s exists; pass --force to overwrite' % dest)
    return parent


def _open_response(url, cafile=None, host_suffix=None):
    """Policy, then one GET, then the status checks. Returns (conn, resp, path).

    Split out from fetch_to_file so that serving over a socket can stream the
    same single response instead of repeating the request. Fetching a URL twice
    to describe it once would make the digest a claim about a response nobody
    received."""
    u = _check_url(url, host_suffix)
    ctx = ssl.create_default_context(cafile=cafile)
    conn = http.client.HTTPSConnection(u.hostname, u.port or 443, context=ctx)
    path = u.path or '/'
    if u.query:
        path += '?' + u.query
    headers = {'Accept': '*/*'}
    auth = negotiate_header(u.hostname)
    if auth:
        headers['Authorization'] = auth
    try:
        conn.request('GET', path, headers=headers)
        resp = conn.getresponse()

        # http.client does not follow redirects, and that immunity is
        # deliberate: forwarding an Authorization header across a cross-origin
        # redirect is a class with a long CVE history. Refuse rather than
        # reimplement it.
        if 300 <= resp.status < 400:
            raise FetchRefused('refusing to follow a %d redirect to %r. Fetch the '
                               'final URL directly.' % (resp.status, resp.getheader('Location')))
        if resp.status != 200:
            body = resp.read(512)
            raise RuntimeError('HTTP %d from %s%s: %s' % (resp.status, u.hostname, path,
                                                          body[:200].decode('utf-8', 'replace')))
    except Exception:
        conn.close()
        raise
    return conn, resp, path


def _stream(resp, sink, max_bytes, sha256=None):
    """Feed the body to sink in chunks. Returns (bytes, hexdigest).

    max_bytes is enforced here, as the bytes arrive, so every caller gets the
    cap whether it is writing a file or filling a socket."""
    digest = hashlib.sha256()
    total = 0
    while True:
        chunk = resp.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise FetchRefused('response exceeds the %d byte limit' % max_bytes)
        digest.update(chunk)
        sink(chunk)
    got = digest.hexdigest()
    if sha256 and got != sha256.lower().replace(':', ''):
        raise ValueError('sha256 mismatch\n  expected %s\n  got      %s' % (sha256, got))
    return total, got


def fetch_to_file(url, dest, sha256=None, max_bytes=DEFAULT_MAX_BYTES,
                  force=False, allow_outside=False, cafile=None,
                  host_suffix=None):
    """SPNEGO GET of one URL, written to dest. Returns (bytes, hexdigest).

    Writes through a temporary file in the destination directory and renames
    only after the hash checks out, so "appears on disk" and "is complete" are
    the same event."""
    _check_url(url, host_suffix)                 # before a single packet moves
    parent = _check_dest(dest, force, allow_outside)
    conn, resp, _path = _open_response(url, cafile=cafile, host_suffix=host_suffix)

    tmp_fd, tmp_name = tempfile.mkstemp(prefix='.krb-fetch-', dir=parent)
    try:
        total, got = _stream(resp, lambda b: os.write(tmp_fd, b), max_bytes, sha256)
        os.close(tmp_fd); tmp_fd = None
        os.replace(tmp_name, dest)      # atomic on POSIX and Windows
        tmp_name = None
        return total, got
    finally:
        if tmp_fd is not None:
            os.close(tmp_fd)
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        conn.close()


# ---------------------------------------------------------------------------
# Sending a file or folder, the other direction from --fetch.
#
# Plain WebDAV (PROPFIND, MKCOL, PUT), so it works with any realm host that
# speaks it and knows nothing about any one server. The URL arrives from model
# output as often as --fetch's does, so it meets the same rules: https only,
# realm hosts only, no redirects. A write adds two of its own. Nothing is
# written over unless the caller said so, and a run is a success only once the
# server has been asked what it now holds and has answered with every name and
# size that was sent.
# ---------------------------------------------------------------------------

_DAV = '{DAV:}'


class PutMismatch(Exception):
    """The server does not hold what was sent. Exit 4."""


def _check_put_url(url, host_suffix):
    u = _check_url(url, host_suffix)
    if u.query or u.fragment:
        raise FetchRefused('a folder URL has no query or fragment: %s' % url)
    return u


def _put_name(name, where):
    """A local name as it is sent and compared. NFC, because macOS stores names
    decomposed and a server that keeps them composed would otherwise report a
    different name for the same file."""
    try:
        name.encode('utf-8')
    except UnicodeEncodeError:
        raise FetchRefused('a name in %s is not valid UTF-8, so no URL can carry it: %r'
                           % (where, name))
    return unicodedata.normalize('NFC', name)


def _put_plan(source):
    """What the send consists of, settled before a single packet moves.

    Returns (name, folders, files): the name it takes at the destination, the
    folders in creation order, and (path, local path, size) per file, every path
    relative to the destination. A symlink anywhere is refused rather than
    followed: what it points at may sit outside the folder the caller named, and
    that is how a file nobody chose gets published."""
    if os.name != 'nt' and _WINDOWS_PATH.match(source):
        raise FetchRefused('%s looks like a Windows path, which names nothing inside '
                           'WSL. Use a relative path, or translate it with `wslpath -u`.'
                           % source)
    root = os.path.abspath(source)
    if os.path.islink(root):
        raise FetchRefused('%s is a symlink; refusing to send through it' % source)
    name = _put_name(os.path.basename(root), source)
    if not name:
        raise FetchRefused('%s has no name to give it at the destination' % source)
    folders, files = [], []

    def walk(path, rel):
        with os.scandir(path) as it:
            entries = sorted(it, key=lambda e: e.name)
        for e in entries:
            child = rel + '/' + _put_name(e.name, path)
            if e.is_symlink():
                raise FetchRefused('%s is a symlink; refusing to send through it' % e.path)
            if e.is_dir(follow_symlinks=False):
                folders.append(child)
                walk(e.path, child)
            elif e.is_file(follow_symlinks=False):
                files.append((child, e.path, e.stat(follow_symlinks=False).st_size))
            else:
                raise FetchRefused('%s is neither a file nor a folder' % e.path)

    try:
        if os.path.isdir(root):
            folders.append(name)
            walk(root, name)
        elif os.path.isfile(root):
            files.append((name, root, os.path.getsize(root)))
        else:
            raise FetchRefused('no such file or folder: %s' % source)
    except OSError as exc:
        raise FetchRefused('cannot read %s: %s' % (source, exc))
    return name, folders, files


def _file_chunks(path, size):
    """The planned number of bytes, from disk, without holding the file in
    memory. A file that shrinks under the send cannot honour the Content-Length
    already promised, so that ends the run here."""
    left = size
    with open(path, 'rb') as fh:
        while left:
            chunk = fh.read(min(left, 65536))
            if not chunk:
                raise PutMismatch('%s shrank while it was being sent' % path)
            left -= len(chunk)
            yield chunk


class _Dav:
    """One host, one connection and one set of cookies for the whole run.

    The cookies are what keep a run to one session on a server that opens a
    session per authenticated request, as Nextcloud does: without them a folder
    of sixty files leaves sixty sessions behind. A fresh Negotiate header still
    goes on every request, so nothing depends on a cookie being honoured, and a
    plain dict is enough because the run never talks to a second host. Not
    urllib's cookie machinery: this file keeps urllib.request out on purpose,
    because it follows redirects."""

    def __init__(self, url, cafile=None):
        u = urlsplit(url)
        self.host, self.port = u.hostname, u.port or 443
        self.context = ssl.create_default_context(cafile=cafile)
        self.cookies = {}
        self.conn = None

    def close(self):
        if self.conn is not None:
            self.conn.close()
            self.conn = None

    def _keep_cookies(self, resp):
        for key, value in resp.getheaders():
            if key.lower() != 'set-cookie':
                continue
            pair, _, attributes = value.partition(';')
            name, _, content = pair.strip().partition('=')
            if 'max-age=0' in attributes.lower() or content == 'deleted':
                self.cookies.pop(name, None)
            elif name:
                self.cookies[name] = content

    def request(self, method, path, chunks=None, headers=None):
        """One request, returning (status, body). `chunks` is a function giving
        a fresh iterable of the request body, so a keep-alive connection the
        server dropped between requests can be retried once."""
        sent = {'User-Agent': 'krb-put'}
        sent.update(headers or {})
        if self.cookies:
            sent['Cookie'] = '; '.join('%s=%s' % c for c in self.cookies.items())
        for attempt in (1, 2):
            auth = negotiate_header(self.host)
            if auth:
                sent['Authorization'] = auth
            if self.conn is None:
                self.conn = http.client.HTTPSConnection(self.host, self.port,
                                                        context=self.context, timeout=600)
            try:
                self.conn.request(method, path, body=chunks() if chunks else None,
                                  headers=sent)
                resp = self.conn.getresponse()
                body = resp.read()
                break
            except (http.client.RemoteDisconnected, BrokenPipeError, ConnectionResetError):
                self.close()
                if attempt == 2:
                    raise
        self._keep_cookies(resp)
        if 300 <= resp.status < 400:
            raise FetchRefused('refusing to follow a %d redirect from %s %s'
                               % (resp.status, method, unquote(path)))
        return resp.status, body


def _dav_entries(xml_body):
    """[(path, is_folder, size or None)] from a 207 multistatus body, paths
    decoded. Only properties the server answered 200 for are believed: a
    property listed as missing is not a size of nothing."""
    entries = []
    for response in ET.fromstring(xml_body).findall(_DAV + 'response'):
        href = response.findtext(_DAV + 'href') or ''
        is_folder, size = False, None
        for propstat in response.findall(_DAV + 'propstat'):
            if ' 200 ' not in (propstat.findtext(_DAV + 'status') or '') + ' ':
                continue
            prop = propstat.find(_DAV + 'prop')
            if prop is None:
                continue
            if prop.find(_DAV + 'resourcetype/' + _DAV + 'collection') is not None:
                is_folder = True
            length = (prop.findtext(_DAV + 'getcontentlength') or '').strip()
            if length.isdigit():
                size = int(length)
        entries.append((unquote(urlsplit(href).path).rstrip('/'), is_folder, size))
    return entries


def _dav_path(base, rel):
    return base + '/'.join(quote(part, safe='') for part in rel.split('/'))


def _put_verify(dav, base, folders, files):
    """Ask the server what it holds, folder by folder, and compare every name
    and size with what was sent. Names it holds beyond those are left out of the
    comparison: with --replace they are the rest of a folder that already had
    something in it."""
    wanted = {}
    for rel in folders:
        parent, _, leaf = rel.rpartition('/')
        wanted.setdefault(parent, {})[leaf] = None
        wanted.setdefault(rel, {})          # an empty folder still has to be there
    for rel, _path, size in files:
        parent, _, leaf = rel.rpartition('/')
        wanted.setdefault(parent, {})[leaf] = size

    wrong = []
    for parent, expected in wanted.items():
        path = _dav_path(base, parent) + '/' if parent else base
        # No request body: an empty PROPFIND asks for all properties (RFC 4918
        # 9.1), and it is what survives a relay that forwards bodies only for
        # the methods that normally have one.
        status, body = dav.request('PROPFIND', path, headers={'Depth': '1'})
        if status != 207:
            wrong.append('%s: HTTP %d when listing it' % (parent or 'the destination', status))
            continue
        own = unquote(path).rstrip('/')
        held = {}
        for entry, is_folder, size in _dav_entries(body):
            if entry != own:
                held[unicodedata.normalize('NFC', entry.rpartition('/')[2])] = (is_folder, size)
        for leaf, size in expected.items():
            name = parent + '/' + leaf if parent else leaf
            got = held.get(leaf)
            if got is None:
                wrong.append('%s: not there' % name)
            elif size is None and not got[0]:
                wrong.append('%s: is not a folder' % name)
            elif size is not None and got[1] != size:
                wrong.append('%s: %d bytes sent, server says %s' % (name, size, got[1]))
    if wrong:
        raise PutMismatch('the server does not hold what was sent:\n  '
                          + '\n  '.join(wrong[:20])
                          + ('\n  and %d more' % (len(wrong) - 20) if len(wrong) > 20 else ''))


def put_tree(plan, url, replace=False, cafile=None):
    """Send a plan from _put_plan into the WebDAV folder at url, then check it.
    Returns (files, folders, bytes)."""
    name, folders, files = plan
    u = urlsplit(url)
    # The URL may arrive with its path encoded or not; existing escapes stay.
    base = quote(u.path.rstrip('/') + '/', safe="/%:@!$&'()*+,;=")
    dav = _Dav(url, cafile)
    try:
        # The destination must already be a folder. A typing mistake in a URL
        # has to fail here, not quietly grow a tree somewhere nobody looks.
        status, body = dav.request('PROPFIND', base, headers={'Depth': '0'})
        if status != 207:
            raise RuntimeError('HTTP %d for the destination %s' % (status, unquote(base)))
        if not any(is_folder for _p, is_folder, _s in _dav_entries(body)):
            raise FetchRefused('the destination %s is not a folder' % unquote(base))

        status, _body = dav.request('PROPFIND', _dav_path(base, name), headers={'Depth': '0'})
        if status == 207 and not replace:
            raise FetchRefused('%s already exists there; pass --replace to write over it' % name)
        if status not in (207, 404):
            raise RuntimeError('HTTP %d when looking for %s' % (status, name))

        for rel in folders:
            status, _body = dav.request('MKCOL', _dav_path(base, rel) + '/')
            if status != 201 and not (status == 405 and replace):
                raise RuntimeError('HTTP %d creating the folder %s' % (status, rel))
        sent = 0
        for done, (rel, path, size) in enumerate(files):
            status, _body = dav.request('PUT', _dav_path(base, rel),
                                        chunks=lambda: _file_chunks(path, size),
                                        headers={'Content-Length': str(size)})
            if status not in (201, 204):
                raise RuntimeError('HTTP %d sending %s, after %d of %d files. What was sent '
                                   'stays there, and --replace sends it all again.'
                                   % (status, rel, done, len(files)))
            sent += size
        _put_verify(dav, base, folders, files)
    finally:
        dav.close()
    return len(files), len(folders), sent


# ---------------------------------------------------------------------------
# Serving over a Unix socket, so a host with no ticket can use this one.
#
# The credential stays here. Only the channel is forwarded, by ssh -R. A socket
# is not a secret: it cannot be copied off a machine or replayed tomorrow, and
# it stops existing when the forward is torn down.
# ---------------------------------------------------------------------------

def _bind_socket(path):
    """Bind a 0600 Unix socket, clearing a stale one only if nothing answers."""
    if os.path.lexists(path):
        # Only ever remove a socket. A typo'd path that lands on a real file is
        # the likeliest way to reach this branch, and deleting it would be a
        # far worse answer than refusing.
        if not stat.S_ISSOCK(os.lstat(path).st_mode):
            sys.exit('mcp-krb-bridge: %s exists and is not a socket. Refusing to '
                     'remove it; choose another path.' % path)
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            probe.connect(path)
            probe.close()
            sys.exit('mcp-krb-bridge: %s is already served by another process' % path)
        except OSError:
            os.unlink(path)          # nothing behind it; a corpse from last time
        finally:
            try:
                probe.close()
            except OSError:
                pass
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    os.chmod(path, 0o600)            # before a single connection is accepted
    srv.listen(8)
    return srv


def _peer_is_us(conn):
    """0600 should already prevent a stranger. Check anyway, so a permissions
    mistake fails closed instead of quietly opening the channel."""
    try:
        creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i'))
        _pid, uid, _gid = struct.unpack('3i', creds)
        return uid == os.getuid()
    except (OSError, AttributeError):
        return True                  # not Linux; the mode is the control


def _serve(path, handler):
    srv = _bind_socket(path)
    log('listening on %s (0600)' % path)

    def cleanup(*_a):
        try:
            os.unlink(path)
        except OSError:
            pass
        sys.exit(0)

    signal.signal(signal.SIGTERM, cleanup)
    signal.signal(signal.SIGINT, cleanup)
    try:
        while True:
            conn, _ = srv.accept()
            if not _peer_is_us(conn):
                log('refused a connection from another uid')
                conn.close()
                continue
            threading.Thread(target=handler, args=(conn,), daemon=True).start()
    finally:
        cleanup()


_GIVE_WAY = 2               # seconds a new caller waits for a place when all are taken
_GIVE_WAY_AFTER = 0.25      # seconds a caller has for what it is waited for before it can be ended
_GIVE_WAY_SAID = 60         # seconds from one log line about callers that were ended to the next


def _cut(sock):
    """End a connection from outside the thread that serves it: whatever that
    thread waits for on it comes back at once. The socket is shut below any TLS
    that is on it, so the thread that owns the connection stays the only one
    that writes to it."""
    try:
        socket.socket.shutdown(sock, socket.SHUT_RDWR)
    except OSError:
        pass


class _Place:
    """One caller's place on a loopback port.

    Every account on the machine can reach such a port, so a caller that has
    not shown who it is must not be able to keep the places to itself by
    sitting on them. While such a caller is only waited for, its handler says
    so here: the thread that serves it waits for the caller's next bytes, or
    for something on the caller's behalf with an eye on the caller's
    connection, and stops at once when that connection ends. If every place
    is taken and a new caller arrives, the one waited for longest is ended
    and the new one is served. Each has _GIVE_WAY_AFTER seconds first, so
    that callers arriving without end do not end each other, and the browser
    among them, in the middle of a handshake. A caller that has shown who it
    is no longer waits in this sense, and keeps its place."""

    def __init__(self, places=None):
        self._places = places           # None: a place that is nobody's to take
        self.given_up = False

    def waits(self, sock):
        """The caller is only waited for, and the thread that serves it stops
        when `sock` ends. Said again whenever it has sent something, which
        makes it the caller waited for least long. False if its place went to
        another: the caller is over."""
        return self._places is None or self._places.waits(self, sock)

    def kept(self):
        """Something is being done for the caller that its end would not
        stop, or it has shown who it is, or its connection is about to be
        closed. False if its place went to another in the meantime."""
        return self._places is None or self._places.kept(self)


class _Places:
    """The callers of a port that are only being waited for, longest first."""

    def __init__(self):
        self._lock = threading.Lock()
        self._waiting = collections.OrderedDict()       # place -> (the socket, since when)

    def waits(self, place, sock):
        with self._lock:
            if place.given_up:
                return False
            self._waiting[place] = sock, time.monotonic()
            self._waiting.move_to_end(place)
            return True

    def kept(self, place):
        with self._lock:
            self._waiting.pop(place, None)
            return not place.given_up

    def give_way(self):
        """End the caller that has been waited for longest. False if there is
        none, or none that has had its time."""
        with self._lock:
            if not self._waiting:
                return False
            place, (sock, since) = next(iter(self._waiting.items()))
            if time.monotonic() < since + _GIVE_WAY_AFTER:
                return False
            del self._waiting[place]
            place.given_up = True
            # Inside the lock. A handler says kept() before it closes its
            # connection, and that waits for this lock, so the socket that is
            # cut here is still the caller's.
            _cut(sock)
            return True


def _serve_places(srv, handler, limit):
    """Serve what connects to the listening socket `srv`, `limit` connections
    at once, each on a thread of its own by `handler(conn, place)`. When all
    places are taken, a new caller gets the next one that comes free, and a
    caller that is only waited for is ended to free one (see _Place). If none
    is free after _GIVE_WAY seconds, the new caller is told so and closed, so
    that nobody who can reach the port makes this process hold threads and
    sockets without end."""
    free = threading.BoundedSemaphore(limit)
    places = _Places()
    ended, say_at = 0, 0.0          # callers ended and not yet in the log, and when they may be

    def serve(conn, place):
        try:
            handler(conn, place)
        finally:
            place.kept()
            free.release()

    def find_place():
        nonlocal ended
        found, until = free.acquire(blocking=False), time.monotonic() + _GIVE_WAY
        while not found and time.monotonic() < until:
            ended += places.give_way()
            # The thread of a caller that was ended stops at once and frees its place.
            found = free.acquire(timeout=0.05)
        return found

    def say():
        # Whoever can have callers ended at will gets no line in the log for each.
        nonlocal ended, say_at
        if ended and time.monotonic() >= say_at:
            log('all %d places were taken, so callers that had not shown who they are were '
                'ended to serve new ones, the one waited for longest first. Ended since the '
                'line before this one: %d.' % (limit, ended))
            ended, say_at = 0, time.monotonic() + _GIVE_WAY_SAID

    while True:
        # What the log is owed is said when its time comes, with or without a caller.
        srv.settimeout(max(0.001, say_at - time.monotonic()) if ended else None)
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            say()
            continue
        # An answer goes out as a head and then a body. Left to itself TCP holds
        # the body back until the far side has acknowledged the head.
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        found = find_place()
        say()
        if not found:
            try:
                conn.settimeout(5)
                _http_reply(conn, 503, 'Service Unavailable',
                            'this port serves %d connections at once and all are in use' % limit)
            except OSError:
                pass
            finally:
                conn.close()
            continue
        place = _Place(places)
        place.waits(conn)               # for its first bytes
        threading.Thread(target=serve, args=(conn, place), daemon=True).start()


def _serve_loopback(port, handler, limit):
    """_serve for a client that cannot open a Unix socket. The port is bound on
    127.0.0.1 alone. A port has no file mode and no peer credentials to check,
    so every account on the machine can reach it: whoever is to be kept out has
    to be kept out by the handler. `limit` is how many connections are served
    at once, and _serve_places says who gets a place when all are taken."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind(('127.0.0.1', port))
    except OSError as exc:
        sys.exit('mcp-krb-bridge: cannot listen on 127.0.0.1:%d: %s' % (port, exc))
    srv.listen(64)
    log('listening on 127.0.0.1:%d' % srv.getsockname()[1])
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_a: sys.exit(0))
    _serve_places(srv, handler, limit)


def _pump(read, write, done):
    try:
        while True:
            b = read()
            if not b:
                break
            write(b)
    except Exception:
        pass
    finally:
        try:
            done()
        except Exception:
            pass


# --- git over the socket ----------------------------------------------------
#
# git cannot open a Unix socket and cannot mint a Negotiate header on a host that
# holds no ticket. What it can do is use an HTTP proxy: with http.proxy pointed
# at a loopback port, every request for an http:// remote arrives here in
# absolute-URI form, with the target host in the request line. So this end is a
# small authenticating proxy. It takes each request git makes, upgrades the
# scheme to https, adds a fresh Negotiate header minted from this workstation's
# ticket, forwards it to the real host, and streams the answer back. Clone,
# fetch and push are all GET and POST to git, so all three work, and git itself
# is untouched.
#
# The remote stays http:// on purpose. An https:// remote makes libcurl ask the
# proxy for a CONNECT tunnel, and nothing can be added inside a tunnel, so that
# is refused with an explanation rather than half-working. The cleartext leg is
# loopback into a Unix socket into an ssh channel; the wire to the real host is
# https from here.
#
# Every rule lives HERE, on the machine holding the ticket, for the same reason
# --fetch's do: the far end of a forwarded socket is exactly who the rules exist
# to constrain. The host must be in the realm, the upstream is always https,
# redirects are never followed, CONNECT is never honoured.

_HOP_BY_HOP = frozenset(('connection', 'keep-alive', 'proxy-connection',
                         'proxy-authorization', 'proxy-authenticate', 'te',
                         'trailer', 'upgrade'))


class _HttpReader:
    """Buffered reader over the accepted socket: header lines, then exact byte
    counts for a body. git reuses one connection for several requests, so the
    buffer has to survive across them."""

    def __init__(self, conn):
        self.conn = conn
        self.buf = bytearray()

    def line(self, limit=65536):
        while b'\r\n' not in self.buf:
            if len(self.buf) > limit:
                raise ValueError('header line too long')
            chunk = self.conn.recv(65536)
            if not chunk:
                return None
            self.buf.extend(chunk)
        i = self.buf.index(b'\r\n')
        if i > limit:                   # one that arrived whole is as long as one that did not
            raise ValueError('header line too long')
        out = bytes(self.buf[:i])
        del self.buf[:i + 2]
        return out

    def exactly(self, n):
        while len(self.buf) < n:
            chunk = self.conn.recv(65536)
            if not chunk:
                raise ValueError('client closed mid-body')
            self.buf.extend(chunk)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out


def _http_head(rd, line_limit=65536, most=256):
    """Request line and headers. None at a clean EOF between requests. A line
    longer than `line_limit` or more than `most` headers end the connection."""
    line = rd.line(line_limit)
    while line == b'':                  # a stray CRLF between keep-alive requests
        line = rd.line(line_limit)
    if line is None:
        return None
    parts = line.decode('latin-1').split(' ')
    if len(parts) != 3:
        raise ValueError('malformed request line')
    method, target, _version = parts
    headers = []
    while True:
        h = rd.line(line_limit)
        if h is None:
            raise ValueError('client closed inside the headers')
        if h == b'':
            break
        if len(headers) == most:
            raise ValueError('more than %d headers' % most)
        k, _, v = h.decode('latin-1').partition(':')
        headers.append((k.strip(), v.strip()))
    return method, target, headers


def _drop_head(rd, most=256):
    """Read a request's head to its end and keep none of it, for a client that
    is answered without a look at what it asked. False if it closed first."""
    for _ in range(most + 1):
        line = rd.line()
        if not line:
            return line is not None
    raise ValueError('more than %d headers' % most)


def _http_body(rd, hdr):
    """The request body exactly as the client framed it, as an iterator of
    chunks, plus its length when the framing declares one (None when chunked).

    Framing this end cannot carry faithfully is refused. Read one way here and
    another way by the host, it would let one request hide inside another."""
    coding = hdr.get('transfer-encoding', '').strip().lower()
    if coding and coding != 'chunked':
        raise ValueError('a body with Transfer-Encoding %r is not carried' % coding[:40])
    if coding:
        def dechunk():
            while True:
                size = rd.line()
                if size is None:
                    raise ValueError('client closed inside a chunk size')
                digits = size.split(b';')[0].strip()
                if not digits or digits.strip(b'0123456789abcdefABCDEF'):
                    raise ValueError('a chunk size that is no hexadecimal number')
                n = int(digits, 16)
                if n == 0:
                    while True:                       # optional trailers
                        t = rd.line()
                        if t is None or t == b'':
                            return
                yield rd.exactly(n)
                rd.exactly(2)                         # the CRLF after the chunk
        return dechunk(), None
    declared = hdr.get('content-length', '').strip() or '0'
    if not declared.isdigit():          # a sign, a list of lengths, anything but a count
        raise ValueError('a body with Content-Length %r is not carried' % declared[:40])
    n = int(declared)

    def by_length():
        left = n
        while left > 0:
            piece = rd.exactly(min(left, 65536))
            left -= len(piece)
            yield piece
    return by_length(), n


_SERVER = 'mcp-krb-bridge'


def _http_reply(conn, status, reason, text):
    """An answer made here, and not by a host. Its Server line says so: a
    caller that has to tell the two apart reads that, and not the wording."""
    body = (text + '\n').encode('utf-8')
    conn.sendall(('HTTP/1.1 %d %s\r\nServer: %s\r\nContent-Type: text/plain; charset=utf-8\r\n'
                  'X-Content-Type-Options: nosniff\r\n'
                  'Content-Length: %d\r\nConnection: close\r\n\r\n'
                  % (status, reason, _SERVER, len(body))).encode('latin-1')
                 + body)


def _upstream_headers(headers, hdr, host, port, length):
    """The client's headers as they go on to the real host. Those that describe
    its own connection stay behind, Host is rewritten and the framing is derived
    again. Authorization is left out for the caller to settle: whose credential
    travels is the one thing the listeners decide differently."""
    out = {}
    for k, v in headers:
        kl = k.lower()
        if kl in _HOP_BY_HOP or kl in ('host', 'expect', 'authorization',
                                       'content-length', 'transfer-encoding'):
            continue
        out[k] = v
    out['Host'] = host if not port else '%s:%d' % (host, port)
    if length is not None and 'content-length' in hdr:
        out['Content-Length'] = str(length)
    return out


def _relay_answer(conn, resp, method, drop):
    """The host's answer, written to the client. http.client has already undone
    the upstream framing, so it is framed again here: by length when the host
    declared one, chunked otherwise, and with no body at all where the answer
    cannot have one. `drop(name, value)` names the headers that stay behind.

    Each piece goes out as it arrives, so a stream the host keeps open reaches
    the client while it is still open. A body that ends short of its declared
    length ends the connection: carrying on would let the next answer be read
    as the rest of this one."""
    bodiless = method == 'HEAD' or resp.status in (204, 304) or resp.status < 200
    clen = None
    out = ['HTTP/1.1 %d %s' % (resp.status, resp.reason)]
    for k, v in resp.getheaders():
        kl = k.lower()
        if kl == 'content-length':
            clen = v
        elif kl not in _HOP_BY_HOP and kl != 'transfer-encoding' and not drop(kl, v):
            # On one line: a value the host folded over several would otherwise
            # reach the client as lines of their own.
            out.append('%s: %s' % (k, ' '.join(v.splitlines())))
    if clen is not None:
        out.append('Content-Length: %s' % clen)
    elif not bodiless:
        out.append('Transfer-Encoding: chunked')
    out.append('Connection: keep-alive')
    conn.sendall(('\r\n'.join(out) + '\r\n\r\n').encode('latin-1'))
    sent = 0
    while not bodiless:
        chunk = resp.read1(65536)
        if not chunk:
            break
        sent += len(chunk)
        conn.sendall(chunk if clen is not None
                     else b'%x\r\n' % len(chunk) + chunk + b'\r\n')
    resp.close()
    if bodiless:
        return
    if clen is None:
        conn.sendall(b'0\r\n\r\n')
    elif sent != int(clen):
        raise ValueError('the host sent %d of the %s bytes it declared' % (sent, clen))


def _git_target(method, target, hdr):
    """(host, port, path) for the request, from the absolute-URI a proxy is given
    or, if a remote was pointed straight at the port, from the Host header."""
    if target.startswith('http://') or target.startswith('https://'):
        u = urlsplit(target)
        path = (u.path or '/') + ('?' + u.query if u.query else '')
        return u.hostname, u.port, path
    host = hdr.get('host', '').split(':')[0]
    return host, None, target


def _git_forward_one(rd, conn, cafile, host_suffix):
    """Serve one request from git. Returns False when the connection is done."""
    head = _http_head(rd)
    if head is None:
        return False
    method, target, headers = head
    hdr = {k.lower(): v for k, v in headers}

    if method == 'CONNECT':
        _http_reply(conn, 405, 'Method Not Allowed',
                   'krb-git proxies http:// remotes only. An https:// remote makes git ask '
                   'for a tunnel, and no ticket can be added inside one. krb-git maps a '
                   'realm host\'s https:// to http:// for you; if you see this, the remote '
                   'host is outside the realm or krb-git was bypassed.')
        return False

    host, port, path = _git_target(method, target, hdr)
    if not host:
        _http_reply(conn, 400, 'Bad Request', 'no target host in the request')
        return False
    try:
        _check_url('https://%s%s' % (host, path), host_suffix)     # realm-only, https
    except FetchRefused as exc:
        log('git: refused %s %s: %s' % (method, host, exc))
        _http_reply(conn, 403, 'Forbidden', str(exc))
        return False

    # git sends Expect: 100-continue ahead of a large POST and waits for it.
    if hdr.get('expect', '').lower() == '100-continue':
        conn.sendall(b'HTTP/1.1 100 Continue\r\n\r\n')

    body, length = _http_body(rd, hdr)
    # Any Authorization git was given is discarded: the ticket here is the only
    # credential.
    up_headers = _upstream_headers(headers, hdr, host, port, length)
    auth = negotiate_header(host)
    if auth:
        up_headers['Authorization'] = auth

    ctx = ssl.create_default_context(cafile=cafile)
    up = http.client.HTTPSConnection(host, port or 443, context=ctx, timeout=600)
    try:
        if method in ('POST', 'PUT', 'PATCH'):
            payload = body
        else:
            for _ in body:                # keep the stream aligned
                pass
            payload = None
        # An iterable body with Content-Length is sent as-is; without one,
        # http.client chunks it, which is exactly the framing git used.
        up.request(method, path, body=payload, headers=up_headers)
        resp = up.getresponse()
        if 300 <= resp.status < 400:
            log('git: refusing to follow a %d redirect from %s' % (resp.status, host))
            _http_reply(conn, 502, 'Bad Gateway',
                        'the host redirected (%d); the proxy never follows one' % resp.status)
            return False
        log('git: %s %s%s -> %d' % (method, host, path.split('?', 1)[0], resp.status))

        # WWW-Authenticate is dropped so a 401 reads as final to git rather than
        # an invitation to try credentials it does not have.
        _relay_answer(conn, resp, method, lambda name, _value: name == 'www-authenticate')
    finally:
        up.close()
    return hdr.get('connection', '').lower() != 'close'


def serve_git_socket(path, cafile=None, host_suffix=None):
    """Each connection is one git session: requests are served in order on it
    until git closes, as any HTTP/1.1 proxy would."""
    def handle(conn):
        rd = _HttpReader(conn)
        try:
            while _git_forward_one(rd, conn, cafile, host_suffix):
                pass
        except Exception as exc:
            log('git: connection ended: %s' % exc)
        finally:
            try:
                conn.close()
            except OSError:
                pass
    _serve(path, handle)


# --- a browser over a loopback port -------------------------------------------
#
# A browser may have no way to the ticket. On Windows it takes a Negotiate token
# from Windows alone, and this kit keeps the ticket out of Windows: it lives in
# WSL and nowhere else. What such a browser can do is use a proxy for the
# realm's hosts. For an https:// address it asks that proxy for a CONNECT
# tunnel. The git relay has to refuse one, because nothing can be added inside
# it. This listener ends the tunnel itself: it answers the TLS handshake with a
# certificate of its own, which the browser has been told to trust for the
# realm, and then serves each request inside the way the git relay serves
# git's. A fresh Negotiate header from the ticket here, https to the real host
# checked against the CA, the answer streamed back.
#
# The rules are the git relay's, with what a browser needs let through:
#
#   - Only a realm host gets a tunnel.
#   - Only this account's browser is served. A port cannot tell who connects,
#     so the handshake asks for a client certificate and the listener serves
#     the one certificate it was given when it was set up. Its key stays with
#     the account that made it.
#   - A host whose certificate this workstation does not trust is not answered
#     for. Its tunnel is passed through unread, so the browser meets that
#     certificate itself and warns the way it does without a relay. Nothing
#     can be added to such a tunnel, so it carries no ticket.
#   - A redirect is passed on. The browser follows it and comes back here for
#     each realm host on the way, and the header is made per request for the
#     tunnel's own host, so none is ever carried across a redirect.
#   - An Authorization header the page set itself travels as it is, and no
#     ticket is added beside it.
#   - A request another site caused gets no ticket, unless it is the user
#     following a link. This is the browser people read the rest of the web
#     with, and a page out there must not act on a realm host as them.
#   - Of a host's challenges, Negotiate is kept from the browser, which would
#     answer it by asking the user for a password the realm never gave them.
#   - A websocket is carried: once the host has agreed to it, the two
#     connections are joined and carry bytes until either ends.

_BROWSER_DIR = os.path.join('~', '.config', 'mcp-krb', 'browser-relay')

_CONNECT_WAIT = 20          # seconds to reach a host, its handshake included
_ANSWER_WAIT = 600          # for a host to answer, and between the pieces of its answer
_HEAD_WAIT = 30             # for the CONNECT to arrive
_HANDSHAKE_WAIT = 300       # for the browser's handshake: it stops there while its user
                            # is asked which certificate to show
_IDLE = 300                 # a tunnel with no request on it
_STALL = 600                # a request or an answer that has stopped moving
_JOINED_IDLE = 600          # joined connections with nothing sent either way
_JOINED_HELD = 1 << 20      # bytes held for a side that is slow to read
_TUNNELS = 256              # connections served at once
_SITES = 256                # hosts anything is remembered of
_UNREAD_FOR = 300           # how long a host's untrusted certificate is remembered

_NO_TICKET = ('%s asks for a Kerberos ticket, and this workstation could not make one '
              'for it. Get a ticket (kinit, or wslkinit on Windows), then load the page '
              'again.\n\nWhat Kerberos said: %s')
_NO_CERTIFICATE = ('The Kerberos relay on this workstation serves the browsers of one account, '
                   'the one it was set up for. It asks each browser for that account\'s relay '
                   'certificate, and this browser showed none, so nothing was sent to %s.\n\n'
                   'If the browser asked which certificate to use, choose the one whose name '
                   'starts with "mcp-krb browser relay client".\n\n'
                   'Firefox also remembers Cancel. To be asked again, open its settings, '
                   '"Manage certificates", "Authentication Decisions", delete the line for '
                   'this site and load the page again.\n\n'
                   'If the browser did not ask, run the kit\'s installer again in this Windows '
                   'account and restart the browser.')


# The relay's certificates, all made with the openssl command:
#
#   root.crt   what a browser is told to trust. Its key signs the certificate
#              below and is then gone: it is passed from one openssl run to the
#              next in memory and is never written to a file.
#   ca.crt     signs one certificate per realm host, when the host is first
#   ca.key     asked for. It may sign for names inside the realm and for nothing
#              else (name constraints, marked critical), for web servers only,
#              and for no further authority.
#   client.crt the certificate a browser has to show. Only its public half is
#              here: the key was made by the browser's account and stays there.
#
# The name limit is written into both authority certificates. Every checker
# honours it on the lower one, and some skip it on a certificate they were told
# to trust, which is why the trusted certificate signs no site itself.
#
# Whoever reads ca.key can pose as a realm site to the one account that trusts
# root.crt, and to nobody else. It is kept 0600 in the home of the account that
# also holds the ticket.

_AUTHORITY_DAYS = 730
_AUTHORITY_RENEW_BELOW = 30     # days left at which new ones are made
_SITE_DAYS = 7
_SITE_REMAKE_BELOW = 86400      # seconds left at which a host's certificate is made again
_HOST_NAME = re.compile(r'\A(?=.{1,253}\Z)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
                        r'(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\Z')
_REQ_CONFIG = ('[req]\ndistinguished_name = dn\nprompt = no\n'
               '[dn]\nO = mcp-krb browser relay\nCN = %s\n')
_AUTHORITY_EXT = ('basicConstraints = critical, CA:TRUE, pathlen:%d\n'
                  'keyUsage = critical, keyCertSign\n'
                  'extendedKeyUsage = serverAuth\n'
                  'nameConstraints = critical, permitted;DNS:%s, excluded;IP:0.0.0.0/0.0.0.0, '
                  'excluded;IP:0:0:0:0:0:0:0:0/0:0:0:0:0:0:0:0\n'
                  'subjectKeyIdentifier = hash\n')
_SITE_EXT = ('basicConstraints = critical, CA:FALSE\n'
             'keyUsage = critical, digitalSignature\n'
             'extendedKeyUsage = serverAuth\n'
             'subjectAltName = DNS:%s\n'
             'subjectKeyIdentifier = hash\n'
             'authorityKeyIdentifier = keyid\n')
_EC_KEY = ['genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:prime256v1']
_INIT_HINT = 'Run `mcp-krb-bridge --browser-init` (the kit\'s installer does) to make them.'


class RelayIdentityError(Exception):
    """The relay's certificates are missing or wrong, or could not be made."""


def _openssl(args, stdin=None):
    """Run the openssl command and return what it printed. The arguments go as
    a list and never through a shell."""
    try:
        done = subprocess.run(['openssl'] + [str(a) for a in args], input=stdin,
                              capture_output=True, timeout=60)
    except FileNotFoundError:
        raise RelayIdentityError('the openssl command is not installed, and the browser relay '
                                 'makes its certificates with it')
    except subprocess.TimeoutExpired:
        raise RelayIdentityError('openssl %s did not finish' % args[0])
    if done.returncode != 0:
        said = ' '.join(done.stderr.decode('utf-8', 'replace').split())
        raise RelayIdentityError('openssl %s failed: %s' % (args[0], said[-400:]))
    return done.stdout


def _private_dir():
    """A new directory that only this account can open, in memory where the
    system has a place for that."""
    for base in (os.environ.get('XDG_RUNTIME_DIR'), '/dev/shm', None):
        if base is None or os.path.isdir(base):
            try:
                return tempfile.mkdtemp(prefix='mcp-krb-relay-', dir=base)
            except OSError:
                continue
    raise RelayIdentityError('no place for temporary files')


def _write_file(path, data, mode=0o600):
    if isinstance(data, str):
        data = data.encode('ascii')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, 'wb') as fh:
        fh.write(data)


def _read_pem(path):
    with open(path, encoding='ascii', errors='replace') as fh:
        return fh.read()


def _fingerprint(pem, algorithm='sha256'):
    return hashlib.new(algorithm, ssl.PEM_cert_to_DER_cert(pem.strip())).hexdigest()


def _serial():
    return '0x%032x' % (int.from_bytes(os.urandom(16), 'big') >> 1 or 1)


def _realm_domain(host_suffix):
    """The realm as the one DNS name the relay's certificates are limited to."""
    domain = (host_suffix or '').strip().lstrip('.').lower()
    if not _HOST_NAME.match(domain):
        raise RelayIdentityError('%r is not a domain name a certificate can be limited to'
                                 % (host_suffix,))
    return domain


def _days_left(crt):
    """Whole days until a certificate file ends."""
    said = _openssl(['x509', '-in', crt, '-noout', '-enddate']).decode('ascii', 'replace')
    ends = ssl.cert_time_to_seconds(said.strip().split('=', 1)[1])
    return int((ends - time.time()) // 86400)


def _check_authority(directory, domain):
    """Raise RelayIdentityError unless the certificates in `directory` are whole,
    belong together, are in date and were made for this realm."""
    paths = {n: os.path.join(directory, n) for n in ('root.crt', 'ca.crt', 'ca.key', 'realm')}
    for name, path in paths.items():
        if not os.path.isfile(path):
            raise RelayIdentityError('%s is missing from %s' % (name, directory))
    made_for = _read_pem(paths['realm']).strip()
    if made_for != domain:
        raise RelayIdentityError('the certificates in %s were made for %s, and the realm here '
                                 'is %s' % (directory, made_for, domain))
    st = os.stat(paths['ca.key'])
    if st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise RelayIdentityError('%s must belong to this account and be closed to every '
                                 'other (chmod 600)' % paths['ca.key'])
    _openssl(['verify', '-CAfile', paths['root.crt'], paths['ca.crt']])
    if (_openssl(['x509', '-in', paths['ca.crt'], '-noout', '-pubkey'])
            != _openssl(['pkey', '-in', paths['ca.key'], '-pubout'])):
        raise RelayIdentityError('ca.key in %s is not the key of ca.crt' % directory)
    return paths


def _remove(*paths):
    """Remove files that may or may not be there."""
    for path in paths:
        try:
            os.unlink(path)
        except OSError:
            pass


def _remember(known, host, what):
    """Keep this about a host, as the one used last, in the OrderedDict
    `known`. Beyond _SITES of them the one used longest ago goes: a caller
    names its host before it has shown who it is, so what is kept must not
    grow with the names it can think of."""
    known[host] = what
    known.move_to_end(host)
    while len(known) > _SITES:
        known.popitem(last=False)


def _make_site(work, csr, ca_crt, ca_key, host, days=_SITE_DAYS):
    """Sign a certificate for one host name. Returns its path in `work`, and
    leaves nothing else there."""
    name = hashlib.sha256(host.encode('ascii')).hexdigest()[:32]
    ext, crt = os.path.join(work, name + '.ext'), os.path.join(work, name + '.crt')
    _write_file(ext, _SITE_EXT % host)
    try:
        _openssl(['x509', '-req', '-in', csr, '-CA', ca_crt, '-CAkey', ca_key, '-set_serial',
                  _serial(), '-days', days, '-sha256', '-extfile', ext, '-out', crt])
    except RelayIdentityError:
        _remove(crt)
        raise
    finally:
        _remove(ext)
    return crt


def _verifies(root, ca_crt, crt, host):
    """Whether a checker accepts this certificate for this host under the
    relay's authority: the limits of that authority included."""
    try:
        _openssl(['verify', '-purpose', 'sslserver', '-verify_hostname', host,
                  '-CAfile', root, '-untrusted', ca_crt, crt])
        return True
    except RelayIdentityError:
        return False


def _make_authority(directory, domain):
    """Make root.crt, ca.crt and ca.key for this realm and put them in place.
    Nothing is put in place unless the new authority signs for a name inside
    the realm and is refused for one outside it."""
    tag = os.urandom(4).hex()
    work = _private_dir()
    try:
        def at(name):
            return os.path.join(work, name)

        # The realm is in neither name. A name holds 64 characters at most and
        # a domain can be far longer, and what limits these certificates to the
        # realm is their name limit below, whatever they are called.
        for name, cn in (('root.cnf', 'mcp-krb browser relay root %s' % tag),
                         ('ca.cnf', 'mcp-krb browser relay signing %s' % tag),
                         ('site.cnf', 'mcp-krb browser relay')):
            _write_file(at(name), _REQ_CONFIG % cn)
        with open(at('root.cnf'), 'a', encoding='ascii') as fh:
            fh.write('[v3]\n' + _AUTHORITY_EXT % (1, domain))
        _write_file(at('ca.ext'), _AUTHORITY_EXT % (0, domain) + 'authorityKeyIdentifier = keyid\n')

        # The top key lives in this variable and on the pipes below, nowhere else.
        root_key = _openssl(_EC_KEY)
        _openssl(['req', '-x509', '-new', '-key', '/dev/stdin', '-config', at('root.cnf'),
                  '-extensions', 'v3', '-days', _AUTHORITY_DAYS, '-sha256',
                  '-out', at('root.crt')], stdin=root_key)
        _openssl(_EC_KEY + ['-out', at('ca.key')])
        os.chmod(at('ca.key'), 0o600)
        _openssl(['req', '-new', '-key', at('ca.key'), '-config', at('ca.cnf'),
                  '-out', at('ca.csr')])
        _openssl(['x509', '-req', '-in', at('ca.csr'), '-CA', at('root.crt'),
                  '-CAkey', '/dev/stdin', '-set_serial', _serial(), '-days', _AUTHORITY_DAYS,
                  '-sha256', '-extfile', at('ca.ext'), '-out', at('ca.crt')], stdin=root_key)
        del root_key

        _openssl(_EC_KEY + ['-out', at('site.key')])
        _openssl(['req', '-new', '-key', at('site.key'), '-config', at('site.cnf'),
                  '-out', at('site.csr')])
        inside, outside = 'relay-check.' + domain, 'relay-check.invalid'
        for host, wanted in ((inside, True), (outside, False)):
            crt = _make_site(work, at('site.csr'), at('ca.crt'), at('ca.key'), host, days=1)
            if _verifies(at('root.crt'), at('ca.crt'), crt, host) is not wanted:
                raise RelayIdentityError(
                    'the new authority %s for %s, so it was not put in place'
                    % ('does not sign' if wanted else 'also signs', host))

        _write_file(at('realm'), domain + '\n')
        for name, mode in (('ca.key', 0o600), ('ca.crt', 0o644), ('root.crt', 0o644),
                           ('realm', 0o644)):
            with open(at(name), 'rb') as fh:
                data = fh.read()
            new = os.path.join(directory, name + '.new')
            _write_file(new, data, mode)
            os.chmod(new, mode)
            os.replace(new, os.path.join(directory, name))
    finally:
        shutil.rmtree(work, ignore_errors=True)


def browser_init(directory, host_suffix, client=None, renew=False):
    """Make the relay's certificates in `directory`, or keep the ones there when
    they are still good, and take in the browser's certificate when one is
    given (PEM text). Returns what a caller needs to set a browser up."""
    if os.name == 'nt':
        raise RelayIdentityError('the browser relay runs where the ticket is, on Linux or macOS')
    domain = _realm_domain(host_suffix)
    directory = os.path.abspath(os.path.expanduser(directory))
    os.makedirs(directory, mode=0o700, exist_ok=True)
    os.chmod(directory, 0o700)
    root = os.path.join(directory, 'root.crt')
    try:
        replaced = _fingerprint(_read_pem(root), 'sha1')
    except (OSError, ValueError):
        replaced = None

    made = renew
    if not made:
        try:
            _check_authority(directory, domain)
            made = _days_left(os.path.join(directory, 'ca.crt')) < _AUTHORITY_RENEW_BELOW
        except (RelayIdentityError, OSError, ValueError):
            made = True
    if made:
        _make_authority(directory, domain)

    if client is not None:
        # Whatever was handed over is stored as openssl writes it back, so that
        # only one certificate, and only a certificate, ends up in the file.
        pem = _openssl(['x509', '-outform', 'PEM'], stdin=client.encode('ascii', 'replace'))
        _write_file(os.path.join(directory, 'client.crt'), pem, 0o644)

    pem = _read_pem(root)
    client_crt = os.path.join(directory, 'client.crt')
    return {
        'directory': directory,
        'realm': domain,
        'made': made,
        'root': root,
        'root_pem': pem,
        'root_sha1': _fingerprint(pem, 'sha1'),
        'root_sha256': _fingerprint(pem),
        'replaced_root_sha1': replaced if made and replaced else None,
        'days_left': _days_left(os.path.join(directory, 'ca.crt')),
        'client_sha256': (_fingerprint(_read_pem(client_crt))
                          if os.path.isfile(client_crt) else None),
    }


class _RelayIdentity:
    """What the relay shows a browser and what it asks of one: a certificate
    for each realm host, signed here on demand, and the one client certificate
    it serves."""

    def __init__(self, directory, host_suffix):
        if os.name == 'nt':
            raise RelayIdentityError('the browser relay runs where the ticket is, on Linux '
                                     'or macOS')
        self.domain = _realm_domain(host_suffix)
        directory = os.path.abspath(os.path.expanduser(directory))
        try:
            paths = _check_authority(directory, self.domain)
        except RelayIdentityError as exc:
            raise RelayIdentityError('%s. %s' % (exc, _INIT_HINT))
        self.root, self.ca_crt, self.ca_key = paths['root.crt'], paths['ca.crt'], paths['ca.key']
        client = os.path.join(directory, 'client.crt')
        if not os.path.isfile(client):
            raise RelayIdentityError(
                'client.crt is missing from %s: the relay has not been told which browser '
                'certificate to serve, and it serves no browser without one. %s'
                % (directory, _INIT_HINT))
        self.client_pem = _read_pem(client)
        try:
            self.client_pin = bytes.fromhex(_fingerprint(self.client_pem))
        except ValueError:
            raise RelayIdentityError('%s is not a certificate' % client)
        left = _days_left(self.ca_crt)
        if left < _AUTHORITY_RENEW_BELOW:
            log('browser: the relay\'s certificates end in %d days. The kit\'s installer '
                'makes new ones.' % left)

        self.work = _private_dir()
        atexit.register(shutil.rmtree, self.work, True)
        self.site_key = os.path.join(self.work, 'site.key')
        self.csr = os.path.join(self.work, 'site.csr')
        _write_file(os.path.join(self.work, 'site.cnf'), _REQ_CONFIG % 'mcp-krb browser relay')
        _openssl(_EC_KEY + ['-out', self.site_key])
        os.chmod(self.site_key, 0o600)
        _openssl(['req', '-new', '-key', self.site_key, '-config',
                  os.path.join(self.work, 'site.cnf'), '-out', self.csr])
        self._lock = threading.Lock()               # held for a moment, to use _made
        self._making = threading.Lock()             # held while a certificate is made
        self._made = collections.OrderedDict()      # host -> (context, when it is made again)

    def context_for(self, host):
        """The TLS context that answers a browser for this host. It is made for
        any name in the realm, whether a host has that name or not, and one at
        a time. A host that has one does not wait for those being made."""
        if not _HOST_NAME.match(host):
            raise RelayIdentityError('%r is not a name a certificate can be made for' % host[:80])
        context = self._ready(host)
        if context is None:
            with self._making:
                context = self._ready(host)         # made for another caller in the meantime
                if context is None:
                    context = self._context(host)
                    until = time.time() + _SITE_DAYS * 86400 - _SITE_REMAKE_BELOW
                    with self._lock:
                        _remember(self._made, host, (context, until))
        return context

    def _ready(self, host):
        """The context this host has already, or None."""
        with self._lock:
            context, until = self._made.get(host, (None, 0))
            if context is None or time.time() > until:
                return None
            self._made.move_to_end(host)
            return context

    def _context(self, host):
        crt = _make_site(self.work, self.csr, self.ca_crt, self.ca_key, host)
        chain = crt[:-4] + '.pem'
        try:
            return self._load(host, crt, chain)
        finally:
            # The context holds the certificate from here on, or there is none.
            _remove(crt, chain)

    def _load(self, host, crt, chain):
        if not _verifies(self.root, self.ca_crt, crt, host):
            raise RelayIdentityError('the relay\'s authority does not sign for %s: it is limited '
                                     'to %s' % (host, self.domain))
        _write_file(chain, _read_pem(crt) + _read_pem(self.ca_crt))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(chain, self.site_key)
        context.set_alpn_protocols(['http/1.1'])
        # Ask for a certificate, and let the handshake pass with the one
        # certificate named at set-up or with none. A browser that shows none is
        # told why on a page; one that shows another is refused in the handshake.
        context.verify_mode = ssl.CERT_OPTIONAL
        context.load_verify_locations(cadata=self.client_pem)
        # That certificate is the whole of what is trusted: it signs nothing, its
        # own key usage says so, and there is no chain above it to build. OpenSSL
        # takes a certificate for its own anchor only when told to. The number is
        # X509_V_FLAG_PARTIAL_CHAIN, for a Python that has no name for it yet.
        context.verify_flags |= getattr(ssl, 'VERIFY_X509_PARTIAL_CHAIN', 0x80000)
        # Every tunnel proves the key again: no handshake is cut short by a ticket.
        # A browser that drops a tunnel without the closing message has ended
        # it all the same: each request and answer says where it ends.
        context.options |= ssl.OP_NO_TICKET | getattr(ssl, 'OP_IGNORE_UNEXPECTED_EOF', 0)
        try:
            context.num_tickets = 0
        except (AttributeError, ValueError):
            pass
        return context

    def admits(self, tls):
        """Whether the browser behind this finished handshake showed the one
        certificate the relay serves."""
        try:
            shown = tls.getpeercert(binary_form=True)
        except (AttributeError, ValueError):
            shown = None
        return bool(shown) and hmac.compare_digest(hashlib.sha256(shown).digest(),
                                                   self.client_pin)


def _join(a, b, to_a=b'', to_b=b'', idle=_JOINED_IDLE, tick=None):
    """Join two connections: what one sends the other receives, until either
    ends or neither has moved a byte for `idle` seconds. Returns which. `tick`
    is called each time bytes have gone either way.

    One thread carries both directions, because a TLS connection must not be
    read by one thread while another writes it. A side that is slow to read
    holds the other back, so this process never keeps more than a bounded
    amount of anybody's bytes."""
    held = {a: bytearray(to_a), b: bytearray(to_b)}     # waiting to be written to that side
    other = {a: b, b: a}
    for s in (a, b):
        s.setblocking(False)
    while True:
        readers = [s for s in (a, b) if len(held[other[s]]) < _JOINED_HELD]
        writers = [s for s in (a, b) if held[s]]
        # What TLS has already taken off the wire does not make a socket readable.
        waiting = [s for s in readers if getattr(s, 'pending', None) and s.pending()]
        readable, writable, _x = select.select(readers, writers, [], 0 if waiting else idle)
        if not (readable or writable or waiting):
            return 'idle'
        moved = False
        for s in writable:
            try:
                sent = s.send(held[s])
            except (BlockingIOError, ssl.SSLWantReadError, ssl.SSLWantWriteError):
                continue
            del held[s][:sent]
            moved = moved or sent > 0
        for s in waiting + [s for s in readable if s not in waiting]:
            try:
                data = s.recv(65536)
            except (BlockingIOError, ssl.SSLWantReadError, ssl.SSLWantWriteError):
                continue
            except (ConnectionError, ssl.SSLEOFError, ssl.SSLZeroReturnError):
                data = b''
            if not data:
                # Ended. The other side is given what was still on its way.
                try:
                    other[s].settimeout(10)
                    other[s].sendall(held[other[s]])
                except OSError:
                    pass
                return 'closed'
            held[other[s]] += data
            moved = True
        if not moved:
            time.sleep(0.005)       # TLS wants the other direction first; do not spin
        elif tick:
            tick()


def _realm_origin(origin, host_suffix):
    """Whether an Origin header names an https:// page on a realm host."""
    try:
        return bool(origin) and bool(_check_url(origin.strip() + '/', host_suffix))
    except (FetchRefused, ValueError):
        return False


def _ticket_withheld(method, hdr, host_suffix):
    """Why this request gets no ticket, or None when it gets one.

    Every current browser labels a request with where it came from
    (Sec-Fetch-Site), and a page can neither set nor remove the label.

      same-origin, none   the site itself, or the user (address bar, bookmark):
                          a ticket.
      same-site           a page on a sibling of this host. Siblings can reach
                          beyond the realm (the realm corp.example.com has the
                          sibling www.example.com), so a request that changes
                          something gets a ticket only when its Origin is a
                          realm host. A read gets one.
      cross-site          another site. A ticket only for the user following a
                          link, which is the line a SameSite=Lax cookie draws.
      no label            not a current browser. A ticket for a read only."""
    site = hdr.get('sec-fetch-site', '').strip().lower()
    reads = method in ('GET', 'HEAD')
    if site in ('same-origin', 'none'):
        return None
    if site == 'same-site':
        if reads or _realm_origin(hdr.get('origin'), host_suffix):
            return None
        return 'a page outside the realm asked'
    if site == 'cross-site':
        if (reads and hdr.get('sec-fetch-mode', '').strip().lower() == 'navigate'
                and hdr.get('sec-fetch-dest', '').strip().lower() == 'document'):
            return None
        return 'another site asked'
    if site:
        return 'its Sec-Fetch-Site is not one this relay knows'
    return None if reads else 'it changes something and does not say where it came from'


def _asks_negotiate(name, value):
    return name == 'www-authenticate' and (value.split(None, 1) or [''])[0].lower() == 'negotiate'


def _wants_websocket(hdr):
    return (hdr.get('upgrade', '').strip().lower() == 'websocket'
            and 'upgrade' in [t.strip() for t in hdr.get('connection', '').lower().split(',')])


class _BrowserTunnel:
    """One tunnel from the browser: its requests for one realm host, served in
    order over a connection to that host which is kept between them."""

    def __init__(self, conn, host, port, context, up=None, realm=None, verbose=False):
        self.conn, self.rd = conn, _HttpReader(conn)
        self.host, self.port = host, port
        self.realm, self.verbose = realm, verbose
        self.up = up or http.client.HTTPSConnection(host, port, context=context,
                                                    timeout=_CONNECT_WAIT)

    def close(self):
        for c in (self.up, self.conn):
            try:
                c.close()
            except OSError:
                pass

    def _connect(self):
        """Reach the host. It has _CONNECT_WAIT to answer the handshake and
        _ANSWER_WAIT for everything after."""
        self.up.connect()
        self.up.sock.settimeout(_ANSWER_WAIT)

    def _ask(self, method, path, headers, payload, ticket):
        """Send one request to the host. Returns its response, and what Kerberos
        said when a ticket was wanted and none could be made.

        A kept connection that the host closed in the meantime only shows when
        it is used. The request is then sent once more on a new one, which is
        what a browser does itself. A body has been read from the browser and
        cannot be read again, so it travels on a new connection from the start.
        The header is made per attempt, since a host that took in the first
        would refuse it a second time as a replay."""
        if payload is not None:
            self.up.close()
        while True:
            kept = self.up.sock is not None
            if not kept:
                self._connect()
            auth = lacking = None
            if ticket:
                try:
                    auth = negotiate_header(self.host)
                except Exception as exc:    # no ticket, one that has run out, no such service
                    # As one clean line: the library can end its message in a
                    # NUL, and a browser takes a page with one for a download.
                    lacking = ' '.join(str(exc).replace('\0', ' ').split())
                if not auth:
                    lacking = lacking or 'switched off by MCP_KRB_NOAUTH'
            try:
                self.up.request(method, path, body=payload,
                                headers=dict(headers, Authorization=auth) if auth else headers)
                return self.up.getresponse(), lacking
            except (http.client.RemoteDisconnected, ConnectionError, ssl.SSLError) as exc:
                self.up.close()
                if not kept:
                    raise
                log('browser: %s had closed the kept connection (%s); the %s goes once more '
                    'on a new one' % (self.host, exc, method))

    def _switch(self, resp):
        """The host agreed to a websocket. Its answer goes to the browser, and
        from then on the two connections are one."""
        out = ['HTTP/1.1 101 %s' % resp.reason]
        for k, v in resp.getheaders():
            if k.lower() not in _HOP_BY_HOP and not _asks_negotiate(k.lower(), v):
                out.append('%s: %s' % (k, ' '.join(v.splitlines())))
        out += ['Connection: Upgrade', 'Upgrade: websocket']
        self.conn.sendall(('\r\n'.join(out) + '\r\n\r\n').encode('latin-1'))
        up = self.up.sock
        up.setblocking(False)
        try:
            ahead = resp.fp.peek()          # what the host sent right behind its answer
        except (BlockingIOError, ssl.SSLWantReadError, ssl.SSLWantWriteError):
            ahead = b''
        _join(self.conn, up, to_a=ahead, to_b=bytes(self.rd.buf))

    def serve_one(self):
        """Serve one request from the browser. Returns False when the tunnel is
        done."""
        self.conn.settimeout(_IDLE)
        try:
            head = _http_head(self.rd)
        except socket.timeout:
            return False                    # an idle tunnel is closed without a word
        if head is None:
            return False
        self.conn.settimeout(_STALL)
        method, path, headers = head
        hdr = {k.lower(): v for k, v in headers}
        if method == 'OPTIONS' and path == '*':
            # Asked of the server at this end of the tunnel, which is the relay,
            # so it is answered here and goes nowhere. No browser sends it. The
            # kit's installer does, to learn whether this account is served.
            _http_reply(self.conn, 200, 'OK', 'The browser relay serves this browser.')
            return False
        if not path.startswith('/'):
            _http_reply(self.conn, 400, 'Bad Request',
                        'this tunnel carries requests for %s and nothing else' % self.host)
            return False

        if hdr.get('expect', '').lower() == '100-continue':
            self.conn.sendall(b'HTTP/1.1 100 Continue\r\n\r\n')
        body, length = _http_body(self.rd, hdr)
        up_headers = _upstream_headers(headers, hdr, self.host,
                                       self.port if self.port != 443 else None, length)
        websocket = method == 'GET' and _wants_websocket(hdr)
        if websocket:
            up_headers.update(Connection='Upgrade', Upgrade='websocket')
        own = hdr.get('authorization')
        withheld = None if own is not None else _ticket_withheld(method, hdr, self.realm)
        if own is not None:
            up_headers['Authorization'] = own
        where = '%s %s%s' % (method, self.host, path.split('?', 1)[0])
        try:
            resp, lacking = self._ask(method, path, up_headers, body if length != 0 else None,
                                      ticket=own is None and withheld is None)
            if resp.status < 200 and not (websocket and resp.status == 101):
                # The answer proper would follow on the same connection, and
                # the next request would be given it.
                raise http.client.HTTPException('only an interim %d, which is not carried'
                                                % resp.status)
        except (OSError, http.client.HTTPException) as exc:
            # Said as an answer. A connection dropped without one can make a
            # browser send the request again, a POST included.
            log('browser: %s failed: %s' % (where, exc))
            _http_reply(self.conn, 502, 'Bad Gateway',
                        'No answer from %s: %s' % (self.host, exc))
            return False

        note = (', no ticket: %s' % lacking if lacking
                else ', the page\'s own Authorization' if own is not None
                else ', no ticket: %s' % withheld if withheld else '')
        if 'upgrade' in hdr and not websocket:
            # Left out of the request above, like every header that describes
            # the browser's own connection.
            note += ', its upgrade to %s is not carried' % hdr['upgrade'][:40]
        missing = (resp.status == 401 and lacking
                   and any(_asks_negotiate(k.lower(), v) for k, v in resp.getheaders()))
        # The log holds what went wrong. Which pages a person opens is theirs,
        # and is written down only where they switched that on.
        if self.verbose or missing:
            log('browser: %s -> %d%s' % (where, resp.status, note))
        if missing:
            _http_reply(self.conn, 503, 'Service Unavailable',
                        _NO_TICKET % (self.host, lacking))
            return False
        if resp.status == 101:
            self._switch(resp)
            return False
        _relay_answer(self.conn, resp, method, _asks_negotiate)
        return hdr.get('connection', '').lower() != 'close'


class _CallerLeft(Exception):
    """The caller a host is being reached for no longer waits for it: its
    connection ended, or was ended to give its place to another, or it went on
    before it had its answer."""

    def __init__(self):
        super().__init__('the caller did not wait for its host to be reached')


def _await(sock, to_write, until, conn):
    """Wait until `sock` can be written to, or has something to read, with an
    eye on the caller's connection `conn`. Raises socket.timeout once the
    moment `until` has come, and _CallerLeft as soon as `conn` has anything to
    read, its end included."""
    readable, writable, _x = select.select([conn] if to_write else [conn, sock],
                                           [sock] if to_write else [], [],
                                           max(0, until - time.monotonic()))
    if conn in readable:
        raise _CallerLeft()
    if not (readable or writable):
        raise socket.timeout('timed out')


def _dial_one(family, kind, proto, address, wait, conn):
    """Connect to one address of a host. The connection is non-blocking."""
    sock = socket.socket(family, kind, proto)
    try:
        sock.setblocking(False)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        failure = sock.connect_ex(address)
        if failure == errno.EINPROGRESS:
            _await(sock, True, time.monotonic() + wait, conn)
            failure = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        if failure:
            raise OSError(failure, os.strerror(failure))
        return sock
    except BaseException:
        sock.close()
        raise


def _dial(host, port, wait, conn, place):
    """Connect to host:port as socket.create_connection does, each address
    given `wait` seconds, for a caller that has not shown who it is. The
    system looks the name up and cannot be stopped at that. From there on the
    caller is only waited for: when its connection `conn` ends, so does this
    (_CallerLeft)."""
    if not place.kept():
        raise _CallerLeft()
    addresses = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    if not place.waits(conn):
        raise _CallerLeft()
    failed = OSError('no address for %s' % host)
    for family, kind, proto, _name, address in addresses:
        try:
            return _dial_one(family, kind, proto, address, wait, conn)
        except OSError as exc:
            failed = exc                    # the next address, if the name has one
    raise failed


def _dial_tls(host, port, context, wait, conn, place):
    """_dial, then the TLS handshake with the host, which has `wait` seconds of
    its own and ends with the caller too. What is wrong with the host's
    certificate is raised as TLS raises it."""
    sock = _dial(host, port, wait, conn, place)
    try:
        sock = context.wrap_socket(sock, server_hostname=host, do_handshake_on_connect=False)
        until = time.monotonic() + wait
        while True:
            try:
                sock.do_handshake()
                return sock
            except ssl.SSLWantReadError:
                _await(sock, False, until, conn)
            except ssl.SSLWantWriteError:
                _await(sock, True, until, conn)
    except BaseException:
        sock.close()
        raise


def _went_away(exc):
    """Whether a handshake ended because the caller left it, however that
    arrives: the connection ended, it was reset, or nothing came for the whole
    wait. An end is named one way where an end without a closing message counts
    as an end, which this relay asks TLS for, and another way where it does
    not. A reset that came before TLS had taken the connection over arrives as
    a connection that is no longer one."""
    return (isinstance(exc, (ssl.SSLZeroReturnError, ssl.SSLEOFError, ConnectionError,
                             socket.timeout))
            or exc.errno == errno.ENOTCONN)


class _BrowserRelay:
    """The listener's rules for a new connection, before any request."""

    def __init__(self, identity, upstream, host_suffix, verbose=False):
        self.identity, self.upstream = identity, upstream
        self.host_suffix, self.verbose = host_suffix, verbose
        self._lock = threading.Lock()
        self._unread = collections.OrderedDict()    # (host, port) -> (until, what was wrong)

    def _reach(self, host, port, conn, place):
        """Open the connection to the host, which settles how its tunnel is
        served. Returns (connection, None), or (None, what is wrong with its
        certificate) for a host this workstation does not trust. A host that
        cannot be reached at all gets a connection that is not open yet: the
        first request tries once more and says what happened on a page.

        A host can take all of _CONNECT_WAIT and the caller has not shown who
        it is, so this ends with the caller's connection (_CallerLeft)."""
        with self._lock:
            until, wrong = self._unread.get((host, port), (0, None))
        if time.monotonic() < until:
            return None, wrong
        up = http.client.HTTPSConnection(host, port, context=self.upstream,
                                         timeout=_CONNECT_WAIT)
        try:
            up.sock = _dial_tls(host, port, self.upstream, _CONNECT_WAIT, conn, place)
            up.sock.settimeout(_ANSWER_WAIT)
        except ssl.SSLCertVerificationError as exc:
            up.close()
            wrong = getattr(exc, 'verify_message', None) or str(exc)
            with self._lock:
                _remember(self._unread, (host, port), (time.monotonic() + _UNREAD_FOR, wrong))
            log('browser: %s:%d shows a certificate this workstation does not trust (%s). Its '
                'tunnels are passed through unread, without a ticket, and the browser judges '
                'the certificate itself.' % (host, port, wrong))
            return None, wrong
        except (OSError, ssl.SSLError):
            up.close()
        return up, None

    def _pass_through(self, conn, host, port, place):
        """Hand the tunnel to the host as it is, without reading it. Whoever is
        at the browser's end of it can be asked for nothing, so it is a caller
        that is only waited for, from its last byte on."""
        try:
            far = _dial(host, port, _CONNECT_WAIT, conn, place)
        except OSError as exc:
            _http_reply(conn, 502, 'Bad Gateway', 'No connection to %s: %s' % (host, exc))
            return
        try:
            conn.sendall(b'HTTP/1.1 200 Connection established\r\n\r\n')
            if place.waits(conn):
                _join(conn, far, tick=lambda: place.waits(conn))
        finally:
            far.close()

    @staticmethod
    def _over(place, *connections):
        """Close a caller's connections. Its place is told first, so that
        nothing reaches for a connection that is being closed."""
        place.kept()
        for c in connections:
            try:
                if c is not None:
                    c.close()
            except OSError:
                pass

    def _handshake(self, context, conn, host, place):
        """Answer the caller's handshake. Returns the connection with TLS on
        it, or None when nobody is left to serve: the caller left, one side
        refused the other, or the caller's place went to a newer one."""
        tls, done = None, False
        try:
            # TLS takes the connection over first and shakes hands as a step
            # of its own, so that the caller's place can name the connection
            # to end while the handshake is waited for.
            tls = context.wrap_socket(conn, server_side=True, do_handshake_on_connect=False)
            if place.waits(tls):
                tls.do_handshake()
                done = place.kept()
        except OSError as exc:              # every TLS error is one
            # A caller that left is its business and not an event. A browser
            # drops its first handshake with a host that asks for a
            # certificate, and comes back with the certificate in hand.
            if not _went_away(exc):
                if not isinstance(exc, ssl.SSLError):
                    raise
                # It showed a certificate that is not the one served here, or
                # it does not trust the relay's own.
                log('browser: the handshake for %s was refused: %s'
                    % (host, getattr(exc, 'reason', None) or exc))
        finally:
            if not done:
                self._over(place, tls)
        return tls if done else None

    def open(self, conn, place=None):
        """The first thing on a connection: a CONNECT that names the host.
        Returns the tunnel, or None once the connection has been dealt with in
        full: refused, passed through unread, or ended because its place went
        to a newer caller. `place` hears when the caller is only waited for."""
        place = place or _Place()
        conn.settimeout(_HEAD_WAIT)
        rd = _HttpReader(conn)
        # Nobody has shown who they are yet, so this much is read and no more.
        head = _http_head(rd, line_limit=2048, most=32)
        if head is None or not place.kept():
            return None
        method, target, _headers = head
        if method != 'CONNECT':
            _http_reply(conn, 405, 'Method Not Allowed',
                        'this port takes CONNECT for an https:// address in the realm and '
                        'nothing else. Send the browser here for those addresses only.')
            return None
        try:
            u = _check_url('https://%s/' % target, self.host_suffix)       # realm-only
            host, port = u.hostname.lower(), u.port or 443
        except FetchRefused as exc:
            log('browser: refused a tunnel to %r: %s' % (target[:200], exc))
            _http_reply(conn, 403, 'Forbidden', str(exc))
            return None
        except ValueError:
            _http_reply(conn, 400, 'Bad Request', 'CONNECT takes host:port')
            return None
        if rd.buf:
            # Sent before the tunnel was granted, so it cannot be the handshake.
            _http_reply(conn, 400, 'Bad Request', 'nothing may follow CONNECT before its answer')
            return None

        up = tls = tunnel = None
        try:
            up, _wrong = self._reach(host, port, conn, place)
            if up is None:
                self._pass_through(conn, host, port, place)
                return None
            if not place.kept():
                return None
            try:
                context = self.identity.context_for(host)
            except RelayIdentityError as exc:
                log('browser: no tunnel to %s: %s' % (host, exc))
                _http_reply(conn, 502, 'Bad Gateway', str(exc))
                return None
            conn.sendall(b'HTTP/1.1 200 Connection established\r\n\r\n')
            conn.settimeout(_HANDSHAKE_WAIT)
            tls = self._handshake(context, conn, host, place)
            if tls is None:
                return None
            if self.identity.admits(tls):
                tunnel = _BrowserTunnel(tls, host, port, self.upstream, up=up,
                                        realm=self.host_suffix, verbose=self.verbose)
                return tunnel
            # Said on a page, inside the handshake the browser did finish, and
            # before a single byte of it has gone anywhere. The host is let go
            # of first: this caller is waited for, and nothing of it goes there.
            up.close()
            up = None
            tls.settimeout(_HEAD_WAIT)
            if place.waits(tls) and _drop_head(_HttpReader(tls)):
                # A line is for one that asked for something. Firefox opens
                # spare connections and lets go of one that is asked for a
                # certificate, sometimes with the handshake done.
                log('browser: refused a browser that showed no certificate (asked for %s)' % host)
                _http_reply(tls, 403, 'Forbidden', _NO_CERTIFICATE % host)
            return None
        finally:
            if tunnel is None:
                self._over(place, tls, up)

    def handle(self, conn, place=None):
        place = place or _Place()
        tunnel = None
        try:
            tunnel = self.open(conn, place)
            while tunnel is not None and tunnel.serve_one():
                pass
        except (_CallerLeft, ConnectionError, ssl.SSLEOFError, socket.timeout) as exc:
            # The browser went away or stopped in the middle, which is its
            # business and not an event.
            if self.verbose:
                log('browser: connection ended: %s' % exc)
        except Exception as exc:
            log('browser: connection ended: %s' % exc)
        finally:
            self._over(place, tunnel or conn)


def serve_browser_port(port, directory, cafile=None, host_suffix=None, verbose=False):
    """Each connection is one tunnel: a CONNECT for a realm host, a TLS handshake
    answered with a certificate made for that host, then the host's requests in
    order until the browser closes."""
    if not host_suffix:
        sys.exit('mcp-krb-bridge: --browser-listen has to know the realm, to keep its '
                 'tunnels to the realm\'s hosts. Set default_realm in /etc/krb5.conf or '
                 'pass --allow-host-suffix.')
    host_suffix = '.' + host_suffix.lstrip('.').lower()
    try:
        identity = _RelayIdentity(directory, host_suffix)
    except RelayIdentityError as exc:
        sys.exit('mcp-krb-bridge: %s' % exc)
    relay = _BrowserRelay(identity, ssl.create_default_context(cafile=cafile), host_suffix,
                          verbose=verbose)
    _serve_loopback(port, relay.handle, _TUNNELS)


def serve_mcp_socket(path, url, cafile=None):
    """Each connection gets its own bridge process, exactly as if it had been
    spawned on stdio. The remote end just moves bytes."""
    def handle(conn):
        p = subprocess.Popen([sys.executable, os.path.abspath(__file__), url]
                             + (['--ca', cafile] if cafile else []),
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        threading.Thread(target=_pump,
                         args=(lambda: conn.recv(65536),
                               lambda b: (p.stdin.write(b), p.stdin.flush()),
                               p.stdin.close), daemon=True).start()
        _pump(lambda: p.stdout.read1(65536), conn.sendall, conn.close)
        p.wait()
    _serve(path, handle)


def serve_fetch_socket(path, cafile=None, host_suffix=None,
                       max_bytes=DEFAULT_MAX_BYTES):
    """One request per connection: a JSON line naming a URL, then the body.

    The restrictions are enforced HERE, on the machine holding the ticket. A
    caller on the far end of a forwarded socket is exactly who they would be
    protecting us from, so their copy of the rules would be worth nothing."""
    def handle(conn):
        streaming = False
        http_conn = None
        try:
            buf = b''
            while b'\n' not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf += chunk
                if len(buf) > 8192:
                    raise FetchRefused('request line too long')
            req = json.loads(buf.split(b'\n', 1)[0].decode('utf-8'))
            url = str(req.get('url', ''))[:2048]
            # A caller may ask for a smaller cap than this one, never a larger:
            # the limit belongs to the machine holding the credential, and the
            # far end is who it exists to constrain.
            cap = max_bytes
            try:
                asked = int(req.get('max_bytes') or 0)
                if 0 < asked < cap:
                    cap = asked
            except (TypeError, ValueError):
                pass
            log('fetch request: %s' % url)

            # One GET. Everything that can be refused is refused before the
            # header line goes out, so a refusal is a clean "no" rather than a
            # truncated body.
            http_conn, resp, _p = _open_response(url, cafile=cafile,
                                                 host_suffix=host_suffix)
            conn.sendall(b'{"ok": true}\n')
            streaming = True
            total, got = _stream(resp, lambda b: conn.sendall(b'%08x\r\n' % len(b) + b),
                                 cap)
            conn.sendall(b'00000000\r\n' + json.dumps(
                {'ok': True, 'bytes': total, 'sha256': got}).encode() + b'\n')
        except Exception as exc:
            err = json.dumps({'ok': False, 'error': str(exc)[:400]}).encode() + b'\n'
            try:
                # Mid-stream, the failure has to reach the far end as a trailer,
                # because the header already promised a body. No trailer means
                # no file: the remote will not rename what it cannot confirm.
                conn.sendall((b'00000000\r\n' if streaming else b'') + err)
            except OSError:
                pass
        finally:
            for c in (http_conn, conn):
                try:
                    if c is not None:
                        c.close()
                except OSError:
                    pass
    _serve(path, handle)

def main():
    parser = argparse.ArgumentParser(
        prog='mcp-krb-bridge',
        description='stdio <-> Streamable-HTTP MCP bridge with Kerberos (SPNEGO) SSO')
    parser.add_argument('url', nargs='?',
                        help='remote MCP endpoint, e.g. https://mcp.internal.example/mcp')
    parser.add_argument('--ca', metavar='PEM', default=None,
                        help='trust only this CA bundle instead of the system store '
                             '(IPA-enrolled machines already trust the IPA CA system-wide)')

    # Fetch one file. For content that must arrive byte-exact, so it never
    # passes through a model.
    parser.add_argument('--fetch', metavar='URL', default=None,
                        help='fetch URL over SPNEGO and write it to -o, instead of '
                             'bridging stdio')
    parser.add_argument('-o', '--output', metavar='PATH', default=None,
                        help='destination for --fetch')
    parser.add_argument('--sha256', metavar='HEX', default=None,
                        help='verify the body before the file appears; a mismatch '
                             'leaves nothing behind')
    parser.add_argument('--max-bytes', type=int, default=DEFAULT_MAX_BYTES,
                        help='refuse a body larger than this (default %d)' % DEFAULT_MAX_BYTES)
    parser.add_argument('--force', action='store_true', help='overwrite an existing file')
    parser.add_argument('--allow-outside', action='store_true',
                        help='permit a destination outside the working directory')
    parser.add_argument('--allow-host-suffix', metavar='SUFFIX', default=None,
                        help='hosts allowed for --fetch and --put (default: the Kerberos '
                             'realm)')

    # Send a file or folder. The bytes go from disk to the server and never
    # pass through a model either.
    parser.add_argument('--put', nargs=2, metavar=('PATH', 'URL'), default=None,
                        help='send a file or folder into the WebDAV folder at URL over '
                             'SPNEGO, instead of bridging stdio')
    parser.add_argument('--replace', action='store_true',
                        help='let --put write over what is already there')

    # Serve, so a machine with no ticket can use this one's.
    parser.add_argument('--listen', metavar='SOCKET', default=None,
                        help='serve MCP over a 0600 Unix socket instead of stdio, for '
                             'forwarding with ssh -R')
    parser.add_argument('--fetch-listen', metavar='SOCKET', default=None,
                        help='serve --fetch requests over a 0600 Unix socket')
    parser.add_argument('--git-listen', metavar='SOCKET', default=None,
                        help='serve git over a 0600 Unix socket, as an authenticating '
                             'HTTP proxy for a host that holds no ticket (krb-git)')
    parser.add_argument('--browser-listen', metavar='PORT', type=int, default=None,
                        help='serve a browser on this loopback port, as an authenticating '
                             'proxy for https:// addresses in the realm, with the '
                             'certificates --browser-init made')
    parser.add_argument('--browser-init', action='store_true',
                        help='make the certificates --browser-listen answers with, or keep '
                             'the ones there while they are good, and print as JSON what a '
                             'browser has to be given: the certificate to trust')
    parser.add_argument('--browser-dir', metavar='DIR', default=_BROWSER_DIR,
                        help='where those certificates are kept (default %s)' % _BROWSER_DIR)
    parser.add_argument('--browser-client', metavar='PEM', default=None,
                        help='with --browser-init: the one client certificate the relay '
                             'serves, as a file or - for standard input. Its key is the '
                             'browser\'s and is never given to the relay')
    parser.add_argument('--browser-renew', action='store_true',
                        help='with --browser-init: make new certificates even if the ones '
                             'there are still good')
    parser.add_argument('--browser-log-requests', action='store_true',
                        help='with --browser-listen: log every request (host and path). '
                             'Off by default, because that is the browsing of whoever '
                             'uses the relay')
    opts = parser.parse_args()

    host_suffix = opts.allow_host_suffix or _realm_suffix()

    if opts.browser_init:
        try:
            client = None
            if opts.browser_client == '-':
                client = sys.stdin.read()
            elif opts.browser_client:
                client = _read_pem(opts.browser_client)
            if not host_suffix:
                raise RelayIdentityError('--browser-init has to know the realm, which the '
                                         'certificates are limited to. Set default_realm in '
                                         '/etc/krb5.conf or pass --allow-host-suffix.')
            print(json.dumps(browser_init(opts.browser_dir, host_suffix, client=client,
                                          renew=opts.browser_renew)))
        except (RelayIdentityError, OSError) as exc:
            log('%s' % exc)
            sys.exit(3)
        return

    if opts.fetch:
        if not opts.output:
            parser.error('--fetch needs -o PATH')
        # Policy first, credentials second. A bad URL or a dangerous destination
        # is knowable without a ticket, and reporting "no Kerberos credentials"
        # for a refused destination sends people to fix the wrong thing.
        try:
            _check_url(opts.fetch, host_suffix)
            _check_dest(opts.output, opts.force, opts.allow_outside)
        except FetchRefused as exc:
            log('refused: %s' % exc)
            sys.exit(5)
        try:
            check_credentials()
        except Exception as exc:
            log('no usable Kerberos credentials: %s' % exc)
            sys.exit(2)
        try:
            n, got = fetch_to_file(opts.fetch, opts.output, sha256=opts.sha256,
                                   max_bytes=opts.max_bytes, force=opts.force,
                                   allow_outside=opts.allow_outside, cafile=opts.ca,
                                   host_suffix=host_suffix)
        except FetchRefused as exc:
            log('refused: %s' % exc); sys.exit(5)
        except ValueError as exc:
            log('%s' % exc); sys.exit(4)
        except Exception as exc:
            log('fetch failed: %s' % exc); sys.exit(3)
        log('wrote %s (%d bytes, sha256 %s)' % (opts.output, n, got))
        return

    if opts.put:
        source, url = opts.put
        # Policy first, credentials second, for the reason --fetch gives.
        try:
            _check_put_url(url, host_suffix)
            plan = _put_plan(source)
        except FetchRefused as exc:
            log('refused: %s' % exc)
            sys.exit(5)
        try:
            check_credentials()
        except Exception as exc:
            log('no usable Kerberos credentials: %s' % exc)
            sys.exit(2)
        try:
            n_files, n_folders, n_bytes = put_tree(plan, url, replace=opts.replace,
                                                   cafile=opts.ca)
        except FetchRefused as exc:
            log('refused: %s' % exc); sys.exit(5)
        except PutMismatch as exc:
            log('%s' % exc); sys.exit(4)
        except Exception as exc:
            log('send failed: %s' % exc); sys.exit(3)
        log('sent %d files in %d folders (%d bytes) to %s; every name and size checked'
            % (n_files, n_folders, n_bytes, url))
        return

    if opts.fetch_listen:
        try:
            check_credentials()
        except Exception as exc:
            log('no usable Kerberos credentials: %s' % exc); sys.exit(2)
        serve_fetch_socket(opts.fetch_listen, cafile=opts.ca,
                           host_suffix=host_suffix, max_bytes=opts.max_bytes)
        return

    if opts.git_listen:
        try:
            check_credentials()
        except Exception as exc:
            log('no usable Kerberos credentials: %s' % exc); sys.exit(2)
        serve_git_socket(opts.git_listen, cafile=opts.ca, host_suffix=host_suffix)
        return

    if opts.browser_listen is not None:
        # No ticket is asked for here: a browser that arrives without one is
        # told so on the page, and the next request finds the new ticket.
        serve_browser_port(opts.browser_listen, opts.browser_dir, cafile=opts.ca,
                           host_suffix=host_suffix, verbose=opts.browser_log_requests)
        return

    if not opts.url:
        parser.error('a URL is required unless --fetch, --put, --fetch-listen, --git-listen, '
                     '--browser-listen or --browser-init is used')

    if opts.listen:
        try:
            check_credentials()
        except Exception as exc:
            log('no usable Kerberos credentials: %s' % exc); sys.exit(2)
        serve_mcp_socket(opts.listen, opts.url, cafile=opts.ca)
        return

    # Keep pipes UTF-8 with plain \n on every platform (matters on Windows).
    for stream in (sys.stdin, sys.stdout):
        if hasattr(stream, 'reconfigure'):
            try:
                stream.reconfigure(encoding='utf-8', newline='\n')
            except Exception:
                pass

    try:
        check_credentials()
    except Exception as exc:
        log('no usable Kerberos credentials - are you logged in to an IPA-enrolled '
            'machine? Run `klist`; if empty, `kinit`. Detail: %s' % exc)
        sys.exit(3)

    bridge = Bridge(opts.url, cafile=opts.ca)
    log('bridging stdio <-> %s%s' % (opts.url, ' (auth DISABLED)' if NOAUTH else ' with Kerberos SSO'))

    workers = []
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        t = threading.Thread(target=bridge.handle, args=(line,), daemon=True)
        t.start()
        workers.append(t)
        workers = [w for w in workers if w.is_alive()]

    for w in workers:
        w.join(timeout=10)
    bridge.close()


if __name__ == '__main__':
    main()
