"""uploads.py - files a tool receives, sent beside the MCP call instead of inside it.

An MCP tool call carries JSON, so a file can only travel inside one as base64:
a third larger, held whole in memory three times over, and written out by a
model that may not hold the file at all. Here a tool opens an upload slot
instead, the client sends the bytes to the slot's address in an ordinary HTTP
PUT, and the tool's next call takes them:

    p = require(ctx, 'start_image_upload')
    return uploads.open(p, filename='cover.png', size=48213,
                        content_type='image/png', allowed_types={'image/png'})
    # -> {'uploadId', 'url', 'method': 'PUT', 'headers', 'expiresAt'}

    p = require(ctx, 'add_image')
    with uploads.take(p, upload_id) as upload:
        data = upload.read()          # or upload.path, to stream it on

What keeps a slot safe:

  - The PUT goes through the same SpnegoAuthMiddleware as every MCP request, so
    a slot's address is not a bearer credential. Only the principal who opened
    it may send to it, and only that principal may take what arrived. Someone
    who reads the address in a log can do nothing with it.
  - A slot takes one file of the declared type and exact size, and of the
    declared SHA-256 when one was given. Anything else is refused before a byte
    is kept, or deleted the moment it differs.
  - Slots live in this process's memory, for a few minutes. A restart forgets
    them, and the spool directory is emptied at start, so nothing outlives the
    slot it was sent for.
  - Bytes go to a private spool directory (0700, files 0600), never into a
    tool's reach until taken, and are never decoded, parsed or logged here:
    checking what a file holds is the job of the service it is meant for.
  - The spool has a quota counted when a slot opens, not when bytes arrive, so
    open slots can never add up to more than it holds.

Browsers send Kerberos as readily as a cookie, so a request a browser marks as
coming from another site (Sec-Fetch-Site) is refused, as the policy editor does.
A cross-site PUT also needs a CORS preflight, which nothing here answers.

No dependency on the MCP SDK: an ASGI app plus a small store, testable alone.
"""
import hashlib
import json
import os
import re
import secrets
import shutil
import sys
import threading
import time

# Must match spnego_asgi.SCOPE_PRINCIPAL. Duplicated, not imported, as in
# authz_editor.py, so this module loads without gssapi; a test holds them equal.
SCOPE_PRINCIPAL = 'krb_principal'

PREFIX = '/uploads/'
_ID = re.compile(r'^[A-Za-z0-9_-]{32}$')
_SHA256 = re.compile(r'^[0-9a-f]{64}$')
# A media type as a client declares it: type/subtype, no parameters. Parameters
# (charset and the like) would let two spellings name one type and slip past an
# allowlist compared as text.
_TYPE = re.compile(r'^[a-z0-9][a-z0-9!#$&^_.+-]{0,126}/[a-z0-9][a-z0-9!#$&^_.+-]{0,126}$')
_NAME_MAX = 255
_CHUNK = 64 * 1024

DEFAULT_DIR = '/var/cache/mcp-server/uploads'
# Defaults only; each is a site.env key (from_environment, `limits` below). Sized
# for documents and pictures on a host whose disk nobody planned for files; a
# deployment that takes video or datasets raises them.
DEFAULT_MAX_BYTES = 64 * 1024 * 1024
DEFAULT_SPOOL_BYTES = 1024 * 1024 * 1024
DEFAULT_TTL = 15 * 60
DEFAULT_MAX_OPEN = 20
_SIZE = re.compile(r'^([1-9][0-9]{0,14})([kmg]?)$')
_UNITS = {'': 1, 'k': 1024, 'm': 1024 ** 2, 'g': 1024 ** 3}


class UploadError(Exception):
    """A refusal a tool can pass on. `code` is stable and meant for the caller:
    NOT_FOUND (no such slot for this caller, or it expired), NOT_YET (the bytes
    have not arrived), TOO_LARGE, TYPE_NOT_ALLOWED, INVALID, SPOOL_FULL,
    TOO_MANY_OPEN, UNAVAILABLE (the spool cannot be written)."""

    def __init__(self, code, detail=''):
        super().__init__(code if not detail else '%s: %s' % (code, detail))
        self.code = code
        self.detail = detail


def _default_audit(event):
    sys.stderr.write(json.dumps(event) + '\n')
    sys.stderr.flush()


class Upload:
    """What a slot received, taken by the principal who opened it. The file is
    deleted when the `with` block ends (or on close()), so read it or stream it
    on inside the block."""

    def __init__(self, path, filename, size, content_type, sha256):
        self.path = path
        self.filename = filename
        self.size = size
        self.content_type = content_type
        self.sha256 = sha256

    def read(self):
        with open(self.path, 'rb') as f:
            return f.read()

    def close(self):
        try:
            os.unlink(self.path)
        except FileNotFoundError:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


class _Slot:
    __slots__ = ('principal', 'filename', 'size', 'content_type', 'sha256',
                 'expires', 'state')

    def __init__(self, principal, filename, size, content_type, sha256, expires):
        self.principal = principal
        self.filename = filename
        self.size = size
        self.content_type = content_type
        self.sha256 = sha256
        self.expires = expires
        self.state = 'open'           # open -> receiving -> ready; receiving -> open on a failed PUT


class Uploads:
    """The slots, their spool directory, and the ASGI app that receives PUTs.

    `public_origin` is where clients reach this server, e.g.
    'https://mcp.example.internal'; a slot's url is that origin plus PREFIX plus
    its id."""

    def __init__(self, directory, public_origin, max_bytes=DEFAULT_MAX_BYTES,
                 spool_bytes=DEFAULT_SPOOL_BYTES, ttl=DEFAULT_TTL, audit=None,
                 clock=time.time, max_open=DEFAULT_MAX_OPEN):
        self.directory = directory
        self.public_origin = public_origin.rstrip('/')
        self.max_bytes = int(max_bytes)
        self.spool_bytes = int(spool_bytes)
        self.ttl = int(ttl)
        self.max_open = int(max_open)
        if min(self.max_bytes, self.spool_bytes, self.ttl, self.max_open) < 1:
            raise ValueError('upload limits must be positive')
        if self.spool_bytes < self.max_bytes:
            raise ValueError('the spool (%d bytes) cannot hold one largest file (%d bytes)'
                             % (self.spool_bytes, self.max_bytes))
        self.audit = audit or _default_audit
        self.clock = clock
        self._slots = {}
        self._lock = threading.Lock()
        self._ready = False

    # ------------------------------------------------------------ the spool
    def _spool(self):
        """Creates the spool on first use and empties it of anything an earlier
        process left: those slots are gone, so their files can never be taken.
        Raises UNAVAILABLE when it cannot, so a tool says so instead of handing
        out an address that will fail."""
        if self._ready:
            return self.directory
        try:
            os.makedirs(self.directory, mode=0o700, exist_ok=True)
            os.chmod(self.directory, 0o700)
            for name in os.listdir(self.directory):
                p = os.path.join(self.directory, name)
                if os.path.isdir(p) and not os.path.islink(p):
                    shutil.rmtree(p, ignore_errors=True)
                else:
                    os.unlink(p)
        except OSError as e:
            raise UploadError('UNAVAILABLE', e.__class__.__name__)
        self._ready = True
        return self.directory

    def _path(self, upload_id, part=False):
        return os.path.join(self.directory, upload_id + ('.part' if part else ''))

    def _sweep(self, now):
        """Drops expired slots and their files. Called under the lock."""
        for upload_id in [i for i, s in self._slots.items() if s.expires <= now]:
            slot = self._slots.pop(upload_id)
            for part in (False, True):
                try:
                    os.unlink(self._path(upload_id, part))
                except FileNotFoundError:
                    pass
            self.audit({'event': 'upload.expired', 'principal': slot.principal,
                        'upload': upload_id[:8], 'state': slot.state})

    # ------------------------------------------------------------- for tools
    def open(self, principal, *, filename, size, content_type, allowed_types,
             max_bytes=None, sha256=None):
        """Opens a slot for one file and returns how to send it:
        {uploadId, url, method, headers, expiresAt}. `allowed_types` and
        `max_bytes` are the tool's own limits; `max_bytes` can only narrow the
        server's. `sha256`, hex, is optional: given, the bytes must match it."""
        if not principal:
            raise UploadError('INVALID', 'no principal')
        if not isinstance(filename, str) or not filename.strip() or len(filename) > _NAME_MAX \
                or any(c in filename for c in '/\\\x00') or any(ord(c) < 32 for c in filename):
            raise UploadError('INVALID', 'filename')
        if isinstance(size, bool) or not isinstance(size, int) or size < 1:
            raise UploadError('INVALID', 'size')
        limit = self.max_bytes if max_bytes is None else min(int(max_bytes), self.max_bytes)
        if size > limit:
            raise UploadError('TOO_LARGE', '%d bytes at most' % limit)
        content_type = str(content_type or '').strip().lower()
        allowed = {str(t).strip().lower() for t in allowed_types or ()}
        if not _TYPE.match(content_type) or content_type not in allowed:
            raise UploadError('TYPE_NOT_ALLOWED', ', '.join(sorted(allowed)))
        if sha256 is not None:
            sha256 = str(sha256).strip().lower()
            if not _SHA256.match(sha256):
                raise UploadError('INVALID', 'sha256')

        self._spool()
        with self._lock:
            now = self.clock()
            self._sweep(now)
            if sum(1 for s in self._slots.values() if s.principal == principal) >= self.max_open:
                raise UploadError('TOO_MANY_OPEN')
            if sum(s.size for s in self._slots.values()) + size > self.spool_bytes:
                raise UploadError('SPOOL_FULL')
            upload_id = secrets.token_urlsafe(24)          # 32 characters, 192 bits
            expires = now + self.ttl
            self._slots[upload_id] = _Slot(principal, filename, size, content_type, sha256, expires)
        self.audit({'event': 'upload.open', 'principal': principal, 'upload': upload_id[:8],
                    'size': size, 'type': content_type})
        return {
            'uploadId': upload_id,
            'url': self.public_origin + PREFIX + upload_id,
            'method': 'PUT',
            'headers': {'Content-Type': content_type, 'Content-Length': str(size)},
            'expiresAt': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(expires)),
        }

    def take(self, principal, upload_id):
        """The file a slot received, for the principal who opened it; the slot
        is then closed, so a file is taken once. NOT_FOUND for an unknown,
        expired or someone else's slot (one answer, so ids cannot be probed),
        NOT_YET when the bytes have not arrived."""
        with self._lock:
            self._sweep(self.clock())
            slot = self._slots.get(upload_id) if isinstance(upload_id, str) else None
            if slot is None or slot.principal != principal:
                raise UploadError('NOT_FOUND')
            if slot.state != 'ready':
                raise UploadError('NOT_YET')
            del self._slots[upload_id]
        self.audit({'event': 'upload.take', 'principal': principal, 'upload': upload_id[:8],
                    'size': slot.size})
        return Upload(self._path(upload_id), slot.filename, slot.size, slot.content_type,
                      slot.sha256)

    # ------------------------------------------------------- the HTTP side
    async def __call__(self, scope, receive, send):
        principal = scope.get(SCOPE_PRINCIPAL)
        method = scope.get('method', '')
        upload_id = scope.get('path', '')[len(PREFIX):]
        headers = {k.decode('latin-1').lower(): v.decode('latin-1')
                   for k, v in scope.get('headers') or []}

        if not principal:                     # the middleware never lets this happen
            return await _answer(send, 401, 'SIGNED_OUT')
        if headers.get('sec-fetch-site', 'none') not in ('none', 'same-origin'):
            return await _answer(send, 403, 'CROSS_SITE')
        if method != 'PUT':
            return await _answer(send, 405, 'METHOD', {'allow': 'PUT'})
        if not _ID.match(upload_id):
            return await _answer(send, 404, 'NOT_FOUND')

        with self._lock:
            self._sweep(self.clock())
            slot = self._slots.get(upload_id)
            if slot is None or slot.principal != principal:
                slot = None
            elif slot.state != 'open':
                busy = slot.state
                slot = False
            else:
                slot.state = 'receiving'
        if slot is None:
            return await _answer(send, 404, 'NOT_FOUND')
        if slot is False:
            return await _answer(send, 409, 'ALREADY_SENT' if busy == 'ready' else 'IN_PROGRESS')

        outcome = await self._receive(slot, upload_id, headers, receive)
        with self._lock:
            if outcome == 'ready':
                slot.state = 'ready'
            elif self._slots.get(upload_id) is slot:
                slot.state = 'open'          # a failed send may be repeated until the slot expires
        self.audit({'event': 'upload.put', 'principal': principal, 'upload': upload_id[:8],
                    'outcome': outcome})
        if outcome == 'ready':
            return await _answer(send, 201, None, body={'uploadId': upload_id, 'size': slot.size})
        status = {'LENGTH_REQUIRED': 411, 'TOO_LARGE': 413, 'TYPE_NOT_ALLOWED': 415,
                  'UNAVAILABLE': 503}.get(outcome, 400)
        return await _answer(send, status, outcome)

    async def _receive(self, slot, upload_id, headers, receive):
        """Streams the body into <id>.part, then renames it to <id> once its size
        and hash are right. Returns 'ready' or the refusal's code."""
        if headers.get('content-type', '').split(';')[0].strip().lower() != slot.content_type:
            return 'TYPE_NOT_ALLOWED'
        length = headers.get('content-length')
        if length is None or not length.isdigit():
            return 'LENGTH_REQUIRED'
        if int(length) != slot.size:
            return 'SIZE_MISMATCH' if int(length) < slot.size else 'TOO_LARGE'

        part = self._path(upload_id, part=True)
        digest = hashlib.sha256()
        got = 0
        try:
            fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        except OSError:
            return 'UNAVAILABLE'
        try:
            with os.fdopen(fd, 'wb') as f:
                while True:
                    msg = await receive()
                    if msg['type'] == 'http.disconnect':
                        raise _Abort('DISCONNECTED')
                    chunk = msg.get('body', b'')
                    got += len(chunk)
                    if got > slot.size:
                        raise _Abort('TOO_LARGE')
                    if chunk:
                        f.write(chunk)
                        digest.update(chunk)
                    if not msg.get('more_body', False):
                        break
            if got != slot.size:
                raise _Abort('SIZE_MISMATCH')
            if slot.sha256 and digest.hexdigest() != slot.sha256:
                raise _Abort('HASH_MISMATCH')
            os.replace(part, self._path(upload_id))
        except _Abort as a:
            _unlink(part)
            return a.code
        except OSError:
            _unlink(part)
            return 'UNAVAILABLE'
        slot.sha256 = digest.hexdigest()
        return 'ready'


class _Abort(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _unlink(path):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


async def _answer(send, status, code, extra_headers=None, body=None):
    payload = json.dumps(body if body is not None else {'error': code}).encode()
    hdrs = [(b'content-type', b'application/json'), (b'content-length', str(len(payload)).encode()),
            (b'cache-control', b'no-store')]
    for k, v in (extra_headers or {}).items():
        hdrs.append((k.encode('latin-1'), v.encode('latin-1')))
    await send({'type': 'http.response.start', 'status': status, 'headers': hdrs})
    await send({'type': 'http.response.body', 'body': payload})


class Dispatch:
    """Routes HTTP requests under PREFIX to the uploads app and everything else
    (lifespan and websocket scopes included) to the wrapped app."""

    def __init__(self, default_app, uploads_app):
        self.default_app = default_app
        self.uploads_app = uploads_app

    async def __call__(self, scope, receive, send):
        if scope.get('type') == 'http' and scope.get('path', '').startswith(PREFIX):
            await self.uploads_app(scope, receive, send)
        else:
            await self.default_app(scope, receive, send)


def parse_size(name, text):
    """A size as nginx writes one: bytes, or a whole number of k, m or g (powers of
    1024, either case). One parser for the server and for run.sh, which renders
    the same value into nginx's cap, so the two cannot disagree."""
    m = _SIZE.match(str(text).strip().lower())
    if not m:
        raise ValueError('%s is %r. Want a size like 67108864, 64m or 2g.' % (name, text))
    return int(m.group(1)) * _UNITS[m.group(2)]


def _whole(name, text, low, high):
    text = str(text).strip()
    if not text.isdigit() or not low <= int(text) <= high:
        raise ValueError('%s is %r. Want a whole number from %d to %d.' % (name, text, low, high))
    return int(text)


def limits(environ=None):
    """The upload limits a deployment set, checked: (max_bytes, spool_bytes, ttl,
    max_open). Unset keys take the defaults. Raises ValueError naming the key.

      MCP_UPLOAD_MAX_BYTES    largest file a slot may take (default 64m). run.sh
                              writes the same number into nginx's
                              `location ^~ /uploads/` client_max_body_size.
      MCP_UPLOAD_SPOOL_BYTES  all open slots together, reserved at open (default
                              1g); at least MCP_UPLOAD_MAX_BYTES.
      MCP_UPLOAD_TTL          seconds a slot stays open (default 900; 60 to 86400)
      MCP_UPLOAD_MAX_OPEN     open slots per principal (default 20; 1 to 10000)"""
    env = os.environ if environ is None else environ
    get = lambda k: (env.get(k) or '').strip()
    max_bytes = parse_size('MCP_UPLOAD_MAX_BYTES', get('MCP_UPLOAD_MAX_BYTES')) \
        if get('MCP_UPLOAD_MAX_BYTES') else DEFAULT_MAX_BYTES
    spool = parse_size('MCP_UPLOAD_SPOOL_BYTES', get('MCP_UPLOAD_SPOOL_BYTES')) \
        if get('MCP_UPLOAD_SPOOL_BYTES') else max(DEFAULT_SPOOL_BYTES, max_bytes)
    ttl = _whole('MCP_UPLOAD_TTL', get('MCP_UPLOAD_TTL'), 60, 86400) \
        if get('MCP_UPLOAD_TTL') else DEFAULT_TTL
    max_open = _whole('MCP_UPLOAD_MAX_OPEN', get('MCP_UPLOAD_MAX_OPEN'), 1, 10000) \
        if get('MCP_UPLOAD_MAX_OPEN') else DEFAULT_MAX_OPEN
    if spool < max_bytes:
        raise ValueError('MCP_UPLOAD_SPOOL_BYTES (%d bytes) is smaller than '
                         'MCP_UPLOAD_MAX_BYTES (%d bytes), so no slot of the largest '
                         'size could ever open.' % (spool, max_bytes))
    return max_bytes, spool, ttl, max_open


def from_environment(spn, audit=None):
    """The server's Uploads, configured from the environment: the limits above,
    plus

      MCP_UPLOAD_DIR          spool directory (default /var/cache/mcp-server/uploads,
                              the unit's CacheDirectory; elsewhere it must be
                              writable under ProtectSystem=strict)
      MCP_PUBLIC_ORIGIN       where clients reach this server; default
                              https://<the host in MCP_SPN>

    A bad value stops the server at start, naming the key. The spool is created
    on a tool's first open(), so a server whose tools never take files writes
    nothing."""
    host = spn.partition('@')[2]
    origin = os.environ.get('MCP_PUBLIC_ORIGIN', '').strip() or 'https://' + host
    max_bytes, spool, ttl, max_open = limits()
    return Uploads(
        os.environ.get('MCP_UPLOAD_DIR', '').strip() or DEFAULT_DIR,
        origin, max_bytes=max_bytes, spool_bytes=spool, ttl=ttl, max_open=max_open,
        audit=audit,
    )


if __name__ == '__main__':
    # `python3 uploads.py limits`: run.sh checks site.env's values with the same
    # parser the server uses and prints them as bytes and seconds, one per line.
    if sys.argv[1:] != ['limits']:
        sys.exit('usage: uploads.py limits')
    try:
        print('\n'.join(str(v) for v in limits()))
    except ValueError as e:
        sys.exit(str(e))
