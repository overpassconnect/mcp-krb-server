"""Tests for server/uploads.py: files a tool receives through a slot [U1].

Hermetic: no MCP SDK, no KDC. The uploads app is ASGI, driven here with the
caller's principal already on the scope, as SpnegoAuthMiddleware leaves it.
Run: python -m unittest (from tests/python)."""
import asyncio
import hashlib
import os
import re
import shutil
import stat
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, '..', '..'))
sys.path.insert(0, os.path.join(REPO, 'server'))

import uploads                                       # noqa: E402

SCOPE_PRINCIPAL = uploads.SCOPE_PRINCIPAL

ALICE = 'alice@EXAMPLE.INTERNAL'
BOB = 'bob@EXAMPLE.INTERNAL'
PNG = b'\x89PNG\r\n\x1a\n' + bytes(range(256)) * 4


def run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


async def _put(app, path, body, principal=ALICE, headers=None, method='PUT', chunks=None):
    hdrs = {'content-type': 'image/png', 'content-length': str(len(body))}
    hdrs.update({k.lower(): v for k, v in (headers or {}).items()})
    hdrs = {k: v for k, v in hdrs.items() if v is not None}
    scope = {'type': 'http', 'method': method, 'path': path,
             'headers': [(k.encode(), v.encode()) for k, v in hdrs.items()]}
    if principal:
        scope[SCOPE_PRINCIPAL] = principal
    parts = chunks if chunks is not None else [body]
    queue = [{'type': 'http.request', 'body': p, 'more_body': i < len(parts) - 1}
             for i, p in enumerate(parts)]
    sent = []

    async def receive():
        return queue.pop(0) if queue else {'type': 'http.disconnect'}

    async def send(msg):
        sent.append(msg)

    await app(scope, receive, send)
    start = next(m for m in sent if m['type'] == 'http.response.start')
    out = b''.join(m.get('body', b'') for m in sent if m['type'] == 'http.response.body')
    return start['status'], out


class Clock:
    def __init__(self):
        self.now = 1_800_000_000.0

    def __call__(self):
        return self.now


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.dir = os.path.join(self.tmp, 'spool')
        self.clock = Clock()
        self.events = []
        self.up = uploads.Uploads(self.dir, 'https://mcp.example.internal/', max_bytes=4096,
                                  spool_bytes=10_000, ttl=900, audit=self.events.append,
                                  clock=self.clock)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def open(self, principal=ALICE, body=PNG, **kw):
        args = dict(filename='cover.png', size=len(body), content_type='image/png',
                    allowed_types={'image/png', 'image/jpeg'})
        args.update(kw)
        return self.up.open(principal, **args)

    def path_of(self, slot):
        return '/uploads/' + slot['uploadId']

    def files(self):
        return sorted(os.listdir(self.dir)) if os.path.isdir(self.dir) else []


class Open(Base):
    def test_answers_how_to_send(self):
        slot = self.open()
        self.assertRegex(slot['uploadId'], r'^[A-Za-z0-9_-]{32}$')
        self.assertEqual(slot['url'], 'https://mcp.example.internal/uploads/' + slot['uploadId'])
        self.assertEqual(slot['method'], 'PUT')
        self.assertEqual(slot['headers'], {'Content-Type': 'image/png', 'Content-Length': str(len(PNG))})
        self.assertRegex(slot['expiresAt'], r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$')

    def test_ids_differ(self):
        self.assertNotEqual(self.open()['uploadId'], self.open()['uploadId'])

    def test_refusals(self):
        cases = [
            (dict(content_type='image/gif'), 'TYPE_NOT_ALLOWED'),
            (dict(content_type='image/png; charset=x'), 'TYPE_NOT_ALLOWED'),
            (dict(size=5000), 'TOO_LARGE'),
            (dict(size=2000, max_bytes=1000), 'TOO_LARGE'),          # a tool narrows, never widens
            (dict(size=2000, max_bytes=10**9), None),
            (dict(size=0), 'INVALID'),
            (dict(size=True), 'INVALID'),
            (dict(size='12'), 'INVALID'),
            (dict(filename='../x.png'), 'INVALID'),
            (dict(filename='a\\b.png'), 'INVALID'),
            (dict(filename='a\nb.png'), 'INVALID'),
            (dict(filename=''), 'INVALID'),
            (dict(sha256='nothex'), 'INVALID'),
        ]
        for kw, code in cases:
            with self.subTest(kw=kw):
                if code is None:
                    self.open(**kw)
                    continue
                with self.assertRaises(uploads.UploadError) as e:
                    self.open(**kw)
                self.assertEqual(e.exception.code, code)

    def test_no_principal(self):
        with self.assertRaises(uploads.UploadError):
            self.open(principal='')

    def test_spool_quota_is_counted_at_open(self):
        self.open(size=4000)
        self.open(size=4000)
        with self.assertRaises(uploads.UploadError) as e:
            self.open(size=4000)
        self.assertEqual(e.exception.code, 'SPOOL_FULL')

    def test_open_slots_per_principal(self):
        self.up.spool_bytes = 10**9
        for _ in range(uploads.DEFAULT_MAX_OPEN):
            self.open(size=1)
        with self.assertRaises(uploads.UploadError) as e:
            self.open(size=1)
        self.assertEqual(e.exception.code, 'TOO_MANY_OPEN')
        self.open(principal=BOB, size=1)                      # one caller cannot use up another's

    def test_spool_is_private_and_emptied_at_first_use(self):
        os.makedirs(self.dir)
        for name in ('stale', 'stale.part'):
            open(os.path.join(self.dir, name), 'wb').close()
        os.makedirs(os.path.join(self.dir, 'olddir'))
        self.open()
        self.assertEqual(self.files(), [])
        if os.name == 'posix':                       # modes mean nothing on Windows
            self.assertEqual(stat.S_IMODE(os.stat(self.dir).st_mode), 0o700)

    def test_unwritable_spool_says_so(self):
        blocker = os.path.join(self.tmp, 'file')
        open(blocker, 'w').close()
        up = uploads.Uploads(os.path.join(blocker, 'spool'), 'https://h')
        with self.assertRaises(uploads.UploadError) as e:
            up.open(ALICE, filename='a.png', size=1, content_type='image/png', allowed_types={'image/png'})
        self.assertEqual(e.exception.code, 'UNAVAILABLE')


class SendAndTake(Base):
    def test_round_trip(self):
        slot = self.open()
        self.assertEqual(run(_put(self.up, self.path_of(slot), PNG))[0], 201)
        with self.up.take(ALICE, slot['uploadId']) as got:
            self.assertEqual(got.read(), PNG)
            self.assertEqual((got.filename, got.size, got.content_type),
                             ('cover.png', len(PNG), 'image/png'))
            self.assertEqual(got.sha256, hashlib.sha256(PNG).hexdigest())
            if os.name == 'posix':
                self.assertEqual(stat.S_IMODE(os.stat(got.path).st_mode), 0o600)
        self.assertEqual(self.files(), [])                    # deleted once the block ends
        with self.assertRaises(uploads.UploadError) as e:      # taken once
            self.up.take(ALICE, slot['uploadId'])
        self.assertEqual(e.exception.code, 'NOT_FOUND')

    def test_body_in_chunks(self):
        slot = self.open()
        chunks = [PNG[:100], PNG[100:700], PNG[700:]]
        self.assertEqual(run(_put(self.up, self.path_of(slot), PNG, chunks=chunks))[0], 201)
        with self.up.take(ALICE, slot['uploadId']) as got:
            self.assertEqual(got.read(), PNG)

    def test_before_the_bytes(self):
        slot = self.open()
        with self.assertRaises(uploads.UploadError) as e:
            self.up.take(ALICE, slot['uploadId'])
        self.assertEqual(e.exception.code, 'NOT_YET')

    def test_another_principal_can_neither_send_nor_take(self):
        slot = self.open()
        self.assertEqual(run(_put(self.up, self.path_of(slot), PNG, principal=BOB))[0], 404)
        self.assertEqual(run(_put(self.up, self.path_of(slot), PNG))[0], 201)
        with self.assertRaises(uploads.UploadError) as e:
            self.up.take(BOB, slot['uploadId'])
        self.assertEqual(e.exception.code, 'NOT_FOUND')       # the same answer as an unknown id
        self.up.take(ALICE, slot['uploadId']).close()

    def test_unknown_and_malformed_ids(self):
        self.assertEqual(run(_put(self.up, '/uploads/' + 'A' * 32, PNG))[0], 404)
        self.assertEqual(run(_put(self.up, '/uploads/../etc', PNG))[0], 404)
        self.assertEqual(run(_put(self.up, '/uploads/', PNG))[0], 404)
        with self.assertRaises(uploads.UploadError):
            self.up.take(ALICE, None)

    def test_sent_once(self):
        slot = self.open()
        run(_put(self.up, self.path_of(slot), PNG))
        status, body = run(_put(self.up, self.path_of(slot), PNG))
        self.assertEqual((status, body), (409, b'{"error": "ALREADY_SENT"}'))

    def test_hash_given_at_open(self):
        slot = self.open(sha256=hashlib.sha256(PNG).hexdigest().upper())
        bad = PNG[:-1] + b'\x00'
        self.assertEqual(run(_put(self.up, self.path_of(slot), bad)), (400, b'{"error": "HASH_MISMATCH"}'))
        self.assertEqual(self.files(), [])
        self.assertEqual(run(_put(self.up, self.path_of(slot), PNG))[0], 201)   # a failed send may be repeated

    def test_refused_sends_keep_nothing_and_leave_the_slot_open(self):
        slot = self.open()
        cases = [
            (dict(headers={'content-type': 'image/jpeg'}), 415, 'TYPE_NOT_ALLOWED'),
            (dict(headers={'content-type': None}), 415, 'TYPE_NOT_ALLOWED'),
            (dict(headers={'content-length': None}), 411, 'LENGTH_REQUIRED'),
            (dict(headers={'content-length': '-1'}), 411, 'LENGTH_REQUIRED'),
            (dict(headers={'content-length': str(len(PNG) + 1)}), 413, 'TOO_LARGE'),
            (dict(headers={'content-length': str(len(PNG) - 1)}), 400, 'SIZE_MISMATCH'),
            # a client that lies about the length: the extra bytes are cut off
            (dict(chunks=[PNG, b'more']), 413, 'TOO_LARGE'),
        ]
        for kw, status, code in cases:
            with self.subTest(code=code, kw=kw):
                got = run(_put(self.up, self.path_of(slot), PNG, **kw))
                self.assertEqual(got, (status, ('{"error": "%s"}' % code).encode()))
                self.assertEqual(self.files(), [])
        got = run(_put_then_disconnect(self.up, self.path_of(slot), PNG, [PNG[:10], PNG[10:20]]))
        self.assertEqual(got, (400, b'{"error": "DISCONNECTED"}'))
        self.assertEqual(self.files(), [])
        self.assertEqual(run(_put(self.up, self.path_of(slot), PNG))[0], 201)

    def test_content_type_parameters_are_ignored_on_the_put(self):
        slot = self.open()
        status, _ = run(_put(self.up, self.path_of(slot), PNG, headers={'content-type': 'Image/PNG; x=1'}))
        self.assertEqual(status, 201)

    def test_expiry(self):
        slot = self.open()
        run(_put(self.up, self.path_of(slot), PNG))
        self.clock.now += 901
        with self.assertRaises(uploads.UploadError) as e:
            self.up.take(ALICE, slot['uploadId'])
        self.assertEqual(e.exception.code, 'NOT_FOUND')
        self.assertEqual(self.files(), [])
        late = self.open()
        self.clock.now += 901
        self.assertEqual(run(_put(self.up, self.path_of(late), PNG))[0], 404)
        self.assertTrue(any(e['event'] == 'upload.expired' for e in self.events))

    def test_expired_slots_free_the_quota(self):
        self.open(size=4000)
        self.open(size=4000)
        self.clock.now += 901
        self.open(size=4000)


class Http(Base):
    def test_only_put(self):
        slot = self.open()
        for method in ('GET', 'POST', 'DELETE', 'OPTIONS'):
            with self.subTest(method=method):
                self.assertEqual(run(_put(self.up, self.path_of(slot), PNG, method=method))[0], 405)

    def test_cross_site_browser_requests(self):
        slot = self.open()
        for site, status in (('cross-site', 403), ('same-site', 403), ('same-origin', 201)):
            with self.subTest(site=site):
                got = run(_put(self.up, self.path_of(slot), PNG, headers={'sec-fetch-site': site}))
                self.assertEqual(got[0], status)

    def test_no_principal_on_the_scope(self):
        slot = self.open()
        self.assertEqual(run(_put(self.up, self.path_of(slot), PNG, principal=None))[0], 401)

    def test_audit_names_no_whole_id_and_no_bytes(self):
        slot = self.open()
        run(_put(self.up, self.path_of(slot), PNG))
        self.up.take(ALICE, slot['uploadId']).close()
        text = repr(self.events)
        self.assertNotIn(slot['uploadId'], text)
        self.assertIn(slot['uploadId'][:8], text)
        self.assertEqual([e['event'] for e in self.events], ['upload.open', 'upload.put', 'upload.take'])

    def test_dispatch(self):
        seen = []

        async def default(scope, receive, send):
            seen.append(scope['path'] if scope['type'] == 'http' else scope['type'])

        app = uploads.Dispatch(default, self.up)
        slot = self.open()
        self.assertEqual(run(_put(app, self.path_of(slot), PNG))[0], 201)
        run(app({'type': 'lifespan'}, None, None))
        run(app({'type': 'http', 'path': '/', 'headers': []}, None, None))
        run(app({'type': 'http', 'path': '/uploadsX', 'headers': []}, None, None))
        self.assertEqual(seen, ['lifespan', '/', '/uploadsX'])


async def _put_then_disconnect(app, path, body, chunks):
    scope = {'type': 'http', 'method': 'PUT', 'path': path, SCOPE_PRINCIPAL: ALICE,
             'headers': [(b'content-type', b'image/png'), (b'content-length', str(len(body)).encode())]}
    queue = [{'type': 'http.request', 'body': c, 'more_body': True} for c in chunks]
    sent = []

    async def receive():
        return queue.pop(0) if queue else {'type': 'http.disconnect'}

    async def send(msg):
        sent.append(msg)

    await app(scope, receive, send)
    start = next(m for m in sent if m['type'] == 'http.response.start')
    return start['status'], b''.join(m.get('body', b'') for m in sent if m['type'] == 'http.response.body')


class Environment(unittest.TestCase):
    _ENV = ('MCP_UPLOAD_DIR', 'MCP_UPLOAD_MAX_BYTES', 'MCP_UPLOAD_SPOOL_BYTES',
            'MCP_UPLOAD_TTL', 'MCP_UPLOAD_MAX_OPEN', 'MCP_PUBLIC_ORIGIN')

    def setUp(self):
        self.saved = {k: os.environ.pop(k, None) for k in self._ENV}

    def tearDown(self):
        for k, v in self.saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def test_defaults(self):
        up = uploads.from_environment('HTTP@mcp.example.internal')
        self.assertEqual(up.public_origin, 'https://mcp.example.internal')
        self.assertEqual(up.directory, '/var/cache/mcp-server/uploads')
        self.assertEqual((up.max_bytes, up.ttl), (64 * 1024 * 1024, 900))

    def test_overrides(self):
        os.environ.update(MCP_PUBLIC_ORIGIN='https://tools.example.internal/', MCP_UPLOAD_DIR='/x',
                          MCP_UPLOAD_MAX_BYTES='10', MCP_UPLOAD_TTL='60')
        up = uploads.from_environment('HTTP@mcp.example.internal')
        self.assertEqual((up.public_origin, up.directory, up.max_bytes, up.ttl),
                         ('https://tools.example.internal', '/x', 10, 60))


class Limits(unittest.TestCase):
    """The site.env keys, read by one parser for the server and for run.sh."""

    def test_defaults(self):
        self.assertEqual(uploads.limits({}), (64 * 1024 ** 2, 1024 ** 3, 900, 20))

    def test_sizes_as_nginx_writes_them(self):
        for text, size in (('67108864', 67108864), ('512k', 512 * 1024), ('2G', 2 * 1024 ** 3),
                           (' 100m ', 100 * 1024 ** 2), ('50g', 50 * 1024 ** 3)):
            with self.subTest(text=text):
                self.assertEqual(uploads.parse_size('X', text), size)
        for bad in ('0', '064m', '1.5g', '10t', '-1', 'm', '1 m', '1e9', '9' * 16):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError) as e:
                    uploads.parse_size('MCP_UPLOAD_MAX_BYTES', bad)
                self.assertIn('MCP_UPLOAD_MAX_BYTES', str(e.exception))

    def test_set_values(self):
        env = {'MCP_UPLOAD_MAX_BYTES': '2g', 'MCP_UPLOAD_SPOOL_BYTES': '20g',
               'MCP_UPLOAD_TTL': '3600', 'MCP_UPLOAD_MAX_OPEN': '5'}
        self.assertEqual(uploads.limits(env), (2 * 1024 ** 3, 20 * 1024 ** 3, 3600, 5))

    def test_a_larger_file_raises_the_default_spool(self):
        self.assertEqual(uploads.limits({'MCP_UPLOAD_MAX_BYTES': '4g'})[1], 4 * 1024 ** 3)

    def test_refusals_name_the_key(self):
        for env, key in (({'MCP_UPLOAD_MAX_BYTES': '2g', 'MCP_UPLOAD_SPOOL_BYTES': '1g'}, 'MCP_UPLOAD_SPOOL_BYTES'),
                         ({'MCP_UPLOAD_TTL': '59'}, 'MCP_UPLOAD_TTL'),
                         ({'MCP_UPLOAD_TTL': '15m'}, 'MCP_UPLOAD_TTL'),
                         ({'MCP_UPLOAD_MAX_OPEN': '0'}, 'MCP_UPLOAD_MAX_OPEN')):
            with self.subTest(env=env):
                with self.assertRaises(ValueError) as e:
                    uploads.limits(env)
                self.assertIn(key, str(e.exception))

    def test_max_open_is_applied(self):
        tmp = tempfile.mkdtemp()
        try:
            up = uploads.Uploads(tmp, 'https://h', max_open=2, audit=lambda e: None)
            args = dict(filename='a.png', size=1, content_type='image/png', allowed_types={'image/png'})
            up.open(ALICE, **args)
            up.open(ALICE, **args)
            with self.assertRaises(uploads.UploadError) as e:
                up.open(ALICE, **args)
            self.assertEqual(e.exception.code, 'TOO_MANY_OPEN')
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_inconsistent_limits_refused(self):
        with self.assertRaises(ValueError):
            uploads.Uploads('/x', 'https://h', max_bytes=10, spool_bytes=5)

    def test_command_line_for_run_sh(self):
        import subprocess
        script = os.path.join(REPO, 'server', 'uploads.py')
        env = dict(os.environ, MCP_UPLOAD_MAX_BYTES='256m', MCP_UPLOAD_TTL='', MCP_UPLOAD_SPOOL_BYTES='',
                   MCP_UPLOAD_MAX_OPEN='')
        out = subprocess.run([sys.executable, '-I', script, 'limits'], env=env,
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout.split(), [str(256 * 1024 ** 2), str(1024 ** 3), '900', '20'])
        env['MCP_UPLOAD_MAX_BYTES'] = '64 MB'
        out = subprocess.run([sys.executable, '-I', script, 'limits'], env=env,
                             capture_output=True, text=True)
        self.assertNotEqual(out.returncode, 0)
        self.assertIn('MCP_UPLOAD_MAX_BYTES', out.stderr)


class Wiring(unittest.TestCase):
    """What the server, the unit and nginx must agree on."""

    def read(self, *path):
        with open(os.path.join(REPO, *path), encoding='utf-8') as f:
            return f.read()

    def test_scope_key_matches_the_middleware(self):
        self.assertIn("SCOPE_PRINCIPAL = '%s'" % uploads.SCOPE_PRINCIPAL, self.read('server', 'spnego_asgi.py'))

    def test_server_mounts_the_slots_behind_the_middleware(self):
        src = self.read('server', 'mcp_server.py')
        mount = src.index('_root = uploads.Dispatch(_root, UPLOADS)')
        self.assertLess(mount, src.index('app = SpnegoAuthMiddleware(_root'))

    def test_site_tools_get_uploads_only_when_they_name_it(self):
        src = self.read('server', 'mcp_server.py')
        self.assertIn("'uploads' in inspect.signature(register).parameters", src)

    def test_run_sh_renders_one_value_into_unit_and_nginx(self):
        run = self.read('server', 'install', 'run.sh')
        self.assertIn('"$SERVERDIR/uploads.py" limits', run)
        self.assertIn('s/{{UPLOAD_MAX_BYTES}}/$UPLOAD_MAX_BYTES/g', run)
        unit = self.read('server', 'install', 'mcp-server.service')
        for key in ('MAX_BYTES', 'SPOOL_BYTES', 'TTL', 'MAX_OPEN'):
            self.assertIn('# Environment=MCP_UPLOAD_%s=' % key, unit)
            self.assertIn('MCP_UPLOAD_%s' % key, self.read('server', 'install', 'site.env.example'))

    def test_nginx_cap_is_the_rendered_value(self):
        vhost = self.read('server', 'install', 'nginx-mcp.nginx')
        block = re.search(r'location \^~ /uploads/ \{(.*?)\n    \}', vhost, re.S).group(1)
        self.assertIn('client_max_body_size {{UPLOAD_MAX_BYTES}};', block)
        self.assertIn('proxy_request_buffering off;', block)
        self.assertIn('limit_except PUT', block)
        self.assertIn('client_max_body_size 1m;', vhost)       # everything else keeps the 1 MB cap

    def test_unit_gives_a_private_cache_directory(self):
        unit = self.read('server', 'install', 'mcp-server.service')
        self.assertRegex(unit, r'(?m)^CacheDirectory=mcp-server$')
        self.assertRegex(unit, r'(?m)^CacheDirectoryMode=0700$')
        self.assertTrue(uploads.DEFAULT_DIR.startswith('/var/cache/mcp-server/'))


if __name__ == '__main__':
    unittest.main()
