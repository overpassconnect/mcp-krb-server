"""A file sent to a site tool end to end [U1]: the real FastMCP app, the real
Kerberos middleware (with fake gssapi), uvicorn on a local port. One tool opens a
slot, the bytes go in a PUT, a second tool takes them. Skips without the MCP SDK.
Run: python -m unittest (from tests/python)."""
import base64
import http.client
import importlib.util
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import time
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fake_gssapi                                   # noqa: E402
sys.modules.setdefault('gssapi', fake_gssapi)
if 'gssapi.exceptions' not in sys.modules:
    _exc = types.ModuleType('gssapi.exceptions')
    _exc.GSSError = fake_gssapi.GSSError
    sys.modules['gssapi.exceptions'] = _exc
REPO = os.path.abspath(os.path.join(HERE, '..', '..'))
sys.path.insert(0, os.path.join(REPO, 'server'))

try:
    import mcp            # noqa: F401
    import uvicorn
    HAVE_SDK = True
except Exception:
    HAVE_SDK = False

PORT = 8923
ALICE = 'alice@EXAMPLE.INTERNAL'
BOB = 'bob@EXAMPLE.INTERNAL'
TEXT = 'a line\nanother line, ελληνικά\n'.encode('utf-8')

SITE = '''
from mcp.server.fastmcp import Context
import authz

def register(mcp, require, forward_header, register_tool_policy, uploads=None):
    @mcp.tool()
    def start_note_upload(filename: str, size: int, ctx: Context) -> dict:
        """Prepares the upload of one text note."""
        p = require(ctx, 'start_note_upload')
        return uploads.open(p, filename=filename, size=size, content_type='text/plain',
                            allowed_types={'text/plain'})

    @mcp.tool()
    def add_note(upload_id: str, ctx: Context) -> str:
        """Takes the note sent for start_note_upload."""
        p = require(ctx, 'add_note')
        with uploads.take(p, upload_id) as note:
            return 'took %s, %d bytes: %s' % (note.filename, note.size, note.read().decode('utf-8'))

    register_tool_policy('start_note_upload', authz.ANY_AUTHENTICATED)
    register_tool_policy('add_note', authz.ANY_AUTHENTICATED)
'''


def tok(principal):
    return 'Negotiate ' + base64.b64encode(('GOOD:' + principal).encode()).decode()


@unittest.skipUnless(HAVE_SDK, 'mcp SDK / uvicorn not installed')
class UploadThroughTheServer(unittest.TestCase):
    _ENV = ('MCP_SITE_TOOLS', 'MCP_UPLOAD_DIR', 'MCP_SPN', 'KRB5_KTNAME')

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        site = os.path.join(cls.tmp, 'site_tools.py')
        with open(site, 'w', encoding='utf-8') as f:
            f.write(SITE)
        cls.saved = {k: os.environ.get(k) for k in cls._ENV}
        os.environ.update(MCP_SITE_TOOLS=site, MCP_UPLOAD_DIR=os.path.join(cls.tmp, 'spool'),
                          MCP_SPN='HTTP@mcp.example.internal', KRB5_KTNAME='/nonexistent-in-test')
        # A fresh copy of the server module, so the site file registers into its
        # own FastMCP and the other SDK test's server is left as it was.
        spec = importlib.util.spec_from_file_location(
            'mcp_server_upload_probe', os.path.join(REPO, 'server', 'mcp_server.py'))
        cls.server_module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.server_module)
        cfg = uvicorn.Config(cls.server_module.app, host='127.0.0.1', port=PORT, log_level='error')
        cls.server = uvicorn.Server(cfg)
        cls.server.install_signal_handlers = lambda: None
        cls.thread = threading.Thread(target=cls.server.run, daemon=True)
        cls.thread.start()
        for _ in range(100):
            if getattr(cls.server, 'started', False):
                break
            time.sleep(0.05)

    @classmethod
    def tearDownClass(cls):
        cls.server.should_exit = True
        cls.thread.join(5)
        import authz
        for name in ('start_note_upload', 'add_note'):
            authz.TOOL_GROUPS.pop(name, None)
            authz._DEFAULT_TOOL_GROUPS.pop(name, None)
        for k, v in cls.saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def request(self, method, path, body, headers):
        c = http.client.HTTPConnection('127.0.0.1', PORT)
        c.request(method, path, body, headers)
        r = c.getresponse()
        out = r.read().decode('utf-8')
        c.close()
        return r.status, out

    def call(self, name, arguments, principal=ALICE):
        body = {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                'params': {'name': name, 'arguments': arguments}}
        status, out = self.request('POST', '/', json.dumps(body), {
            'Content-Type': 'application/json', 'Accept': 'application/json, text/event-stream',
            'Authorization': tok(principal)})
        self.assertEqual(status, 200, out[:300])
        return json.loads(out)['result']

    def put(self, path, principal=ALICE, body=TEXT):
        headers = {'Content-Type': 'text/plain', 'Content-Length': str(len(body))}
        if principal:
            headers['Authorization'] = tok(principal)
        return self.request('PUT', path, body, headers)

    def open_slot(self):
        result = self.call('start_note_upload', {'filename': 'note.txt', 'size': len(TEXT)})
        slot = result.get('structuredContent') or json.loads(result['content'][0]['text'])
        self.assertEqual(slot['method'], 'PUT')
        self.assertTrue(slot['url'].startswith('https://mcp.example.internal/uploads/'), slot['url'])
        return slot, '/uploads/' + slot['uploadId']

    def test_open_put_take(self):
        slot, path = self.open_slot()
        status, out = self.put(path)
        self.assertEqual(status, 201, out)
        result = self.call('add_note', {'upload_id': slot['uploadId']})
        self.assertFalse(result.get('isError'), result)
        self.assertIn('took note.txt, %d bytes: a line' % len(TEXT), result['content'][0]['text'])
        self.assertEqual(os.listdir(os.environ['MCP_UPLOAD_DIR']), [])

    def test_the_middleware_guards_the_put(self):
        slot, path = self.open_slot()
        self.assertEqual(self.put(path, principal=None)[0], 401)
        self.assertEqual(self.put(path, principal=BOB)[0], 404)
        result = self.call('add_note', {'upload_id': slot['uploadId']}, principal=BOB)
        self.assertTrue(result.get('isError'))
        self.assertIn('NOT_FOUND', result['content'][0]['text'])
        result = self.call('add_note', {'upload_id': slot['uploadId']})
        self.assertTrue(result.get('isError'))
        self.assertIn('NOT_YET', result['content'][0]['text'])


if __name__ == '__main__':
    unittest.main()
