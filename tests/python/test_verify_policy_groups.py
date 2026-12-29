"""verify.sh check 11 asks whether every group that decides access resolves on the host.
It takes the groups from the policy file, read as the server reads it. The Python inside
the script is run here the way the script runs it.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SERVER = Path(__file__).resolve().parents[2] / 'server'
CHECK = re.search(r'python3 - "\$CODEDIR" 2>"\$TMP/gerr" <<\'PY\'\n(.*?)\nPY\n',
                  (SERVER / 'install' / 'verify.sh').read_text(encoding='utf-8'), re.S).group(1)


class PolicyGroups(unittest.TestCase):
    def groups(self, policy):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'p.json')
            if policy is not None:
                with open(path, 'w', encoding='utf-8') as f:
                    f.write(policy)
            return subprocess.run([sys.executable, '-', str(SERVER)], input=CHECK, text=True,
                                  capture_output=True, env=dict(os.environ, MCP_POLICY_FILE=path))

    def test_the_groups_of_the_shipped_tools_without_a_file(self):
        r = self.groups(None)
        self.assertEqual((0, ['mcp-operators', 'mcp-users']), (r.returncode, r.stdout.split()), r.stderr)

    def test_a_deployments_own_tools_count_however_they_register(self):
        r = self.groups(json.dumps({'a_site_tool': {'groups': ['staff'], 'forwards_to': 'HTTP@ci.example.internal'},
                                    'list_projects': {'groups': ['leads']}, 'open_tool': {'groups': '*'}}))
        self.assertEqual((0, ['leads', 'mcp-operators', 'staff']), (r.returncode, r.stdout.split()), r.stderr)

    def test_a_file_the_server_refuses_fails_with_its_reason(self):
        for policy, reason in (('{ not json', 'invalid:'), ('[]', 'must be a JSON object'),
                               ('{"list_projects": {"groups": ["bad!name"]}}', 'invalid group name'),
                               ('{"trigger_build": {"groups": ["g"], "forwards_to": "ci.example.internal"}}', 'svc@fqdn')):
            r = self.groups(policy)
            self.assertNotEqual(0, r.returncode, policy)
            self.assertIn('the server refuses', r.stderr)
            self.assertIn(reason, r.stderr)


if __name__ == '__main__':
    unittest.main()
