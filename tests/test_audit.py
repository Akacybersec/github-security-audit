"""Offline tests: no network, no GitHub login needed."""
import importlib.util
import io
import os
import pathlib
import subprocess
import tempfile
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("audit", HERE.parent / "github-security-audit.py")
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)

RISKY = """\
name: risky
on:
  pull_request_target:
permissions:
  contents: write
jobs:
  build:
    runs-on: [self-hosted, linux]
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: actions/setup-node@0123456789abcdef0123456789abcdef01234567
      - run: |
          echo "${{ github.event.pull_request.title }}"
          echo ${{ secrets.FOO }}
  deploy:
    environment: production
    runs-on: ubuntu-latest
    steps:
      - run: echo ${{ secrets.BAR }}
"""

SAFE = """\
name: safe
on: pull_request
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout
        uses: actions/checkout@0123456789abcdef0123456789abcdef01234567
        with:
          persist-credentials: false
      - run: echo "${{ github.event.pull_request.number }}"
"""


class WorkflowParsing(unittest.TestCase):
    def test_flags_each_risk(self):
        w = audit.parse_workflow(RISKY)
        self.assertEqual(w["triggers"], {"pull_request_target"})
        self.assertTrue(w["pr_head_checkout"])
        self.assertEqual(w["uses"], [(10, "actions/checkout@v4")])
        self.assertEqual([e for _, e in w["inject"]], ["github.event.pull_request.title"])
        self.assertEqual(w["self_hosted"], [8])
        self.assertEqual(w["checkouts"], [10])
        self.assertEqual(w["top_perms"], {"contents": "write"})
        self.assertEqual(w["jobs"]["build"], {"env": False, "secrets": {"FOO"}})
        self.assertEqual(w["jobs"]["deploy"], {"env": True, "secrets": {"BAR"}})

    def test_safe_workflow_is_clean(self):
        w = audit.parse_workflow(SAFE)
        self.assertEqual((w["triggers"], w["uses"], w["inject"], w["self_hosted"], w["checkouts"]), (set(), [], [], [], []))
        self.assertEqual(w["top_perms"], {"contents": "read"})


class Wording(unittest.TestCase):
    def test_fail_reads_as_the_problem(self):
        self.assertEqual(audit.finding("FAIL", "Members can't make a repo public"), "Members can make private repos public")
        self.assertEqual(audit.finding("PASS", "Members can't make a repo public"), "Members can't make a repo public")
        self.assertEqual(audit.finding("FAIL", "Environment 'prod' needs a reviewer"), "Deploys to 'prod' need no approval")

    def test_odd_names_never_crash(self):
        name = "Required check 'Bob's job' on 'main' is produced by a real job"
        self.assertEqual(audit.finding("FAIL", name), name)


class Safety(unittest.TestCase):
    def test_every_call_is_a_get(self):
        done = subprocess.CompletedProcess([], 0, stdout="{}", stderr="")
        with mock.patch.object(audit.subprocess, "run", return_value=done) as run:
            audit.api("orgs/x")
            audit.api("orgs/x/repos", paginate=True)
        for call in run.call_args_list:
            cmd = call.args[0]
            self.assertEqual(cmd[cmd.index("--method") + 1], "GET")

    def test_report_escapes_github_data(self):
        audit.results.clear()
        audit.add("FAIL", "H", "repo <img src=x onerror=alert(1)>", "'<script>' is protected by a ruleset or branch protection",
                  "why", "ref", "https://github.com/o/r/settings → fix", "<b>seen</b>")
        meta = dict(owner="o", login="me", when="now", scopes="repo", scope_note="test")
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "r.html")
            row = dict(name="<i>n", finding="<script>f", target="<b>t")
            changes = dict(since="<script>s", new=[row], fixed=[row], unconfirmed=[row])
            audit.write_html(path, meta, audit.plan("o"), changes)
            page = pathlib.Path(path).read_text()
            mode = os.stat(path).st_mode & 0o777
        audit.results.clear()
        self.assertNotIn("<script>'", page)
        self.assertNotIn("<img src=x", page)
        self.assertNotIn("<script>s", page)
        self.assertNotIn("<script>f", page)
        self.assertNotIn("<b>t", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertIn("Content-Security-Policy", page)
        self.assertEqual(mode, 0o600)

    def test_terminal_shows_escape_codes_as_text(self):
        audit.results.clear()
        audit.add("FAIL", "H", "repo r", "Required check '\x1b[2Kok' on 'main' is produced by a real job",
                  "why", "ref", "fix", "seen \x1b]52;c;eA==\x07")
        meta = dict(owner="o", login="me", when="now", scopes="repo", scope_note="test")
        with mock.patch.object(audit.sys, "stdout", io.StringIO()) as out:
            audit.print_summary(meta, audit.plan("o"), True)
        audit.results.clear()
        self.assertNotIn("\x1b", out.getvalue())
        self.assertIn("\\x1b[2Kok", out.getvalue())
        self.assertIn("\\x1b]52;c;eA==\\x07", out.getvalue())

    def test_placeholder_links_stay_plain_text(self):
        out = audit.linkify("https://github.com/o/<repo>/settings and https://github.com/o/r/settings")
        self.assertEqual(out.count("<a "), 1)


if __name__ == "__main__":
    unittest.main()
