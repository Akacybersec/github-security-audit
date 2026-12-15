"""Each check run against a fake GitHub: a well-set-up account must pass, and each gap must fail or stay UNKNOWN."""
import base64
import copy
import importlib.util
import json
import os
import pathlib
import subprocess
import tempfile
import unittest
from datetime import datetime, timezone
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("audit", HERE.parent / "github-security-audit.py")
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)

WORKFLOW = """\
name: ci
on: pull_request
permissions:
  contents: read
jobs:
  tests:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567
        with:
          persist-credentials: false
      - run: make test
  deploy:
    environment: production
    runs-on: ubuntu-latest
    steps:
      - run: ./deploy.sh ${{ secrets.DEPLOY_KEY }}
"""

R = "repos/o/r"
ACT = R + "/activity?ref=refs%2Fheads%2Fmain&activity_type={}&time_period=quarter&per_page=100"


def ok(data=None):
    return audit.Resp(True, 200 if data is not None else 204, data, "", None)


def err(status, msg="Not Found", scope=None):
    return audit.Resp(False, status, None, msg, scope)


def good_org():
    return {
        "orgs/o": ok(dict(two_factor_requirement_enabled=True, default_repository_permission="read",
                          members_can_create_repositories=False, members_can_change_repo_visibility=False,
                          members_can_invite_outside_collaborators=False, members_can_fork_private_repositories=False,
                          deploy_keys_enabled_for_repositories=False, dependabot_alerts_enabled_for_new_repositories=True,
                          dependency_graph_enabled_for_new_repositories=True)),
        "orgs/o/members?filter=2fa_disabled&per_page=100": ok([]),
        "orgs/o/members?role=all&per_page=100": ok([{"login": "alice"}, {"login": "bob"}]),
        "orgs/o/members?role=admin&per_page=100": ok([{"login": "alice"}]),
        "orgs/o/outside_collaborators?per_page=100": ok([]),
        "orgs/o/hooks?per_page=100": ok([{"id": 1, "config": {"url": "https://ci.example/hook", "secret": "********"}}]),
        "orgs/o/personal-access-tokens?per_page=100": ok([]),
        "orgs/o/installations?per_page=100": ok({"installations": [
            {"app_slug": "ci", "repository_selection": "selected", "permissions": {"contents": "write"}}]}),
        "orgs/o/actions/permissions": ok({"allowed_actions": "selected", "sha_pinning_required": True}),
        "orgs/o/actions/permissions/workflow": ok({"default_workflow_permissions": "read",
                                                   "can_approve_pull_request_reviews": False}),
        "orgs/o/actions/permissions/artifact-and-log-retention": ok({"days": 14}),
        "orgs/o/actions/runners": ok({"total_count": 0}),
        "orgs/o/actions/secrets?per_page=100": ok({"secrets": [{"name": "NPM", "visibility": "selected"}]}),
        "orgs/o/settings/billing/budgets": ok({"budgets": [
            {"budget_product_sku": "actions", "prevent_further_usage": True, "budget_amount": 10}]}),
    }


def good_repo():
    """A repo set up the way the checks ask, seen by its admin."""
    blob = base64.b64encode(WORKFLOW.encode()).decode()
    return {
        R + "/branches/main": ok({}),
        R + "/rules/branches/main?per_page=100": ok([
            {"type": "pull_request", "ruleset_id": 7,
             "parameters": {"required_approving_review_count": 1, "dismiss_stale_reviews_on_push": True}},
            {"type": "non_fast_forward", "ruleset_id": 7},
            {"type": "deletion", "ruleset_id": 7},
            {"type": "required_status_checks", "ruleset_id": 7,
             "parameters": {"required_status_checks": [{"context": "tests"}]}}]),
        R + "/branches/main/protection": err(404, "Branch not protected"),
        R + "/rulesets/7": ok({"bypass_actors": []}),
        R + "/pulls?state=all&base=main&per_page=5&sort=updated&direction=desc": ok([{"head": {"sha": "abc"}}]),
        R + "/commits/abc/check-runs?per_page=100": ok({"check_runs": [{"name": "tests"}]}),
        R + "/commits/abc/status": ok({"statuses": []}),
        ACT.format("push"): ok([]),
        ACT.format("force_push"): ok([]),
        R + "/actions/permissions": ok({"enabled": True, "allowed_actions": "selected", "sha_pinning_required": True}),
        R + "/actions/permissions/workflow": ok({"default_workflow_permissions": "read",
                                                 "can_approve_pull_request_reviews": False}),
        R + "/actions/permissions/artifact-and-log-retention": ok({"days": 14}),
        R + "/secret-scanning/alerts?state=open&hide_secret=true&per_page=100": ok([]),
        R + "/vulnerability-alerts": ok(),
        R + "/dependabot/alerts?state=open&per_page=100": ok([]),
        R + "/automated-security-fixes": ok({"enabled": True}),
        R + "/keys?per_page=100": ok([{"title": "ci", "read_only": True}]),
        R + "/environments?per_page=100": ok({"environments": [
            {"name": "production", "protection_rules": [{"type": "required_reviewers",
                                                         "reviewers": [{"reviewer": {"login": "alice"}}]}],
             "deployment_branch_policy": {"protected_branches": True}},
            {"name": "preview", "protection_rules": []}]}),
        R + "/collaborators?affiliation=direct&per_page=100": ok([]),
        R + "/collaborators?affiliation=outside&per_page=100": ok([]),
        R + "/teams?per_page=100": ok([{"slug": "devs", "permission": "push"}]),
        R + "/collaborators?affiliation=all&per_page=100": ok([{"login": "alice", "role_name": "admin"},
                                                               {"login": "bob", "role_name": "write"}]),
        R + "/hooks?per_page=100": ok([]),
        R + "/actions/workflows?per_page=100": ok({"workflows": [{"state": "active"}]}),
        R + "/contents/.github/workflows?ref=main": ok([{"name": "ci.yml", "sha": "s1", "path": ".github/workflows/ci.yml"}]),
        R + "/git/blobs/s1": ok({"content": blob}),
        R + "/code-scanning/default-setup": ok({"state": "configured"}),
        R + "/code-scanning/alerts?state=open&per_page=100": ok([]),
        R + "/actions/secrets?per_page=100": ok({"secrets": []}),
        R + "/actions/runners": ok({"total_count": 0}),
    }


def repo(admin=True, **extra):
    r = dict(full_name="o/r", name="r", default_branch="main", permissions={"admin": admin}, visibility="public",
             archived=False, pushed_at=datetime.now(timezone.utc).isoformat(),
             security_and_analysis={"secret_scanning": {"status": "enabled"},
                                    "secret_scanning_push_protection": {"status": "enabled"}})
    r.update(extra)
    return r


def fake(routes):
    # Anything the test didn't set up answers like GitHub does for a missing file or a hidden setting.
    return lambda path, paginate=False: routes.get(path, err(404))


def run(fn, routes, *args):
    audit.results.clear()
    with mock.patch.object(audit, "api", fake(routes)):
        fn(*args)
    out = {r["name"]: r for r in audit.results}
    audit.results.clear()
    return out


def run_repo(routes, admin=True, owners=("alice",), is_org=True, **extra):
    return run(audit.repo_checks, routes, "o", repo(admin, **extra), [], set(owners), is_org)


def status(results, prefix):
    hits = [r for n, r in results.items() if n.startswith(prefix)]
    assert len(hits) == 1, f"{prefix!r} matched {len(hits)} checks"
    return hits[0]["status"], hits[0]


class GoodSetupPasses(unittest.TestCase):
    def test_org(self):
        res = run(audit.org_checks, good_org(), "o")
        bad = {n: (r["status"], r["detail"]) for n, r in res.items() if r["status"] != "PASS"}
        # GitHub's API doesn't expose the token policy, so it's always UNKNOWN.
        self.assertEqual(list(bad), ["PAT policy: classic PATs blocked, fine-grained need approval"])

    def test_repo(self):
        res = run_repo(good_repo())
        bad = {n: (r["status"], r["detail"]) for n, r in res.items() if r["status"] != "PASS"}
        self.assertEqual(bad, {})
        self.assertGreater(len(res), 25)


class OrgGaps(unittest.TestCase):
    def test_settings_fail_as_problems(self):
        routes = good_org()
        routes["orgs/o"].data.update(members_can_change_repo_visibility=True, two_factor_requirement_enabled=False)
        res = run(audit.org_checks, routes, "o")
        s, r = status(res, "Members can't make a repo public")
        self.assertEqual((s, r["finding"]), ("FAIL", "Members can make private repos public"))
        self.assertEqual(status(res, "2FA required")[0], "FAIL")

    def test_non_owner_never_passes_member_checks(self):
        routes = good_org()
        routes["orgs/o"] = ok({"login": "o"})  # GitHub leaves owner-only fields out for members
        res = run(audit.org_checks, routes, "o")
        for name in ("2FA required", "No members without 2FA", "Few org owners", "No outside collaborators",
                     "Base repo permission", "Only owners can create", "Members can't make", "Only owners can add",
                     "Private repos can't", "Deploy keys are disabled", "Dependabot alerts on by default",
                     "Dependency graph on by default"):
            s, r = status(res, name)
            self.assertEqual(s, "UNKNOWN", name)
            self.assertIn("org owner", r["detail"])

    def test_missing_scope_is_named(self):
        routes = good_org()
        routes["orgs/o/actions/permissions"] = err(403, "Resource not accessible", scope="admin:org")
        s, r = status(run(audit.org_checks, routes, "o"), "Org: allowed actions")
        self.assertEqual(s, "UNKNOWN")
        self.assertIn("admin:org", r["detail"])

    def test_too_many_owners_and_wide_apps(self):
        routes = good_org()
        routes["orgs/o/members?role=admin&per_page=100"] = ok([{"login": x} for x in "abcd"])
        routes["orgs/o/installations?per_page=100"] = ok({"installations": [
            {"app_slug": "bot", "repository_selection": "all", "permissions": {"contents": "write"}}]})
        res = run(audit.org_checks, routes, "o")
        self.assertEqual(status(res, "Few org owners")[0], "FAIL")
        self.assertEqual(status(res, "GitHub Apps")[0], "FAIL")

    def test_webhook_without_secret(self):
        routes = good_org()
        routes["orgs/o/hooks?per_page=100"] = ok([{"id": 2, "config": {"url": "http://x.example/h"}}])
        s, r = status(run(audit.org_checks, routes, "o"), "Webhooks use")
        self.assertEqual(s, "FAIL")
        self.assertIn("x.example", r["detail"])


def set_data(key, **fields):
    return lambda routes: routes[key].data.update(fields)


def put(key, resp):
    return lambda routes: routes.__setitem__(key, resp)


ORG_GAPS = [
    ("Base repo permission", set_data("orgs/o", default_repository_permission="write")),
    ("Only owners can create repos", set_data("orgs/o", members_can_create_repositories=True)),
    ("Only owners can add outside", set_data("orgs/o", members_can_invite_outside_collaborators=True)),
    ("Private repos can't be forked", set_data("orgs/o", members_can_fork_private_repositories=True)),
    ("Deploy keys are disabled", set_data("orgs/o", deploy_keys_enabled_for_repositories=True)),
    ("Dependabot alerts on by default", set_data("orgs/o", dependabot_alerts_enabled_for_new_repositories=False)),
    ("Dependency graph on by default", set_data("orgs/o", dependency_graph_enabled_for_new_repositories=False)),
    ("No members without 2FA", put("orgs/o/members?filter=2fa_disabled&per_page=100", ok([{"login": "bob"}]))),
    ("No outside collaborators", put("orgs/o/outside_collaborators?per_page=100", ok([{"login": "eve"}]))),
    ("Org: allowed actions", set_data("orgs/o/actions/permissions", allowed_actions="all")),
    ("Org: allowed actions", set_data("orgs/o/actions/permissions", sha_pinning_required=False)),
    ("Org: default GITHUB_TOKEN", set_data("orgs/o/actions/permissions/workflow", default_workflow_permissions="write")),
    ("Org: default GITHUB_TOKEN", set_data("orgs/o/actions/permissions/workflow", can_approve_pull_request_reviews=True)),
    ("Org: artifact and log retention", set_data("orgs/o/actions/permissions/artifact-and-log-retention", days=90)),
    ("Org: no self-hosted runners", set_data("orgs/o/actions/runners", total_count=2)),
    ("Org: Actions secrets limited", put("orgs/o/actions/secrets?per_page=100",
                                         ok({"secrets": [{"name": "AWS", "visibility": "all"}]}))),
    ("Actions budget stops", put("orgs/o/settings/billing/budgets", ok({"budgets": []}))),
]


def rules(routes):
    return routes[R + "/rules/branches/main?per_page=100"].data


def workflow(text):
    return put(R + "/git/blobs/s1", ok({"content": base64.b64encode(text.encode()).decode()}))


REPO_GAPS = [
    ("'main' needs an approved PR", lambda r: rules(r)[0]["parameters"].update(required_approving_review_count=0)),
    ("'main' drops approvals", lambda r: rules(r)[0]["parameters"].update(dismiss_stale_reviews_on_push=False)),
    ("'main' blocks force-push", lambda r: rules(r).pop(1)),
    ("'main' requires status checks", lambda r: rules(r).pop(3)),
    ("Allowed actions are limited", set_data(R + "/actions/permissions", allowed_actions="all")),
    ("SHA pinning of actions", set_data(R + "/actions/permissions", sha_pinning_required=False)),
    ("Default GITHUB_TOKEN", set_data(R + "/actions/permissions/workflow", default_workflow_permissions="write")),
    ("Artifact and log retention", set_data(R + "/actions/permissions/artifact-and-log-retention", days=90)),
    ("Dependency updates are automated", set_data(R + "/automated-security-fixes", enabled=False)),
    ("Webhooks use", put(R + "/hooks?per_page=100", ok([{"id": 3, "config": {"url": "https://h.example", "insecure_ssl": "1",
                                                                                 "secret": "x"}}]))),
    ("No open critical or high code scanning", put(R + "/code-scanning/alerts?state=open&per_page=100",
                                                   ok([{"rule": {"security_severity_level": "high"}}]))),
    ("Each workflow sets narrow", workflow(WORKFLOW.replace("permissions:\n  contents: read\n", ""))),
    ("No self-hosted runners", set_data(R + "/actions/runners", total_count=1)),
    ("No self-hosted runners", workflow(WORKFLOW.replace("runs-on: ubuntu-latest", "runs-on: self-hosted", 1))),
    ("Secrets live in protected", workflow(WORKFLOW.replace("    environment: production\n", ""))),
]


class EachGapFails(unittest.TestCase):
    def test_org(self):
        for name, change in ORG_GAPS:
            with self.subTest(name):
                routes = good_org()
                change(routes)
                self.assertEqual(status(run(audit.org_checks, routes, "o"), name)[0], "FAIL")

    def test_repo(self):
        for name, change in REPO_GAPS:
            with self.subTest(name):
                routes = good_repo()
                change(routes)
                self.assertEqual(status(run_repo(routes), name)[0], "FAIL")

    def test_idle_repo_with_active_workflows(self):
        res = run_repo(good_repo(), pushed_at="2025-01-01T00:00:00Z")
        self.assertEqual(status(res, "Unused repo has no active workflows")[0], "FAIL")


DENIED = err(403, "Resource not accessible by integration")

ORG_HIDDEN = [
    ("No members without 2FA", "orgs/o/members?filter=2fa_disabled&per_page=100"),
    ("Few org owners", "orgs/o/members?role=admin&per_page=100"),
    ("No outside collaborators", "orgs/o/outside_collaborators?per_page=100"),
    ("Org webhooks use", "orgs/o/hooks?per_page=100"),
    ("GitHub Apps", "orgs/o/installations?per_page=100"),
    ("Org: allowed actions", "orgs/o/actions/permissions"),
    ("Org: default GITHUB_TOKEN", "orgs/o/actions/permissions/workflow"),
    ("Org: artifact and log retention", "orgs/o/actions/permissions/artifact-and-log-retention"),
    ("Org: no self-hosted runners", "orgs/o/actions/runners"),
    ("Org: Actions secrets limited", "orgs/o/actions/secrets?per_page=100"),
    ("Actions budget stops", "orgs/o/settings/billing/budgets"),
]

REPO_HIDDEN = [
    ("'main' is protected", R + "/rules/branches/main?per_page=100"),
    ("No direct or force pushes", ACT.format("force_push")),
    ("Allowed actions and SHA pinning", R + "/actions/permissions"),
    ("Default GITHUB_TOKEN", R + "/actions/permissions/workflow"),
    ("Artifact and log retention", R + "/actions/permissions/artifact-and-log-retention"),
    ("No open secret scanning alerts", R + "/secret-scanning/alerts?state=open&hide_secret=true&per_page=100"),
    ("No open critical or high Dependabot", R + "/dependabot/alerts?state=open&per_page=100"),
    ("Dependency updates are automated", R + "/automated-security-fixes"),
    ("No deploy keys with write", R + "/keys?per_page=100"),
    ("Environments are protected", R + "/environments?per_page=100"),
    ("Access comes through teams", R + "/collaborators?affiliation=direct&per_page=100"),
    ("Only owners have admin", R + "/collaborators?affiliation=all&per_page=100"),
    ("Webhooks use", R + "/hooks?per_page=100"),
    ("No self-hosted runners", R + "/actions/runners"),
]


class HiddenSettingsStayUnknown(unittest.TestCase):
    def test_org(self):
        for name, key in ORG_HIDDEN:
            with self.subTest(name):
                routes = good_org()
                routes[key] = DENIED
                self.assertEqual(status(run(audit.org_checks, routes, "o"), name)[0], "UNKNOWN")

    def test_repo(self):
        for admin in (True, False):
            for name, key in REPO_HIDDEN:
                with self.subTest(name, admin=admin):
                    routes = good_repo()
                    routes[key] = DENIED
                    self.assertEqual(status(run_repo(routes, admin=admin), name)[0], "UNKNOWN")

    def test_sast_and_idle_repo_with_no_workflow_list(self):
        routes = good_repo()
        routes[R + "/actions/workflows?per_page=100"] = DENIED
        routes[R + "/code-scanning/default-setup"] = DENIED
        res = run_repo(routes, pushed_at="2025-01-01T00:00:00Z")
        self.assertEqual(status(res, "Code scanning (SAST)")[0], "UNKNOWN")
        self.assertEqual(status(res, "Unused repo has no active workflows")[0], "UNKNOWN")


class PersonalAccount(unittest.TestCase):
    def test_own_account_2fa(self):
        for tfa, want in ((True, "PASS"), (False, "FAIL"), (None, "UNKNOWN")):
            res = run(audit.user_checks, {}, "me", {"login": "me", "two_factor_authentication": tfa})
            self.assertEqual(status(res, "2FA is on")[0], want)

    def test_someone_elses_account(self):
        res = run(audit.user_checks, {}, "them", {"login": "me", "two_factor_authentication": True})
        self.assertEqual(status(res, "2FA is on")[0], "UNKNOWN")


class AuthorizedUseGate(unittest.TestCase):
    def main(self, owner, *flags, member=False, kind="User"):
        routes = {"user": ok({"login": "me"}), f"users/{owner}": ok({"login": owner, "type": kind}),
                  f"user/memberships/orgs/{owner}": ok({"state": "active"}) if member else err(404)}
        done = subprocess.CompletedProcess([], 0, stdout="", stderr="")
        with mock.patch.object(audit, "api", fake(routes)), mock.patch.object(audit.subprocess, "run", return_value=done), \
                mock.patch.object(audit.shutil, "which", return_value="/bin/gh"), \
                mock.patch.object(audit.sys, "argv", ["audit", owner, *flags]), self.assertRaises(SystemExit) as stop:
            audit.main()
        audit.results.clear()
        return str(stop.exception.code)

    def test_stops_on_someone_elses_account_or_org(self):
        self.assertIn("rerun with --authorized", self.main("them"))
        self.assertIn("rerun with --authorized", self.main("acme", kind="Organization"))

    def test_runs_on_your_own_or_with_permission(self):
        # Getting as far as listing repos means the gate let the run through.
        for args in (("me",), ("them", "--authorized")):
            self.assertIn("Cannot list repos", self.main(*args))
        msg = self.main("acme", member=True, kind="Organization")
        self.assertNotIn("--authorized", msg)


class EmptyRepos(unittest.TestCase):
    def test_size_zero_is_skipped_only_when_github_says_empty(self):
        repo = {"name": "r", "full_name": "o/r", "size": 0}
        for resp, empty in ((ok([{"sha": "abc"}]), False), (err(409, "Git Repository is empty."), True), (err(403), False)):
            with mock.patch.object(audit, "api", fake({"repos/o/r/commits?per_page=1": resp})):
                self.assertEqual(audit.is_empty(repo), empty)
        with mock.patch.object(audit, "api", side_effect=AssertionError("no lookup needed")):
            self.assertFalse(audit.is_empty(dict(repo, size=12)))


class BranchRules(unittest.TestCase):
    def test_unprotected_branch(self):
        routes = good_repo()
        routes[R + "/rules/branches/main?per_page=100"] = ok([])
        self.assertEqual(status(run_repo(routes), "'main' is protected")[0], "FAIL")

    def test_stricter_of_two_rulesets_wins(self):
        routes = good_repo()
        rules = routes[R + "/rules/branches/main?per_page=100"].data
        rules.insert(0, {"type": "pull_request", "ruleset_id": 8,
                         "parameters": {"required_approving_review_count": 0}})
        routes[R + "/rulesets/8"] = ok({"bypass_actors": []})
        s, r = status(run_repo(routes), "'main' needs an approved PR")
        self.assertEqual((s, r["detail"]), ("PASS", "1 approval(s)"))

    def test_bypass_list(self):
        routes = good_repo()
        routes[R + "/rulesets/7"] = ok({"bypass_actors": [{"actor_type": "Team", "actor_id": 1, "bypass_mode": "always"}]})
        self.assertEqual(status(run_repo(routes), "'main' rules apply to admins")[0], "FAIL")
        routes[R + "/rulesets/7"] = ok({"id": 7})  # bypass_actors hidden from non-admins
        self.assertEqual(status(run_repo(routes), "'main' rules apply to admins")[0], "UNKNOWN")

    def test_required_check_nothing_runs(self):
        routes = good_repo()
        routes[R + "/commits/abc/check-runs?per_page=100"] = ok({"check_runs": [{"name": "build"}]})
        self.assertEqual(status(run_repo(routes), "Required check 'tests'")[0], "FAIL")

    def test_required_check_unreadable_prs(self):
        routes = good_repo()
        routes[R + "/commits/abc/status"] = err(403, "Forbidden")
        self.assertEqual(status(run_repo(routes), "Required check 'tests'")[0], "UNKNOWN")

    def test_direct_pushes(self):
        routes = good_repo()
        routes[ACT.format("push")] = ok([{"timestamp": "2026-11-01T00:00:00Z", "activity_type": "push",
                                          "actor": {"login": "mallory"}}])
        s, r = status(run_repo(routes), "No direct or force pushes")
        self.assertEqual((s, r["sev"]), ("FAIL", "H"))
        self.assertIn("mallory", r["detail"])
        self.assertEqual(status(run_repo(routes, is_org=False), "No direct or force pushes")[1]["sev"], "L")

    def test_non_admin_sees_unknown_not_fail(self):
        routes = good_repo()
        routes[R + "/branches/main/protection"] = err(404)
        res = run_repo(routes, admin=False)
        s, r = status(res, "'main' is protected")
        self.assertEqual((s, r["detail"]), ("UNKNOWN", "needs admin on this repo"))
        self.assertFalse([n for n, x in res.items() if n.startswith("'main'") and x["status"] != "UNKNOWN"])

    def test_rate_limit_is_named(self):
        routes = good_repo()
        routes[R + "/actions/permissions"] = err(403, "API rate limit exceeded for user")
        s, r = status(run_repo(routes, admin=False), "Allowed actions and SHA pinning")
        self.assertEqual(s, "UNKNOWN")
        self.assertIn("rate limit", r["detail"])


class SecurityFeatures(unittest.TestCase):
    def test_dependabot_404_means_off_only_for_admins(self):
        routes = good_repo()
        routes[R + "/vulnerability-alerts"] = err(404)
        self.assertEqual(status(run_repo(routes), "Dependabot alerts on")[0], "FAIL")
        self.assertEqual(status(run_repo(routes, admin=False), "Dependabot alerts on")[0], "UNKNOWN")

    def test_secret_scanning_hidden_or_off(self):
        self.assertEqual(status(run_repo(good_repo(), security_and_analysis={}), "Secret scanning")[0], "UNKNOWN")
        off = {"secret_scanning": {"status": "enabled"}, "secret_scanning_push_protection": {"status": "disabled"}}
        self.assertEqual(status(run_repo(good_repo(), security_and_analysis=off), "Secret scanning")[0], "FAIL")

    def test_secret_scanning_read_from_the_repo_when_the_list_leaves_it_out(self):
        routes = good_repo()
        routes[R] = ok({"security_and_analysis": repo()["security_and_analysis"]})
        self.assertEqual(status(run_repo(routes, security_and_analysis=None), "Secret scanning")[0], "PASS")
        s, r = status(run_repo(routes, admin=False, security_and_analysis=None), "Secret scanning")
        self.assertEqual((s, r["detail"]), ("UNKNOWN", "needs admin on this repo"))
        # GitHub sends admins no block for private repos without the paid add-on.
        s, r = status(run_repo(good_repo(), security_and_analysis=None), "Secret scanning")
        self.assertEqual(s, "UNKNOWN")
        self.assertIn("Secret Protection", r["detail"])

    def test_secret_alert_never_prints_the_secret(self):
        routes = good_repo()
        routes[R + "/secret-scanning/alerts?state=open&hide_secret=true&per_page=100"] = ok(
            [{"secret_type_display_name": "GitHub Personal Access Token", "secret": "ghp_SHOULDNOTPRINT"}])
        res = run_repo(routes)
        s, r = status(res, "No open secret scanning alerts")
        self.assertEqual((s, r["detail"]), ("FAIL", "GitHub Personal Access Token: 1"))
        self.assertNotIn("SHOULDNOTPRINT", repr(res))

    def test_critical_dependabot_alert(self):
        routes = good_repo()
        routes[R + "/dependabot/alerts?state=open&per_page=100"] = ok([{"security_advisory": {"severity": "critical"}}])
        self.assertEqual(status(run_repo(routes), "No open critical or high Dependabot")[0], "FAIL")

    def test_write_deploy_key(self):
        routes = good_repo()
        routes[R + "/keys?per_page=100"] = ok([{"title": "old-ci", "read_only": False}])
        self.assertEqual(status(run_repo(routes), "No deploy keys with write")[0], "FAIL")


class AccessAndEnvironments(unittest.TestCase):
    def test_extra_admin_and_outside_collaborator(self):
        routes = good_repo()
        routes[R + "/collaborators?affiliation=all&per_page=100"].data.append({"login": "carol", "role_name": "admin"})
        routes[R + "/collaborators?affiliation=outside&per_page=100"] = ok([{"login": "eve", "role_name": "write"}])
        res = run_repo(routes)
        self.assertEqual(status(res, "Only owners have admin")[0], "FAIL")
        self.assertEqual(status(res, "Access comes through teams")[0], "FAIL")

    def test_unknown_owners_cant_pass_admin_check(self):
        self.assertEqual(status(run_repo(good_repo(), owners=()), "Only owners have admin")[0], "UNKNOWN")

    def test_only_live_environments_are_judged(self):
        routes = good_repo()
        routes[R + "/environments?per_page=100"] = ok({"environments": [
            {"name": "production", "protection_rules": []}, {"name": "preview", "protection_rules": []}]})
        res = run_repo(routes)
        self.assertEqual(status(res, "Environment 'production' needs a reviewer")[0], "FAIL")
        self.assertEqual(status(res, "Environment 'production' only deploys")[0], "FAIL")
        self.assertFalse([n for n in res if "'preview'" in n])


class Workflows(unittest.TestCase):
    def test_repo_secret_fails_and_unreadable_secrets_stay_unknown(self):
        routes = good_repo()
        routes[R + "/actions/secrets?per_page=100"] = ok({"secrets": [{"name": "AWS_KEY"}]})
        self.assertEqual(status(run_repo(routes), "Secrets live in protected")[0], "FAIL")
        routes[R + "/actions/secrets?per_page=100"] = err(403, "Forbidden")
        self.assertEqual(status(run_repo(routes), "Secrets live in protected")[0], "UNKNOWN")

    def test_unread_workflow_is_reported(self):
        routes = good_repo()
        routes[R + "/git/blobs/s1"] = err(403, "Forbidden")
        res = run_repo(routes)
        self.assertEqual(status(res, "All workflow files were read")[0], "UNKNOWN")
        self.assertFalse([n for n in res if n.startswith("Workflow actions are pinned")])

    def test_risky_workflow(self):
        risky = WORKFLOW.replace("on: pull_request", "on: pull_request_target").replace(
            "@0123456789abcdef0123456789abcdef01234567", "@v4").replace(
            "make test", 'echo "${{ github.event.pull_request.title }}"').replace(
            "persist-credentials: false", "ref: ${{ github.event.pull_request.head.sha }}")
        routes = good_repo()
        routes[R + "/git/blobs/s1"] = ok({"content": base64.b64encode(risky.encode()).decode()})
        res = run_repo(routes)
        for name in ("Workflow actions are pinned", "Checkout steps don't leave", "No pull_request_target",
                     "No script injection"):
            self.assertEqual(status(res, name)[0], "FAIL", name)

    def test_no_sast_found(self):
        routes = good_repo()
        routes[R + "/code-scanning/default-setup"] = ok({"state": "not-configured"})
        self.assertEqual(status(run_repo(routes), "Code scanning (SAST)")[0], "FAIL")


class Compare(unittest.TestCase):
    def test_new_fixed_and_unconfirmed(self):
        def row(name, st):
            return dict(id=f"repo r: {name}", status=st, target="repo r", name=name, finding=name + " (problem)")
        old = {"meta": {"when": "yesterday"}, "checks": [row("a", "PASS"), row("b", "FAIL"), row("c", "FAIL"),
                                                          row("d", "FAIL"), row("e", "FAIL")]}
        audit.results[:] = [row("a", "FAIL"), row("b", "PASS"), row("c", "UNKNOWN"), row("e", "FAIL"), row("f", "FAIL")]
        ch = audit.compare(copy.deepcopy(old))
        audit.results.clear()
        names = {k: [r["name"] for r in ch[k]] for k in ("new", "fixed", "unconfirmed")}
        self.assertEqual(names, {"new": ["a", "f"], "fixed": ["b"], "unconfirmed": ["c", "d"]})

    def test_edited_file_cant_print_escape_codes(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "old.json")
            pathlib.Path(path).write_text(json.dumps({"meta": {"owner": "x\x1b[2J", "when": "t"}, "checks": []}))
            msg = AuthorizedUseGate.main(self, "me", "--compare", path)
        self.assertIn("x\\x1b[2J", msg)
        self.assertNotIn("\x1b", msg)


if __name__ == "__main__":
    unittest.main()
