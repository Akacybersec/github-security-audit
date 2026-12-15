#!/usr/bin/env python3
"""Read-only security audit of a GitHub organization or personal account: prints a summary and writes an HTML dashboard.

Usage: github-security-audit.py <org-or-user> [--repo NAME ...] [--branches dev,main] [--forks] [--authorized]
                                [--html PATH] [--json PATH] [--compare OLD_JSON] [--details]
"""
import argparse
import base64
import html
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import quote, urlsplit

SEV_ORDER = {"H": 0, "M": 1, "L": 2}
WINDOW = "quarter"  # GitHub's activity filter: day, week, month, quarter or year
# gh reads GH_HOST for GitHub Enterprise Server, so fix links follow it.
WEB = "https://" + os.environ.get("GH_HOST", "github.com")
results = []


class Resp:
    def __init__(self, ok, status, data, msg, scope):
        self.ok, self.status, self.data, self.msg, self.scope = ok, status, data, msg, scope


def api(path, paginate=False):
    # --method GET stops gh from ever switching to POST.
    cmd = ["gh", "api", "--method", "GET", "-H", "Accept: application/vnd.github+json", path]
    if paginate:
        cmd[2:2] = ["--paginate", "--slurp"]
    p = subprocess.run(cmd, capture_output=True, text=True)
    err = p.stderr or ""
    scope = re.search(r'needs the "([^"]+)" scope', err)
    scope = scope.group(1) if scope else None
    if p.returncode == 0:
        out = p.stdout.strip()
        data = json.loads(out) if out else None
        if paginate and isinstance(data, list):
            if all(isinstance(pg, list) for pg in data):
                data = [x for pg in data for x in pg]
            elif len(data) == 1:
                data = data[0]
        return Resp(True, 200 if out else 204, data, "", scope)
    code = re.search(r"\(HTTP (\d{3})\)", err)
    code = int(code.group(1)) if code else 0
    msg = ""
    try:
        body = json.loads(p.stdout)
        if isinstance(body, list):
            body = body[0]
        msg = body.get("message", "") if isinstance(body, dict) else ""
    except (ValueError, IndexError):
        msg = err.strip().splitlines()[0] if err.strip() else "no output"
    if not scope and "must be an org admin" in msg:
        scope = "admin:org"
    return Resp(False, code, None, msg, scope)


def need(resp):
    """Plain text for what would make an unreadable setting readable."""
    if "rate limit" in resp.msg.lower():
        return "GitHub's API rate limit was hit; rerun later, or check fewer repos with --repo"
    if resp.scope == "admin:org":
        return "needs token scope `admin:org` (it can also write, so add it only for the run)"
    if resp.scope:
        return f"needs token scope `{resp.scope}`"
    return f"not readable with this token (HTTP {resp.status}: {resp.msg}); check it by the click path"


# Check names state the goal; a failed check is shown as the problem instead, so FAIL never reads like good news.
PROBLEM = {
    "2FA required for all members": "The org doesn't require 2FA",
    "No members without 2FA": "Some members don't use 2FA",
    "2FA is on for this account": "This account doesn't use 2FA",
    "Few org owners": "More than 3 people are org owners",
    "Base repo permission is none or read": "Every member gets write access to every repo",
    "Only owners can create repos": "Any member can create repos",
    "Members can't make a repo public": "Members can make private repos public",
    "Only owners can add outside collaborators": "Repo admins can invite outside collaborators",
    "Private repos can't be forked": "Members can fork private repos",
    "Deploy keys are disabled org-wide": "Deploy keys are allowed in every repo",
    "Dependabot alerts on by default for new repos": "New repos start without Dependabot alerts",
    "Dependency graph on by default for new repos": "New repos start without the dependency graph",
    "No outside collaborators": "Outside collaborators have access",
    "Org webhooks use HTTPS and a secret": "An org webhook is insecure",
    "Webhooks use HTTPS, TLS checks and a secret": "A webhook is insecure",
    "GitHub Apps with write access are limited to the repos they need": "A GitHub App can write to every repo",
    "Org: allowed actions limited and SHA pinning required": "The org lets any action run unpinned",
    "Org: default GITHUB_TOKEN is read-only and can't approve PRs": "Workflows get a write token or can approve PRs",
    "Org: artifact and log retention is short": "The org keeps artifacts and logs over 30 days",
    "Org: no self-hosted runners": "The org has self-hosted runners",
    "Org: Actions secrets limited to selected repos": "Org secrets are open to every repo",
    "Actions budget stops runaway spend": "Actions spending has no hard limit",
    "'{}' is protected by a ruleset or branch protection": "'{}' has no branch protection",
    "'{}' needs an approved PR": "'{}' can change without an approved PR",
    "'{}' drops approvals after new pushes": "'{}' keeps approvals after new pushes",
    "'{}' blocks force-push and deletion": "'{}' can be force-pushed or deleted",
    "'{}' rules apply to admins too (no bypass list)": "Someone can bypass the rules on '{}'",
    "'{}' requires status checks": "'{}' merges without required checks",
    "No direct or force pushes to '{}' in the last 90 days": "'{}' got direct or force pushes in the last 90 days",
    "Required check '{}' on '{}' is produced by a real job": "Required check '{}' on '{}' didn't run on recent PRs, so they merge only by bypassing it",
    "Allowed actions are limited": "Any action from anyone can run here",
    "SHA pinning of actions is required": "Actions don't have to be pinned to a commit",
    "Default GITHUB_TOKEN is read-only and can't approve PRs": "Workflows get a write token or can approve PRs",
    "Artifact and log retention ≤ 30 days": "Artifacts and logs are kept over 30 days",
    "Secret scanning and push protection on": "Secret scanning or push protection is off",
    "No open secret scanning alerts": "Leaked secrets are still open",
    "Dependabot alerts on": "Dependabot alerts are off",
    "No open critical or high Dependabot alerts": "Dependencies have open critical or high alerts",
    "Dependency updates are automated": "Dependency updates aren't automated",
    "Code scanning (SAST) is set up": "No code scanning",
    "No open critical or high code scanning alerts": "Code has open critical or high scanning alerts",
    "No deploy keys with write access": "A deploy key can push code",
    "Environment '{}' needs a reviewer": "Deploys to '{}' need no approval",
    "Environment '{}' only deploys from set branches": "Any branch can deploy to '{}'",
    "Access comes through teams; no outside or direct admins": "Access is granted person by person or to outsiders",
    "Only owners have admin on this repo": "People other than owners have admin",
    "Unused repo has no active workflows": "An idle repo still has active workflows",
    "Workflow actions are pinned to a full commit SHA": "Workflows use actions by tag, not commit",
    "Checkout steps don't leave the token behind": "Checkout steps leave the token on the runner",
    "No pull_request_target / workflow_run running untrusted code": "A workflow runs PR code with your secrets",
    "No script injection from github.event.* in run: steps": "A workflow can run commands hidden in PR text",
    "Each workflow sets narrow top-level permissions": "Workflows don't limit their token",
    "Secrets live in protected environments": "Secrets are open to every workflow and branch",
    "No self-hosted runners": "Self-hosted runners are in use",
}


def finding(status, name):
    if status != "FAIL":
        return name
    quoted = re.findall(r"'([^']*)'", name)
    text = PROBLEM.get(re.sub(r"'[^']*'", "'{}'", name))
    try:
        return text.replace("'{}'", "'%s'") % tuple(quoted) if text else name
    except TypeError:  # a quote inside a branch or check name throws the count off
        return name


def clean(s):
    # Text from GitHub or an old report could hide terminal escape codes that rewrite what's printed.
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", lambda m: f"\\x{ord(m[0]):02x}", s)


def add(status, sev, target, name, why, ref, fix, detail=""):
    target, name, why, ref, fix, detail = map(clean, (target, name, why, ref, fix, detail))
    # A stable id lets two runs' JSON be compared.
    cid = f"{target}: {name}"
    results.append(dict(id=cid, status=status, sev=sev, target=target, name=name, finding=finding(status, name), why=why,
                        ref=ref, fix=fix.replace("https://github.com", WEB), detail=detail))


def unknown(resp, sev, target, name, why, ref, fix):
    add("UNKNOWN", sev, target, name, why, ref, fix, need(resp))


def days_since(ts):
    t = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    return (datetime.now(timezone.utc) - t).days


# ---------------------------------------------------------------- organization

def org_checks(org):
    """Returns the org owners' logins (empty if unreadable)."""
    t = f"org {org}"
    owners = set()
    o = api(f"orgs/{org}")
    if not o.ok:
        sys.exit(f"Cannot read org {org}: HTTP {o.status} {o.msg}")
    o = o.data
    S = f"https://github.com/organizations/{org}/settings"
    P = f"https://github.com/orgs/{org}/people"

    def field(key, good, sev, name, why, ref, fix):
        v = o.get(key)
        if v is None:
            add("UNKNOWN", sev, t, name, why, ref, fix, "field hidden: only an org owner's token can read it")
        else:
            add("PASS" if good(v) else "FAIL", sev, t, name, why, ref, fix, f"{key} = {v}")

    field("two_factor_requirement_enabled", lambda v: v is True, "H", "2FA required for all members",
          "A stolen password alone must not be enough to push code or change settings.",
          "CIS SSC 1.3.5 · OWASP CICD-SEC-2",
          f"{S}/security → Authentication security → tick 'Require two-factor authentication'")
    # Non-owners get partial member lists (public members only), so those checks can't pass for them.
    is_owner = o.get("two_factor_requirement_enabled") is not None

    def unk(resp, sev, target, name, why, ref, fix):
        add("UNKNOWN", sev, target, name, why, ref, fix,
            need(resp) if is_owner or "rate limit" in resp.msg.lower() else "needs an org owner")
    no2fa = api(f"orgs/{org}/members?filter=2fa_disabled&per_page=100", paginate=True)
    if not is_owner:
        add("UNKNOWN", "H", t, "No members without 2FA", "Any member without 2FA is a weak door.",
            "CIS SSC 1.3.5 · OWASP CICD-SEC-2", f"{P} → filter '2FA: Disabled'", "needs an org owner")
    elif no2fa.ok:
        names = [m["login"] for m in no2fa.data]
        add("FAIL" if names else "PASS", "H", t, "No members without 2FA",
            "Any member without 2FA is the weak door into every repo they can reach.",
            "CIS SSC 1.3.5 · OWASP CICD-SEC-2", "Ask each listed member to turn on 2FA, or remove them",
            ", ".join(names) or "none")
    else:
        unk(no2fa, "H", t, "No members without 2FA", "Any member without 2FA is a weak door.",
                "CIS SSC 1.3.5 · OWASP CICD-SEC-2", f"{P} → filter '2FA: Disabled'")

    members = api(f"orgs/{org}/members?role=all&per_page=100", paginate=True)
    admins = api(f"orgs/{org}/members?role=admin&per_page=100", paginate=True)
    if not is_owner:
        add("UNKNOWN", "H", t, "Few org owners", "Owners can change anything.", "CIS SSC 1.3.3", P,
            "needs an org owner (others only see public members)")
    elif members.ok and admins.ok:
        m = [x["login"] for x in members.data]
        a = [x["login"] for x in admins.data]
        owners = set(a)
        add("FAIL" if len(a) > 3 else "PASS", "H", t, "Few org owners",
            "An owner can change any setting, turn off protections and read every repo; keep it to 1–3 people.",
            "CIS SSC 1.3.3 · OWASP CICD-SEC-2",
            f"{P} → for anyone who doesn't run the org, Change role → Member",
            f"owners: {', '.join(a)} · other members: {', '.join(sorted(set(m) - set(a))) or 'none'}")
    else:
        unk(admins if not admins.ok else members, "H", t, "Few org owners", "Owners can change anything.",
                "CIS SSC 1.3.3", P)

    field("default_repository_permission", lambda v: v in ("none", "read"), "H", "Base repo permission is none or read",
          "Members should only get write where a team grants it.", "CIS SSC 1.3.8 · OWASP CICD-SEC-2",
          f"{S}/member_privileges → Base permissions → No permission")
    field("members_can_create_repositories", lambda v: v is False, "M", "Only owners can create repos",
          "Stray repos escape the rulesets, scanning and reviews set up for the real ones.",
          "CIS SSC 1.2.2", f"{S}/member_privileges → Repository creation → untick Public and Private")
    field("members_can_change_repo_visibility", lambda v: v is False, "H", "Members can't make a repo public",
          "One click by a repo admin could publish private code and its history.",
          "CIS SSC 1.2 · OWASP CICD-SEC-2",
          f"{S}/member_privileges → Repository visibility change → untick 'Allow members to change...'")
    field("members_can_invite_outside_collaborators", lambda v: v is False, "M",
          "Only owners can add outside collaborators",
          "Outside people with repo access aren't covered by the org's 2FA and offboarding.",
          "CIS SSC 1.3 · OWASP CICD-SEC-2",
          f"{S}/member_privileges → Repository invitations → untick 'Allow repository administrators to invite...'")
    field("members_can_fork_private_repositories", lambda v: v is False, "M", "Private repos can't be forked",
          "A fork of private code lives outside the org's control.", "CIS SSC 1.2",
          f"{S}/member_privileges → Repository forking → untick")
    field("deploy_keys_enabled_for_repositories", lambda v: v is False, "M", "Deploy keys are disabled org-wide",
          "Deploy keys are long-lived SSH keys tied to no person.", "CIS SSC 1.3 · OWASP CICD-SEC-6",
          f"{S}/deploy_keys → Disabled")
    for key, label in (("dependabot_alerts_enabled_for_new_repositories", "Dependabot alerts"),
                       ("dependency_graph_enabled_for_new_repositories", "Dependency graph")):
        field(key, lambda v: v is True, "L", f"{label} on by default for new repos",
              "New repos should start with free vulnerability alerts on.", "CIS SSC 3.2.2 · Scorecard Vulnerabilities",
              f"{S}/security_analysis → apply the 'GitHub recommended' configuration as the default for new repos")

    outs = api(f"orgs/{org}/outside_collaborators?per_page=100", paginate=True)
    if outs.ok and is_owner:
        names = [x["login"] for x in outs.data]
        add("FAIL" if names else "PASS", "M", t, "No outside collaborators",
            "Outside collaborators bypass org membership rules.", "CIS SSC 1.3 · OWASP CICD-SEC-2",
            f"{P}/outside_collaborators → remove or convert to members",
            ", ".join(names) or "none")
    else:
        add("UNKNOWN", "M", t, "No outside collaborators", "Outside collaborators bypass org rules.",
            "OWASP CICD-SEC-2", f"{P}/outside_collaborators", need(outs) if not outs.ok else "needs an org owner")

    hooks = api(f"orgs/{org}/hooks?per_page=100", paginate=True)
    if hooks.ok:
        hook_check(t, hooks.data, f"{S}/hooks")
    else:
        unk(hooks, "M", t, "Org webhooks use HTTPS and a secret",
                "A webhook without TLS or a secret leaks events or accepts forged ones.",
                "OWASP CICD-SEC-7", f"{S}/hooks → check each URL is https and has a secret")

    pats = api(f"orgs/{org}/personal-access-tokens?per_page=100", paginate=True)
    # The token list doesn't show the policy itself, so this stays UNKNOWN either way.
    add("UNKNOWN", "M", t, "PAT policy: classic PATs blocked, fine-grained need approval",
        "Classic tokens reach every repo the person can; approval keeps tokens visible.",
        "OWASP CICD-SEC-2",
        f"{S}/personal-access-tokens → Fine-grained: 'Require administrator approval'; "
        "Classic: 'Restrict access via personal access tokens (classic)'",
        f"policy isn't in the API; {len(pats.data)} fine-grained tokens have org access" if pats.ok else need(pats))

    inst = api(f"orgs/{org}/installations?per_page=100", paginate=True)
    if inst.ok:
        lst = inst.data.get("installations", []) if isinstance(inst.data, dict) else \
            [i for pg in inst.data for i in pg.get("installations", [])]
        wide = []
        for i in lst:
            writes = sorted(k for k, v in (i.get("permissions") or {}).items() if v in ("write", "admin"))
            if i.get("repository_selection") == "all" and writes:
                wide.append(f"{i['app_slug']} (all repos; write: {', '.join(writes)})")
        add("FAIL" if wide else "PASS", "M", t, "GitHub Apps with write access are limited to the repos they need",
            "A breached third-party app can push code to every repo it was given.",
            "CIS SSC (third-party) · OWASP CICD-SEC-8",
            f"{S}/installations → Configure → Repository access → Only select repositories (or reduce permissions)",
            "; ".join(wide) or f"{len(lst)} apps, none with write to all repos")
    else:
        unk(inst, "M", t, "GitHub Apps with write access are limited to the repos they need",
                "A breached third-party app can push code to every repo it was given.",
                "CIS SSC (third-party) · OWASP CICD-SEC-8", f"{S}/installations")

    for path, name, why, ref, fix in (
        ("actions/permissions", "Org: allowed actions limited and SHA pinning required",
         "Any action from anyone can run with your secrets unless the org limits them.",
         "Scorecard Pinned-Dependencies · CIS SSC 2.4.2 · OWASP CICD-SEC-3",
         f"{S}/actions → Policies → 'Allow {org}, and select non-{org}, actions' and tick 'Require actions to be pinned to a full-length commit SHA'"),
        ("actions/permissions/workflow", "Org: default GITHUB_TOKEN is read-only and can't approve PRs",
         "A write token by default lets any workflow push code or approve its own PR.",
         "Scorecard Token-Permissions · OWASP CICD-SEC-5",
         f"{S}/actions → Workflow permissions → 'Read repository contents' and untick 'Allow GitHub Actions to create and approve pull requests'"),
        ("actions/permissions/artifact-and-log-retention", "Org: artifact and log retention is short",
         "Old artifacts and logs keep leaked values around longer.", "OWASP CICD-SEC-6",
         f"{S}/actions → Artifact and log retention → 14–30 days"),
        ("actions/runners", "Org: no self-hosted runners", "Self-hosted runners keep state between jobs and sit on your network.",
         "OWASP CICD-SEC-7 · CIS SSC (build worker)", f"{S}/actions/runners"),
        ("actions/secrets", "Org: Actions secrets limited to selected repos",
         "An org secret open to all repos reaches every workflow in the org.", "OWASP CICD-SEC-6",
         f"{S}/secrets/actions → each secret → Repository access → Selected repositories"),
    ):
        r = api(f"orgs/{org}/{path}" + ("?per_page=100" if path == "actions/secrets" else ""),
                paginate=path == "actions/secrets")
        if not r.ok:
            unk(r, "M", t, name, why, ref, fix)
            continue
        d = r.data or {}
        if path == "actions/permissions":
            ok = d.get("allowed_actions") != "all" and d.get("sha_pinning_required") is True
            add("PASS" if ok else "FAIL", "M", t, name, why, ref, fix,
                f"allowed_actions={d.get('allowed_actions')}, sha_pinning_required={d.get('sha_pinning_required')}")
        elif path == "actions/permissions/workflow":
            ok = d.get("default_workflow_permissions") == "read" and not d.get("can_approve_pull_request_reviews")
            add("PASS" if ok else "FAIL", "H", t, name, why, ref, fix,
                f"default={d.get('default_workflow_permissions')}, can_approve_prs={d.get('can_approve_pull_request_reviews')}")
        elif path.endswith("retention"):
            add("PASS" if d.get("days", 999) <= 30 else "FAIL", "L", t, name, why, ref, fix, f"{d.get('days')} days")
        elif path == "actions/runners":
            add("PASS" if not d.get("total_count") else "FAIL", "M", t, name, why, ref, fix, f"{d.get('total_count')} runners")
        else:
            pages = r.data if isinstance(r.data, list) else [d]
            every = [x for pg in pages for x in pg.get("secrets", [])]
            wide = [x["name"] for x in every if x.get("visibility") != "selected"]
            add("FAIL" if wide else "PASS", "M", t, name, why, ref, fix, ", ".join(wide) or f"{len(every)} secrets, all selected")

    b = api(f"orgs/{org}/settings/billing/budgets")
    if b.ok:
        act = [x for x in b.data.get("budgets", []) if x.get("budget_product_sku") == "actions"]
        cache = api(f"orgs/{org}/actions/cache/usage")
        extra = ""
        if cache.ok:
            extra = (f"; caches: {cache.data.get('total_active_caches_count')} "
                     f"({cache.data.get('total_active_caches_size_in_bytes', 0) / 1e9:.1f} GB)")
        use = api(f"orgs/{org}/settings/billing/usage")
        if use.ok:
            month = datetime.now(timezone.utc).strftime("%Y-%m")
            gbh = sum(u.get("quantity", 0) for u in use.data.get("usageItems", [])
                      if u.get("sku") == "Actions storage" and u.get("date", "").startswith(month))
            extra += f"; artifact storage this month: {gbh:.0f} GB-hours"
        ok = any(x.get("prevent_further_usage") for x in act)
        add("PASS" if ok else "FAIL", "L", t, "Actions budget stops runaway spend",
            "A hijacked or looping workflow can run up minutes and storage costs.",
            "OWASP CICD-SEC-7 (cost guard; no direct CIS check)",
            f"https://github.com/organizations/{org}/billing/budgets → Actions budget with 'Stop usage when budget limit is reached'",
            "; ".join(f"${x['budget_amount']} stop={x['prevent_further_usage']}" for x in act) + extra)
    else:
        unk(b, "L", t, "Actions budget stops runaway spend", "Caps cost from abused workflows.",
                "OWASP CICD-SEC-7", f"https://github.com/organizations/{org}/billing/budgets")
    return owners


def hook_check(target, hooks, fix):
    bad = []
    for h in hooks:
        c = h.get("config", {})
        url = urlsplit(str(c.get("url", "")))
        if url.scheme != "https" or c.get("insecure_ssl") == "1" or not c.get("secret"):
            bad.append(f"hook {h.get('id')} → {url.hostname or '?'} (https={url.scheme == 'https'}, "
                       f"tls_check={c.get('insecure_ssl') != '1'}, secret={'yes' if c.get('secret') else 'no'})")
    add("FAIL" if bad else "PASS", "M", target, "Webhooks use HTTPS, TLS checks and a secret",
        "A webhook without TLS or a secret leaks events or accepts forged ones.", "OWASP CICD-SEC-7",
        fix, "; ".join(bad) or f"{len(hooks)} hooks, all fine")


def user_checks(login, me):
    """Account-level checks for a personal account; only possible when it's your own."""
    t = f"account {login}"
    if me["login"] != login:
        add("UNKNOWN", "H", t, "2FA is on for this account", "A stolen password alone must not be enough to push code.",
            "CIS SSC 1.3.5 · OWASP CICD-SEC-2", "Only the account owner can see this",
            "not your account: only its public repos are checked, and most repo settings need admin")
        return
    tfa = me.get("two_factor_authentication")
    add("UNKNOWN" if tfa is None else "PASS" if tfa else "FAIL", "H", t, "2FA is on for this account",
        "A stolen password alone must not be enough to push code.", "CIS SSC 1.3.5 · OWASP CICD-SEC-2",
        "https://github.com/settings/security → Enable two-factor authentication",
        "this token doesn't return 2FA status; check the link" if tfa is None else f"two_factor_authentication = {tfa}")


# ---------------------------------------------------------------- workflow parsing

DANGEROUS = re.compile(
    r"github\.(head_ref|event\.(issue\.(title|body)|pull_request\.(title|body|head\.ref|head\.label|"
    r"head\.repo\.default_branch)|comment\.body|review\.body|review_comment\.body|pages\.\S*page_name|"
    r"commits\.\S*\.(message|author\.(email|name))|head_commit\.(message|author\.(email|name))|"
    r"workflow_run\.(head_branch|display_title|head_commit\.(message|author\.(email|name)))|discussion\.(title|body)))")
PR_HEAD_CHECKOUT = re.compile(
    r"ref\s*:\s*\$\{\{\s*github\.(event\.pull_request\.head\.(sha|ref)|head_ref|event\.workflow_run\.head_(sha|branch))")
PERSIST_OFF = re.compile(r"persist-credentials\s*:\s*[\"']?false")
KEY = re.compile(r"^(\s*)(?:-\s+)?([\w-]+|\"on\"|'on')\s*:\s*(.*)$")


def ind(line):
    return len(line) - len(line.lstrip(" "))


def parse_workflow(text):
    """Line-based reading of a workflow file; good enough to point at lines, not a YAML parser."""
    lines = text.splitlines()
    w = dict(top_perms=None, top_perm_line=0, triggers=set(), uses=[], inject=[], jobs={},
             pr_head_checkout=bool(PR_HEAD_CHECKOUT.search(text)), self_hosted=[], checkouts=[])
    in_jobs, job_indent, job, child_indent = False, None, None, None
    co = None  # open checkout step: (line, column of its keys)
    in_perm, run_col = False, None
    for n, raw in enumerate(lines, 1):
        line = raw.rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        i = ind(line)
        if co and i < co[1]:
            w["checkouts"].append(co[0])
            co = None
        if co and PERSIST_OFF.search(line):
            co = None
        if run_col is not None:
            if i > run_col:
                for e in re.findall(r"\$\{\{(.*?)\}\}", line):
                    if DANGEROUS.search(e):
                        w["inject"].append((n, e.strip()))
                if job:
                    w["jobs"][job]["secrets"] |= set(re.findall(r"secrets\.([A-Za-z0-9_]+)", line)) - {"GITHUB_TOKEN"}
                continue
            run_col = None
        m = KEY.match(line)
        if i == 0:
            in_perm = False
            if m and m.group(2) == "permissions":
                w["top_perms"], w["top_perm_line"] = m.group(3).strip() or {}, n
                in_perm = not m.group(3).strip()
            in_jobs = bool(m and m.group(2) == "jobs")
        elif in_perm and m and isinstance(w["top_perms"], dict):
            w["top_perms"][m.group(2)] = m.group(3).strip()
        if not in_jobs:
            for trig in ("pull_request_target", "workflow_run"):
                if re.search(rf"\b{trig}\b", line):
                    w["triggers"].add(trig)
        elif i > 0:
            if job_indent is None:
                job_indent = i
            if i == job_indent and m:
                job = m.group(2)
                w["jobs"][job] = dict(env=False, secrets=set())
                child_indent = None
            elif job and i > job_indent:
                if child_indent is None:
                    child_indent = i
                if i == child_indent and m:
                    k, v = m.group(2), m.group(3).strip()
                    if k == "environment":
                        w["jobs"][job]["env"] = True
                    elif k == "runs-on" and "self-hosted" in v:
                        w["self_hosted"].append(n)
                for s in re.findall(r"secrets\.([A-Za-z0-9_]+)", line):
                    if s != "GITHUB_TOKEN":
                        w["jobs"][job]["secrets"].add(s)
                if re.search(r"secrets\s*:\s*inherit", line):
                    w["jobs"][job]["secrets"].add("(inherit: all secrets)")
        um = re.match(r"^\s*(?:-\s+)?uses\s*:\s*[\"']?([^\s\"'#]+)", line)
        if um:
            ref = um.group(1)
            if ref.split("@", 1)[0].lower() == "actions/checkout":
                co = (n, len(line) - len(line.lstrip(" -")))
            if not ref.startswith("./") and not (ref.startswith("docker://") and "@sha256:" in ref):
                pin = ref.split("@", 1)[1] if "@" in ref else ""
                if not re.fullmatch(r"[0-9a-f]{40}", pin):
                    w["uses"].append((n, ref))
        rm = re.match(r"^(\s*(?:-\s+)?)(run|script)\s*:\s*(.*)$", line)
        if rm:
            rest = rm.group(3)
            if rest[:1] in ("|", ">") or not rest:
                # Block lines must be indented past the run: key itself.
                run_col = rm.start(2)
            else:
                for e in re.findall(r"\$\{\{(.*?)\}\}", rest):
                    if DANGEROUS.search(e):
                        w["inject"].append((n, e.strip()))
    if co:
        w["checkouts"].append(co[0])
    return w


# ---------------------------------------------------------------- repositories

SAST = re.compile(r"codeql|semgrep|sonar|snyk|bandit|gosec", re.I)


def is_empty(repo):
    # GitHub reports size 0 for fresh pushes and some repos with commits; only a 409 on commits proves it's empty.
    return not repo.get("size") and api(f"repos/{repo['full_name']}/commits?per_page=1").status == 409


def observed_checks(full, branch, limit=5):
    """Check-run names and status contexts seen on the head commits of recent PRs into branch."""
    prs = api(f"repos/{full}/pulls?state=all&base={branch}&per_page={limit}&sort=updated&direction=desc")
    if not prs.ok or not prs.data:
        return None, 0
    seen = set()
    for pr in prs.data:
        sha = pr["head"]["sha"]
        cr = api(f"repos/{full}/commits/{sha}/check-runs?per_page=100", paginate=True)
        st = api(f"repos/{full}/commits/{sha}/status")
        # One unreadable PR means a missing check name could be a false alarm.
        if not cr.ok or not st.ok:
            return None, 0
        for pg in (cr.data if isinstance(cr.data, list) else [cr.data]):
            seen |= {c["name"] for c in pg.get("check_runs", [])}
        seen |= {x["context"] for x in st.data.get("statuses", [])}
    return seen, len(prs.data)


def repo_checks(org, repo, branches, owners, is_org):
    full, t = repo["full_name"], f"repo {repo['name']}"
    S = f"https://github.com/{full}/settings"
    rules_url = f"https://github.com/organizations/{org}/settings/rules" if is_org else f"{S}/rules"
    is_admin = (repo.get("permissions") or {}).get("admin", False)

    def miss(resp, sev, target, name, why, ref, fix):
        # Most repo settings are admin-only, and GitHub hides them with a 403 or 404 instead of saying so.
        add("UNKNOWN", sev, target, name, why, ref, fix,
            need(resp) if is_admin or "rate limit" in resp.msg.lower() else "needs admin on this repo")

    # Branch rules
    existing = []
    obs_all = set()
    for b in dict.fromkeys([repo["default_branch"]] + branches):
        qb = quote(b)  # branch names can hold characters that break a URL
        br = api(f"repos/{full}/branches/{qb}")
        if not br.ok:
            if br.status != 404:  # 404 just means this repo has no such branch
                miss(br, "H", t, f"'{b}' is protected", "Unprotected branches take any push.",
                     "CIS SSC 1.1 · Scorecard Branch-Protection", f"{S}/rules")
            continue
        existing.append(b)
        rules = api(f"repos/{full}/rules/branches/{qb}?per_page=100", paginate=True)
        classic = api(f"repos/{full}/branches/{qb}/protection")
        rl = rules.data if rules.ok else []
        # An org ruleset and a repo ruleset can both apply, so same-type rules are merged, strictest wins.
        types = {}
        for r in rl:
            prm, cur = r.get("parameters") or {}, types.get(r["type"])
            if cur is None:
                types[r["type"]] = dict(prm)
            elif r["type"] == "pull_request":
                cur["required_approving_review_count"] = max(cur.get("required_approving_review_count", 0),
                                                             prm.get("required_approving_review_count", 0))
                cur["dismiss_stale_reviews_on_push"] = bool(cur.get("dismiss_stale_reviews_on_push")
                                                            or prm.get("dismiss_stale_reviews_on_push"))
            elif r["type"] == "required_status_checks":
                cur["required_status_checks"] = cur.get("required_status_checks", []) + prm.get("required_status_checks", [])
        cl = classic.data if classic.ok else None
        if not rules.ok or (not classic.ok and classic.msg != "Branch not protected"):
            miss(rules if not rules.ok else classic, "H", t, f"'{b}' is protected", "Unprotected branches take any push.",
                    "CIS SSC 1.1 · Scorecard Branch-Protection", f"{S}/rules")
            continue
        if not rl and not cl:
            add("FAIL", "H", t, f"'{b}' is protected by a ruleset or branch protection",
                "Without it anyone with write can push straight to the branch.",
                "CIS SSC 1.1.3, 1.1.16, 1.1.17 · Scorecard Branch-Protection · OWASP CICD-SEC-1",
                f"{rules_url} → New branch ruleset targeting {b}", "no rules")
            continue
        seen, npr = observed_checks(full, quote(b, safe=""))
        obs_all |= seen or set()
        pr = types.get("pull_request")
        approvals = pr.get("required_approving_review_count", 0) if pr else 0
        if cl and cl.get("required_pull_request_reviews"):
            approvals = max(approvals, cl["required_pull_request_reviews"].get("required_approving_review_count", 0))
        add("PASS" if approvals >= 1 else "FAIL", "H", t, f"'{b}' needs an approved PR",
            "A second person must see every change before it lands (CIS asks for 2 where the team allows).",
            "CIS SSC 1.1.3 · Scorecard Code-Review/Branch-Protection · OWASP CICD-SEC-1",
            f"{S}/rules (or the org ruleset) → Require a pull request before merging → 1+ approvals",
            f"{approvals} approval(s)")
        stale = (pr or {}).get("dismiss_stale_reviews_on_push") or \
            bool(cl and (cl.get("required_pull_request_reviews") or {}).get("dismiss_stale_reviews"))
        if approvals:
            add("PASS" if stale else "FAIL", "M", t, f"'{b}' drops approvals after new pushes",
                "Otherwise code can change after it was approved.", "CIS SSC 1.1.4 · OWASP CICD-SEC-1",
                f"{S}/rules → Pull request → 'Dismiss stale pull request approvals when new commits are pushed'",
                f"dismiss_stale={stale}")
        ff = "non_fast_forward" in types or bool(cl and not (cl.get("allow_force_pushes") or {}).get("enabled"))
        de = "deletion" in types or bool(cl and not (cl.get("allow_deletions") or {}).get("enabled"))
        add("PASS" if ff and de else "FAIL", "H", t, f"'{b}' blocks force-push and deletion",
            "Force-push or delete can erase reviewed history.", "CIS SSC 1.1.16, 1.1.17 · Scorecard Branch-Protection",
            f"{S}/rules → tick 'Block force pushes' and 'Restrict deletions'", f"force-push blocked={ff}, delete blocked={de}")
        bypass, hidden = [], False
        for rid in {r.get("ruleset_id") for r in rl if r.get("ruleset_id")}:
            rs = api(f"repos/{full}/rulesets/{rid}")
            # Without admin rights GitHub leaves bypass_actors out instead of returning an empty list.
            if not rs.ok or "bypass_actors" not in rs.data:
                hidden = True
                continue
            bypass += [f"{a.get('actor_type')}#{a.get('actor_id')}({a.get('bypass_mode')})"
                       for a in rs.data["bypass_actors"]]
        if cl and not (cl.get("enforce_admins") or {}).get("enabled"):
            bypass.append("classic protection: admins not included")
        add("FAIL" if bypass else "UNKNOWN" if hidden else "PASS", "M", t,
            f"'{b}' rules apply to admins too (no bypass list)",
            "A bypass list lets someone skip review and checks.", "CIS SSC 1.1.14 · OWASP CICD-SEC-1",
            f"{S}/rules → ruleset → Bypass list → remove entries",
            ", ".join(bypass) or ("bypass list not readable: needs repo or org admin" if hidden else "no bypass actors"))

        required = [c["context"] for c in (types.get("required_status_checks") or {}).get("required_status_checks", [])]
        if cl and cl.get("required_status_checks"):
            required += cl["required_status_checks"].get("contexts", [])
        acts = [api(f"repos/{full}/activity?ref={quote('refs/heads/' + b, safe='')}&activity_type={k}&time_period={WINDOW}&per_page=100")
                for k in ("push", "force_push")]
        act = next((x for x in acts if not x.ok), acts[0])
        name = f"No direct or force pushes to '{b}' in the last 90 days"
        why = "A push that skips the PR was never reviewed; on a protected branch it means someone bypassed the rules."
        ref = "CIS SSC 1.1 · OWASP CICD-SEC-1"
        fix = f"https://github.com/{full}/activity?ref={quote(b, safe='')} → check each push, then remove bypass rights or tighten the rule"
        if act.ok:
            pushes = sorted((f"{x['timestamp'][:10]} {x['activity_type'].replace('_', '-')} by "
                             f"{(x.get('actor') or {}).get('login', '?')}" for a in acts for x in a.data), reverse=True)
            # Solo personal repos often push straight to main, so it only rates high in an org.
            add("FAIL" if pushes else "PASS", "H" if is_org else "L", t, name, why, ref, fix,
                ("; ".join(pushes[:8]) + (f" … {len(pushes)} in all" if len(pushes) > 8 else "")) or "only PR merges")
        else:
            miss(act, "H", t, name, why, ref, fix)
        if not required:
            add("FAIL", "M", t, f"'{b}' requires status checks",
                "Without required checks, a PR can merge with failing tests or scans.",
                "CIS SSC 1.1.9 · Scorecard Branch-Protection · OWASP CICD-SEC-1",
                f"{S}/rules → Require status checks to pass → add the job names CI really runs", "none required")
            continue
        for ctx in sorted(set(required)):
            name = f"Required check '{ctx}' on '{b}' is produced by a real job"
            why = "A required check no job reports blocks every PR, which pushes people to bypass the rule."
            ref = "CIS SSC 1.1.9 · OWASP CICD-SEC-1"
            fix = (f"{rules_url} → edit the ruleset → "
                   f"Require status checks → replace '{ctx}' with a name from 'seen'")
            if seen is None:
                add("UNKNOWN", "H", t, name, why, ref, fix, f"no readable PRs into '{b}' to compare against")
            else:
                add("PASS" if ctx in seen else "FAIL", "H", t, name, why, ref, fix,
                    f"seen on last {npr} PR head(s): {', '.join(sorted(seen)) or 'nothing'}")
    if not existing:
        add("UNKNOWN", "L", t, "Watched branches exist", "Nothing to check.", "-", "-",
            f"none of {', '.join(branches)} exist; default branch is {repo['default_branch']}")

    # Actions settings for the repo
    ap = api(f"repos/{full}/actions/permissions")
    if ap.ok:
        d = ap.data
        if d.get("enabled"):
            add("PASS" if d.get("allowed_actions") != "all" else "FAIL", "M", t, "Allowed actions are limited",
                "With 'all', any action from any author can run with this repo's secrets.",
                "OWASP CICD-SEC-3, CICD-SEC-8 · CIS SSC 2.4.2",
                f"{S}/actions → Actions permissions → 'Allow {org}, and select non-{org}, actions' (if the org allows it)",
                f"allowed_actions={d.get('allowed_actions')}")
            add("PASS" if d.get("sha_pinning_required") else "FAIL", "M", t, "SHA pinning of actions is required",
                "A tag like @v4 can be moved to malicious code; a full SHA can't.",
                "Scorecard Pinned-Dependencies · CIS SSC 2.4.2, 3.1.7 · OWASP CICD-SEC-3",
                f"{S}/actions → tick 'Require actions to be pinned to a full-length commit SHA' (pin the workflows first)",
                f"sha_pinning_required={d.get('sha_pinning_required')}")
    else:
        miss(ap, "M", t, "Allowed actions and SHA pinning", "Limits which code runs in CI.",
                "OWASP CICD-SEC-3", f"{S}/actions")
    wp = api(f"repos/{full}/actions/permissions/workflow")
    default_read = None
    if wp.ok:
        d = wp.data
        default_read = d.get("default_workflow_permissions") == "read"
        ok = default_read and not d.get("can_approve_pull_request_reviews")
        add("PASS" if ok else "FAIL", "H", t, "Default GITHUB_TOKEN is read-only and can't approve PRs",
            "A write token by default lets any workflow push code or approve its own PR.",
            "Scorecard Token-Permissions · OWASP CICD-SEC-5",
            f"{S}/actions → Workflow permissions → 'Read repository contents' and untick 'Allow GitHub Actions to create and approve pull requests'",
            f"default={d.get('default_workflow_permissions')}, can_approve_prs={d.get('can_approve_pull_request_reviews')}")
    else:
        miss(wp, "H", t, "Default GITHUB_TOKEN is read-only", "Limits what a workflow can change.",
                "Scorecard Token-Permissions", f"{S}/actions")
    rt = api(f"repos/{full}/actions/permissions/artifact-and-log-retention")
    if rt.ok:
        add("PASS" if rt.data.get("days", 999) <= 30 else "FAIL", "L", t, "Artifact and log retention ≤ 30 days",
            "Old artifacts and logs keep leaked values around longer.", "OWASP CICD-SEC-6",
            f"{S}/actions → Artifact and log retention → 14–30 days", f"{rt.data.get('days')} days")
    else:
        miss(rt, "L", t, "Artifact and log retention ≤ 30 days", "Old artifacts keep leaks around.",
                "OWASP CICD-SEC-6", f"{S}/actions")

    # Security features
    sa = repo.get("security_and_analysis")
    if sa is None and is_admin:  # personal repo lists leave it out; the repo itself shows it to admins
        sa = (api(f"repos/{full}").data or {}).get("security_and_analysis")
    sa = sa or {}

    def st(k):
        return (sa.get(k) or {}).get("status")
    ss = st("secret_scanning")
    if ss is None:
        add("UNKNOWN", "H", t, "Secret scanning and push protection on", "Catches keys before or after they are pushed.",
            "CIS SSC 2.3.8 · OWASP CICD-SEC-6", f"{S}/security_analysis",
            "GitHub shows no setting; private repos need the paid Secret Protection add-on" if is_admin
            else "needs admin on this repo")
    else:
        pp = st("secret_scanning_push_protection")
        paid = "" if repo.get("visibility") == "public" else \
            " (private repos need GitHub's paid Secret Protection add-on)"
        add("PASS" if ss == "enabled" and pp == "enabled" else "FAIL", "H", t, "Secret scanning and push protection on",
            "A pushed key stays in git history; push protection stops it before it lands.",
            "CIS SSC 2.3.8 · OWASP CICD-SEC-6",
            f"{S}/security_analysis → Secret Protection → Enable, then Push protection → Enable{paid}",
            f"secret_scanning={ss}, push_protection={pp}")
        if ss == "enabled":
            sec_al = api(f"repos/{full}/secret-scanning/alerts?state=open&hide_secret=true&per_page=100", paginate=True)
            name = "No open secret scanning alerts"
            if sec_al.ok:
                # Only the type is printed; the alert also carries the secret itself.
                kinds = defaultdict(int)
                for x in sec_al.data:
                    kinds[x.get("secret_type_display_name") or x.get("secret_type", "?")] += 1
                add("FAIL" if kinds else "PASS", "H", t, name,
                    "A leaked key works for anyone until it's revoked; deleting the commit doesn't help.",
                    "CIS SSC 2.3.8 · OWASP CICD-SEC-6",
                    f"https://github.com/{full}/security/secret-scanning → revoke each key at its provider, then close the alert",
                    ", ".join(f"{k}: {v}" for k, v in sorted(kinds.items())) or "none open")
            else:
                miss(sec_al, "H", t, name, "Leaked keys.", "OWASP CICD-SEC-6", f"https://github.com/{full}/security/secret-scanning")
    va = api(f"repos/{full}/vulnerability-alerts")
    va_on = va.ok
    # GitHub answers 404 both for "off" and for "you can't see it", so only an admin's 404 means off.
    if va.ok or (va.status == 404 and is_admin):
        add("PASS" if va_on else "FAIL", "H", t, "Dependabot alerts on",
            "Free alerts when a dependency has a known hole.", "CIS SSC 3.2.2 · Scorecard Vulnerabilities · OWASP CICD-SEC-3",
            f"{S}/security_analysis → Dependabot alerts → Enable (free)", f"enabled={va_on}")
    else:
        add("UNKNOWN", "H", t, "Dependabot alerts on", "Free vulnerability alerts.", "CIS SSC 3.2.2",
            f"{S}/security_analysis", "needs admin on this repo" if va.status == 404 else need(va))
    if va_on:
        al = api(f"repos/{full}/dependabot/alerts?state=open&per_page=100", paginate=True)
        if al.ok:
            sev = defaultdict(int)
            for a in al.data:
                sev[(a.get("security_advisory") or {}).get("severity", "?")] += 1
            bad = sev.get("critical", 0) + sev.get("high", 0)
            add("FAIL" if bad else "PASS", "H" if bad else "L", t, "No open critical or high Dependabot alerts",
                "Known holes in dependencies are the easiest way in.", "Scorecard Vulnerabilities · CIS SSC 3.2.2",
                f"https://github.com/{full}/security/dependabot → fix or upgrade each critical/high",
                ", ".join(f"{k}={v}" for k, v in sorted(sev.items())) or "no open alerts")
        else:
            miss(al, "M", t, "No open critical or high Dependabot alerts", "Known holes are easy entry.",
                    "Scorecard Vulnerabilities", f"https://github.com/{full}/security/dependabot")
    asf = api(f"repos/{full}/automated-security-fixes")
    dbot = None
    for p in (".github/dependabot.yml", ".github/dependabot.yaml", "renovate.json", ".github/renovate.json"):
        if api(f"repos/{full}/contents/{p}").ok:
            dbot = p
            break
    asf_on = asf.ok and asf.data.get("enabled")
    upd = "on" if asf_on else "off" if asf.ok else "not readable (needs admin on this repo)"
    add("PASS" if (asf_on or dbot) else "FAIL" if asf.ok else "UNKNOWN", "M", t, "Dependency updates are automated",
        "Security fixes only help if someone opens the upgrade PR.",
        "Scorecard Dependency-Update-Tool · CIS SSC 3.1",
        f"{S}/security_analysis → Dependabot security updates → Enable (free), and keep .github/dependabot.yml",
        f"security_updates={upd}, config={dbot or 'none'}")
    keys = api(f"repos/{full}/keys?per_page=100", paginate=True)
    if keys.ok:
        w = [f"{k['title']} (write)" for k in keys.data if not k.get("read_only")]
        add("FAIL" if w else "PASS", "M", t, "No deploy keys with write access",
            "A write deploy key is a password-less push key tied to no person.",
            "CIS SSC 1.3 · OWASP CICD-SEC-6",
            f"{S}/keys → delete it or recreate read-only", "; ".join(w) or f"{len(keys.data)} keys, none with write")
    else:
        miss(keys, "M", t, "No deploy keys with write access", "Write deploy keys bypass people.",
                "OWASP CICD-SEC-6", f"{S}/keys")

    envs = api(f"repos/{full}/environments?per_page=100")
    env_names = []
    if envs.ok:
        for e in envs.data.get("environments", []):
            env_names.append(e["name"])
            rules = {r["type"]: r for r in e.get("protection_rules", [])}
            rev = rules.get("required_reviewers")
            # Test and preview environments rarely hold live secrets, so only production-like ones are judged.
            if not re.search(r"prod|stag|live|release", e["name"], re.I):
                continue
            reviewers = ", ".join((x.get("reviewer") or {}).get("login") or (x.get("reviewer") or {}).get("slug", "?")
                                  for x in (rev or {}).get("reviewers", [])) if rev else "none"
            bp = e.get("deployment_branch_policy")
            sev = "H"
            add("PASS" if rev else "FAIL", sev, t, f"Environment '{e['name']}' needs a reviewer",
                "A deploy to a live environment should wait for a person's OK.",
                "CIS SSC (deployment) · OWASP CICD-SEC-1",
                f"{S}/environments → {e['name']} → Required reviewers → add a reviewer; untick 'Allow administrators to bypass'",
                f"reviewers: {reviewers}; admins can bypass: {e.get('can_admins_bypass')}")
            add("PASS" if bp else "FAIL", sev, t, f"Environment '{e['name']}' only deploys from set branches",
                "Without a branch rule, any branch can deploy and read the environment's secrets.",
                "OWASP CICD-SEC-1, CICD-SEC-6",
                f"{S}/environments → {e['name']} → Deployment branches and tags → Selected branches",
                ("protected branches" if bp.get("protected_branches") else "selected branches") if bp else "any branch")
    else:
        miss(envs, "M", t, "Environments are protected", "Gates deploys.", "OWASP CICD-SEC-1", f"{S}/environments")

    direct = api(f"repos/{full}/collaborators?affiliation=direct&per_page=100", paginate=True)
    outside = api(f"repos/{full}/collaborators?affiliation=outside&per_page=100", paginate=True)
    teams = api(f"repos/{full}/teams?per_page=100", paginate=True)
    if direct.ok and outside.ok:
        out = [f"{c['login']}:{c.get('role_name')}" for c in outside.data]
        dadm = [c["login"] for c in direct.data if c.get("role_name") == "admin" and c["login"] not in owners]
        tdetail = ", ".join(f"{x['slug']}:{x['permission']}" for x in teams.data) if teams.ok else "teams unreadable"
        add("FAIL" if out or dadm else "PASS", "M", t, "Access comes through teams; no outside or direct admins",
            "Per-person grants are easy to forget at offboarding; teams are reviewed in one place.",
            "CIS SSC 1.3 · OWASP CICD-SEC-2",
            f"{S}/access → remove direct grants and give access through a team",
            f"outside: {', '.join(out) or 'none'}; direct admins: {', '.join(dadm) or 'none'}; teams: {tdetail}")
    else:
        miss(direct if not direct.ok else outside, "M", t, "Access comes through teams", "Offboarding.",
                "OWASP CICD-SEC-2", f"{S}/access")
    everyone = api(f"repos/{full}/collaborators?affiliation=all&per_page=100", paginate=True)
    name = "Only owners have admin on this repo"
    if everyone.ok and not owners:
        add("UNKNOWN", "M", t, name, "Repo admins can turn off protections.", "OWASP CICD-SEC-2", f"{S}/access",
            "needs an org owner, to tell owners apart from other admins")
    elif everyone.ok:
        by_role = defaultdict(list)
        for c in everyone.data:
            by_role[c.get("role_name") or "?"].append(c["login"])
        extra = [x for x in by_role.get("admin", []) if x not in owners]
        can_push = sum(len(v) for k, v in by_role.items() if k in ("admin", "maintain", "write"))
        add("FAIL" if extra else "PASS", "M", t, name,
            "A repo admin can turn off its protections, read its secrets and add more people.",
            "CIS SSC 1.3 · OWASP CICD-SEC-2",
            f"{S}/access → lower each listed person to Write or Maintain",
            f"{can_push} can push · " + " · ".join(f"{k}: {', '.join(sorted(v))}" for k, v in sorted(by_role.items())))
    else:
        miss(everyone, "M", t, name, "Repo admins can turn off protections.", "OWASP CICD-SEC-2", f"{S}/access")

    hooks = api(f"repos/{full}/hooks?per_page=100", paginate=True)
    if hooks.ok:
        if hooks.data:
            hook_check(t, hooks.data, f"{S}/hooks")
    else:
        miss(hooks, "M", t, "Webhooks use HTTPS and a secret", "Forged or leaked events.", "OWASP CICD-SEC-7", f"{S}/hooks")

    # Workflows: read files on every watched branch, once per distinct blob
    wf = api(f"repos/{full}/actions/workflows?per_page=100")
    active = [x for x in (wf.data or {}).get("workflows", []) if x.get("state") == "active"] if wf.ok else []
    idle = days_since(repo["pushed_at"])
    if (repo.get("archived") or idle > 90) and not wf.ok:
        miss(wf, "L", t, "Unused repo has no active workflows", "Forgotten workflows can still run.",
                "Scorecard Maintained", f"https://github.com/{full}/actions")
    elif repo.get("archived") or idle > 90:
        add("FAIL" if active else "PASS", "L", t, "Unused repo has no active workflows",
            "Forgotten workflows still hold secrets and can be triggered.", "Scorecard Maintained · OWASP CICD-SEC-7",
            f"https://github.com/{full}/actions → each workflow → ⋯ → Disable workflow (or archive the repo)",
            f"archived={repo.get('archived')}, last push {idle} days ago, active workflows: {len(active)}")
    blobs = {}
    for b in sorted(set(existing) | {repo["default_branch"]}):
        ls = api(f"repos/{full}/contents/.github/workflows?ref={quote(b, safe='')}")
        if ls.ok and isinstance(ls.data, list):
            for f in ls.data:
                if f["name"].endswith((".yml", ".yaml")):
                    blobs.setdefault(f["sha"], (f["path"], b))
    parsed, texts, unread = [], [], []
    for sha, (path, b) in blobs.items():
        bl = api(f"repos/{full}/git/blobs/{sha}")
        if not bl.ok:
            unread.append(f"{path.split('/')[-1]}@{b}")
        else:
            text = base64.b64decode(bl.data["content"]).decode("utf-8", "replace")
            loc = f"{path.split('/')[-1]}@{b}"
            parsed.append((loc, parse_workflow(text)))
            texts.append((loc, text))
    cs = api(f"repos/{full}/code-scanning/default-setup")
    tools = sorted(n for n in obs_all if SAST.search(n))
    wf_tools = sorted({f"{loc}: {x.lower()}" for loc, txt in texts for line in txt.splitlines()
                       if not line.lstrip().startswith("#") for x in SAST.findall(line)})
    name = "Code scanning (SAST) is set up"
    why = "Finds injection and auth bugs before merge."
    ref = "Scorecard SAST · CIS SSC (code risks) · OWASP CICD-SEC-3"
    fix = ("Add a SAST job (for example Semgrep) that runs on pull_request and make it a required check; "
           "GitHub CodeQL on private repos needs GitHub's paid Code Security add-on")
    if cs.ok and cs.data.get("state") == "configured":
        add("PASS", "M", t, name, why, ref, fix, "CodeQL default setup configured")
    else:
        det = (f"GitHub code scanning: {cs.msg or (cs.data or {}).get('state', '')}; "
               f"seen on PRs: {', '.join(tools) or 'none'}; in workflow files: {', '.join(wf_tools) or 'none'}")
        if tools or wf_tools:
            add("PASS", "M", t, name, why, ref, fix, det)
        elif not wf.ok:
            add("UNKNOWN", "M", t, name, why, ref, fix, det + "; workflow list unreadable")
        else:
            add("FAIL", "M", t, name, why, ref, fix, det)
    cs_al = api(f"repos/{full}/code-scanning/alerts?state=open&per_page=100", paginate=True)
    # A 403 here just means GitHub code scanning is off, which the check above already covers.
    if cs_al.ok:
        lv = defaultdict(int)
        for x in cs_al.data:
            lv[(x.get("rule") or {}).get("security_severity_level") or (x.get("rule") or {}).get("severity", "?")] += 1
        bad = lv.get("critical", 0) + lv.get("high", 0)
        add("FAIL" if bad else "PASS", "H" if bad else "L", t, "No open critical or high code scanning alerts",
            "These are known bugs in your own code that an attacker can reach.", "Scorecard SAST · OWASP CICD-SEC-4",
            f"https://github.com/{full}/security/code-scanning → fix each critical/high",
            ", ".join(f"{k}={v}" for k, v in sorted(lv.items())) or "no open alerts")
    if unread:
        add("UNKNOWN", "M", t, "All workflow files were read", "Unread files weren't checked for the problems below.",
            "-", f"https://github.com/{full}/tree/HEAD/.github/workflows", "couldn't read: " + ", ".join(unread))
    if not parsed:
        return
    note = " (found by pattern in your workflow files; confirm each flagged line)"
    unp = sorted({f"{loc}:{n} {ref}" for loc, w in parsed for n, ref in w["uses"]})
    add("FAIL" if unp else "PASS", "M", t, "Workflow actions are pinned to a full commit SHA",
        "A tag or branch ref can be moved to malicious code without any change in your repo.",
        "Scorecard Pinned-Dependencies · CIS SSC 2.4.2, 3.1.7 · OWASP CICD-SEC-3",
        "Replace each `uses: owner/action@v4` with `owner/action@<40-char SHA> # v4`; "
        "`gh api repos/OWNER/ACTION/commits/v4 --jq .sha` gives the SHA",
        (f"{len(unp)} unpinned: " + "; ".join(unp[:25]) + (" …" if len(unp) > 25 else "") + note) if unp else "all pinned")
    kept = sorted({f"{loc}:{n}" for loc, w in parsed for n in w["checkouts"]})
    add("FAIL" if kept else "PASS", "M", t, "Checkout steps don't leave the token behind",
        "actions/checkout keeps the job's GITHUB_TOKEN on the runner, so a later step or an uploaded artifact can leak it.",
        "OWASP CICD-SEC-6",
        "Add `with:\\n  persist-credentials: false` to each `actions/checkout` step; leave it out only where a later step must push with git",
        (f"{len(kept)} keep the token: " + "; ".join(kept[:25]) + (" …" if len(kept) > 25 else "") + note) if kept else "none found" + note)
    dang = []
    for loc, w in parsed:
        for trig in sorted(w["triggers"]):
            dang.append(f"{loc}: {trig}" + (" + checks out PR/run head code" if w["pr_head_checkout"] else ""))
    bad = [d for d in dang if "checks out" in d]
    add("FAIL" if bad else "PASS", "H", t, "No pull_request_target / workflow_run running untrusted code",
        "These triggers run with secrets; checking out the PR's code there hands secrets to its author.",
        "Scorecard Dangerous-Workflow · OWASP CICD-SEC-4",
        "Use `pull_request` instead, or never check out the PR head in that workflow; keep its permissions read-only",
        "; ".join(dang) or "triggers not used")
    inj = sorted({f"{loc}:{n} ${{{{ {e} }}}}" for loc, w in parsed for n, e in w["inject"]})
    add("FAIL" if inj else "PASS", "H", t, "No script injection from github.event.* in run: steps",
        "PR titles, branch names and comments are attacker text; inside run: they become shell commands.",
        "Scorecard Dangerous-Workflow · OWASP CICD-SEC-4",
        "Pass the value through `env:` (e.g. `TITLE: ${{ github.event.pull_request.title }}`) and use \"$TITLE\" in the script",
        "; ".join(inj) + note if inj else "none found" + note)
    perm = []
    for loc, w in parsed:
        tp = w["top_perms"]
        if tp is None:
            perm.append(f"{loc}: no top-level permissions")
        elif isinstance(tp, str) and tp.strip() not in ("read-all", "{}"):
            perm.append(f"{loc}:{w['top_perm_line']} permissions: {tp}")
        elif isinstance(tp, dict):
            writes = [k for k, v in tp.items() if "write" in v and k != "id-token"]
            if writes:
                perm.append(f"{loc}:{w['top_perm_line']} top-level write: {', '.join(writes)}")
    sev = "L" if default_read else "M"
    add("FAIL" if perm else "PASS", sev, t, "Each workflow sets narrow top-level permissions",
        "Without it each job gets the repo default; set `permissions: contents: read` at the top and widen per job.",
        "Scorecard Token-Permissions · OWASP CICD-SEC-5",
        "Add `permissions:\\n  contents: read` at the top of each file; put write scopes only on the job that needs them",
        "; ".join(perm) + (" (repo default is read, so lower risk)" if default_read and perm else ""))
    sec = api(f"repos/{full}/actions/secrets?per_page=100")
    repo_secrets = [s["name"] for s in (sec.data or {}).get("secrets", [])] if sec.ok else None
    loose = sorted({f"{loc} job '{j}': {', '.join(sorted(v['secrets']))}"
                    for loc, w in parsed for j, v in w["jobs"].items() if v["secrets"] and not v["env"]})
    det = []
    if repo_secrets is not None:
        det.append(f"repo-level secrets: {', '.join(repo_secrets) or 'none'}")
    det.append(f"environments: {', '.join(env_names) or 'none'}")
    if loose:
        det.append("jobs using secrets with no environment: " + "; ".join(loose))
    add("FAIL" if (repo_secrets or loose) else "UNKNOWN" if repo_secrets is None else "PASS", "M", t,
        "Secrets live in protected environments",
        "Repo-level secrets reach every workflow on every branch; environment secrets only reach approved deploys.",
        "OWASP CICD-SEC-6 · CIS SSC 2.3",
        f"{S}/environments → environment → Add secret; then delete it at {S}/secrets/actions and add "
        "`environment: <name>` to the deploying job",
        " · ".join(det) + note)
    run = api(f"repos/{full}/actions/runners")
    sh = sorted({f"{loc}:{n}" for loc, w in parsed for n in w["self_hosted"]})
    cnt = run.data.get("total_count", 0) if run.ok else "?"
    add("FAIL" if sh or (run.ok and cnt) else "PASS" if run.ok else "UNKNOWN", "M", t, "No self-hosted runners",
        "Self-hosted runners keep state between jobs and sit on your network.",
        "OWASP CICD-SEC-7 · CIS SSC (build worker)",
        "Use GitHub-hosted runners, or ephemeral self-hosted runners in a runner group limited to private repos",
        f"registered: {cnt}; runs-on self-hosted: {', '.join(sh) or 'none'}")


# ---------------------------------------------------------------- output

SEV_NAME = {"H": "High", "M": "Medium", "L": "Low"}


def plan(org):
    """FAIL results grouped by check, most serious first; a shared fix gets a <repo> placeholder."""
    groups = defaultdict(list)
    for r in results:
        if r["status"] == "FAIL":
            groups[(r["sev"], r["finding"])].append(r)
    out = []
    for (sev, name), rs in sorted(groups.items(), key=lambda kv: (SEV_ORDER[kv[0][0]], kv[0][1])):
        where = sorted({x["target"] for x in rs})
        fix = rs[0]["fix"]
        if len(where) > 1:
            fix = re.sub(rf"{re.escape(WEB)}/{re.escape(org)}/[^/\s]+/", f"{WEB}/{org}/<repo>/", fix)
        out.append(dict(sev=sev, name=name, expected=rs[0]["name"], where=where, fix=fix, ref=rs[0]["ref"], why=rs[0]["why"]))
    return out


def compare(old):
    """What changed since an earlier --json run of the same account."""
    was = {r["id"]: r for r in old["checks"]}
    now = {r["id"]: r for r in results}
    new = [r for r in results if r["status"] == "FAIL" and was.get(r["id"], {}).get("status") != "FAIL"]
    fixed = [r for r in results if r["status"] == "PASS" and was.get(r["id"], {}).get("status") == "FAIL"]
    # A failure that turned UNKNOWN or disappeared isn't fixed: the token's access or the repo list changed.
    lost = [r for i, r in was.items() if r["status"] == "FAIL" and now.get(i, {}).get("status") not in ("FAIL", "PASS")]
    return dict(since=old["meta"]["when"], new=new, fixed=fixed, unconfirmed=lost)


def counts(rows):
    c = defaultdict(int)
    for r in rows:
        c[r["status"]] += 1
    return c


def score(c):
    judged = c["PASS"] + c["FAIL"]
    return round(100 * c["PASS"] / judged) if judged else 0


def by_target():
    rows = defaultdict(list)
    for r in results:
        rows[r["target"]].append(r)
    return rows


def print_summary(meta, steps, details, changes=None):
    tty = sys.stdout.isatty() and not os.environ.get("NO_COLOR")

    def col(text, code):
        return f"\033[{code}m{text}\033[0m" if tty else text
    tone = {"PASS": "32", "FAIL": "31", "UNKNOWN": "33", "H": "31", "M": "33", "L": "2"}
    c = counts(results)
    bar = round(score(c) / 5)
    print()
    print(col(f" GitHub security audit · {meta['owner']}", "1") + col(f"   {meta['when']} · read-only", "2"))
    print(col(f" token {meta['login']} · scopes: {meta['scopes']} · {meta['scope_note']}", "2"))
    print()
    print(f" {col('█' * bar, '32')}{col('░' * (20 - bar), '2')}  {score(c)}% of {c['PASS'] + c['FAIL']} readable checks passed   "
          f"{col('PASS', '32')} {c['PASS']}   {col('FAIL', '31')} {c['FAIL']}   {col('UNKNOWN', '33')} {c['UNKNOWN']}")
    if changes:
        print()
        print(col(f" Since {changes['since']}:", "1") + f" {col(str(len(changes['new'])) + ' new', '31')} · "
              f"{col(str(len(changes['fixed'])) + ' fixed', '32')} · {len(changes['unconfirmed'])} can't confirm")
        for key, mark, code in (("new", "+", "31"), ("fixed", "✓", "32"), ("unconfirmed", "?", "33")):
            for r in changes[key][:15]:
                print(f"   {col(mark, code)} {r['name'] if key == 'fixed' else r['finding']}" + col(f"  {r['target']}", "2"))
            if len(changes[key]) > 15:
                print(col(f"     … {len(changes[key]) - 15} more in the dashboard", "2"))
    print()
    print(col(f" {'Target':<34}{'Pass':>6}{'Fail':>6}{'Unknown':>9}{'High fails':>12}", "2"))
    for target, rows in by_target().items():
        tc = counts(rows)
        high = sum(1 for r in rows if r["status"] == "FAIL" and r["sev"] == "H")
        fail = col(f"{tc['FAIL']:>6}", "31") if tc["FAIL"] else f"{0:>6}"
        hi = col(f"{high:>12}", "31") if high else f"{0:>12}"
        print(f" {target:<34}{tc['PASS']:>6}{fail}{tc['UNKNOWN']:>9}{hi}")
    low = [s for s in steps if s["sev"] == "L"]
    for sev in ("H", "M"):
        items = [s for s in steps if s["sev"] == sev]
        if not items:
            continue
        print()
        print(col(f" {SEV_NAME[sev]} — {len(items)} to fix", "1;" + tone[sev]))
        for i, s in enumerate(items, 1):
            print(f" {i:>2}. {s['name']}")
            print(col(f"     {', '.join(w.split(' ', 1)[1] for w in s['where'])}", "2"))
            if sev == "H":
                print(f"     → {s['fix']}")
    if low:
        print()
        print(col(f" Low — {len(low)} more, in the dashboard", "1;2"))
    unk = defaultdict(list)
    for r in results:
        if r["status"] == "UNKNOWN":
            unk[r["detail"]].append(r)
    if unk:
        print()
        print(col(f" Couldn't read — {sum(len(v) for v in unk.values())}", "1;33"))
        for why, rs in unk.items():
            names = sorted({r["name"] for r in rs})
            print(f"  · {why}" + col(f"  ({len(rs)}: {', '.join(names[:3])}{' …' if len(names) > 3 else ''})", "2"))
    if details:
        for target, rows in by_target().items():
            print("\n" + col(f" {target}", "1"))
            for r in rows:
                status = col(f"{r['status']:<8}", tone[r["status"]])
                print(f"  {status}{r['sev']}  {r['finding']}")
                if r["detail"]:
                    print(col(f"            seen: {r['detail']}", "2"))
                if r["status"] != "PASS":
                    print(col(f"            fix:  {r['fix']}", "2"))


def linkify(text):
    # A URL with a <repo> placeholder isn't a real page, so it stays plain text.
    return re.sub(r"https://[^\s)]+", lambda m: m.group(0) if "&lt;" in m.group(0)
                  else f'<a href="{m.group(0)}" rel="noreferrer">{m.group(0)}</a>', html.escape(text))


CSS = """
:root{--bg:#f6f8fa;--card:#fff;--fg:#1f2328;--muted:#59636e;--line:#d1d9e0;--pass:#1a7f37;--fail:#cf222e;
--unk:#9a6700;--passbg:#dafbe1;--failbg:#ffebe9;--unkbg:#fff8c5;--accent:#0969da}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--card:#151b23;--fg:#e6edf3;--muted:#9198a1;--line:#3d444d;
--pass:#3fb950;--fail:#f85149;--unk:#d29922;--passbg:#12261e;--failbg:#2d1214;--unkbg:#272115;--accent:#4493f8}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif}
main{max-width:1040px;margin:0 auto;padding:32px 20px 64px}
h1{font-size:22px;margin:0}h2{font-size:16px;margin:36px 0 12px}.muted{color:var(--muted)}
header p{margin:4px 0 0}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-top:24px}
.tile{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px}
.tile b{display:block;font-size:28px;line-height:1.2;font-variant-numeric:tabular-nums}
.tile.pass b{color:var(--pass)}.tile.fail b{color:var(--fail)}.tile.unk b{color:var(--unk)}
.meter{height:8px;border-radius:4px;background:var(--line);overflow:hidden;margin-top:10px;display:flex}
.meter i{display:block;height:100%}.p{background:var(--pass)}.f{background:var(--fail)}.u{background:var(--unk)}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:10px 14px;border-top:1px solid var(--line)}
th{border-top:0;color:var(--muted);font-weight:500;font-size:12px}td.n{font-variant-numeric:tabular-nums;text-align:right}
td .meter{margin:0;min-width:160px}
.step{padding:14px 16px;border-top:1px solid var(--line)}.step:first-child{border-top:0}
.step h3{font-size:14px;margin:0 0 4px}.step p{margin:4px 0}
.pill{display:inline-block;font-size:12px;font-weight:600;border-radius:999px;padding:1px 8px;margin-right:6px}
.PASS{color:var(--pass);background:var(--passbg)}.FAIL,.H{color:var(--fail);background:var(--failbg)}
.UNKNOWN,.M{color:var(--unk);background:var(--unkbg)}.L{color:var(--muted);background:var(--bg)}
.chip{display:inline-block;border:1px solid var(--line);border-radius:6px;padding:0 6px;margin:2px 4px 2px 0;font-size:12px}
.fix{border-left:3px solid var(--accent);padding-left:10px}a{color:var(--accent);overflow-wrap:anywhere}
.ref{font-size:12px}
.filters{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:12px}
button{font:inherit;color:var(--fg);background:var(--card);border:1px solid var(--line);border-radius:6px;padding:4px 12px;cursor:pointer}
button[aria-pressed=true]{background:var(--fg);color:var(--bg);border-color:var(--fg)}
input{font:inherit;color:var(--fg);background:var(--card);border:1px solid var(--line);border-radius:6px;padding:4px 10px;flex:1;min-width:200px}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
details{border-top:1px solid var(--line);padding:10px 16px}details:first-child{border-top:0}
summary{cursor:pointer;list-style-position:outside}summary .t{color:var(--muted);font-size:12px;margin-left:6px}
details dl{display:grid;grid-template-columns:80px 1fr;gap:4px 12px;margin:10px 0 2px}dt{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere}
footer{margin-top:40px;font-size:12px}
.sev{font-size:14px;margin:20px 0 8px;cursor:pointer}
nav{display:flex;gap:16px;flex-wrap:wrap;margin-top:12px;font-size:13px}td.sub{padding-left:30px;color:var(--muted)}
select{font:inherit;color:var(--fg);background:var(--card);border:1px solid var(--line);border-radius:6px;padding:4px 8px}details.group{border:0;padding:0}details.group>summary{margin-top:20px}
"""

JS = """
const rows=[...document.querySelectorAll('#checks details')];let status='ALL';
const q=document.getElementById('q'),sev=document.getElementById('sev'),tg=document.getElementById('tg');
function apply(){const s=q.value.toLowerCase();let n=0;for(const r of rows){
const ok=(status==='ALL'||r.dataset.status===status)&&(!sev.value||r.dataset.sev===sev.value)
&&(!tg.value||r.dataset.target===tg.value)&&r.textContent.toLowerCase().includes(s);r.hidden=!ok;if(ok)n++}
document.getElementById('shown').textContent=n+' shown'}
for(const b of document.querySelectorAll('[data-filter]'))b.addEventListener('click',()=>{status=b.dataset.filter;
for(const o of document.querySelectorAll('[data-filter]'))o.setAttribute('aria-pressed',o===b);apply()});
for(const el of [q,sev,tg])el.addEventListener('input',apply);apply();
"""

OWASP = {1: "Insufficient flow control", 2: "Inadequate identity and access management", 3: "Dependency chain abuse",
         4: "Poisoned pipeline execution", 5: "Insufficient pipeline-based access controls",
         6: "Insufficient credential hygiene", 7: "Insecure system configuration",
         8: "Ungoverned use of third-party services", 9: "Improper artifact integrity validation",
         10: "Insufficient logging and visibility"}


def benchmark_rows():
    """(label, counts, indented) per benchmark, and per OWASP CI/CD risk, from each check's references."""
    rows = []
    for label, key in (("CIS Software Supply Chain Guide", "CIS SSC"), ("OpenSSF Scorecard", "Scorecard"),
                       ("OWASP Top 10 CI/CD Security Risks", "CICD-SEC")):
        rows.append((label, counts(r for r in results if key in r["ref"]), False))
        if key == "CICD-SEC":
            for n, title in OWASP.items():
                hit = [r for r in results if n in {int(x) for x in re.findall(r"CICD-SEC-(\d+)", r["ref"])}]
                rows.append((f"CICD-SEC-{n} {title}", counts(hit), True))
    return rows


def meter(c):
    total = sum(c.values()) or 1
    return ('<div class="meter" role="img" aria-label="{} pass, {} fail, {} unknown">'.format(c["PASS"], c["FAIL"], c["UNKNOWN"])
            + "".join(f'<i class="{k}" style="width:{100 * c[s] / total:.1f}%"></i>'
                      for k, s in (("p", "PASS"), ("f", "FAIL"), ("u", "UNKNOWN")))
            + "</div>")


def write_html(path, meta, steps, changes=None):
    e = html.escape
    c = counts(results)
    fails = defaultdict(int)
    for r in results:
        if r["status"] == "FAIL":
            fails[r["sev"]] += 1
    nonce = secrets.token_urlsafe(16)
    out = [f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{nonce}'">
<title>GitHub security audit · {e(meta['owner'])}</title><style>{CSS}</style></head><body><main>
<header><h1>GitHub security audit · {e(meta['owner'])}</h1>
<p class="muted">{e(meta['when'])} · read-only · token {e(meta['login'])} ({e(meta['scopes'])}) · {e(meta['scope_note'])}</p>
<nav aria-label="Sections"><a href="#fix">Fix first</a><a href="#targets">By repo</a><a href="#bench">Benchmarks</a>
<a href="#all">All checks</a></nav></header>
<div class="tiles">
<div class="tile"><span class="muted">Score</span><b>{score(c)}%</b><span class="muted">of {c['PASS'] + c['FAIL']} readable checks passed</span>{meter(c)}</div>
<div class="tile pass"><span class="muted">Passed</span><b>{c['PASS']}</b></div>
<div class="tile fail"><span class="muted">Failed checks</span><b>{c['FAIL']}</b><span class="muted">High {fails['H']} · Medium {fails['M']} · Low {fails['L']}</span></div>
<div class="tile unk"><span class="muted">Couldn't read</span><b>{c['UNKNOWN']}</b><span class="muted">needs more access</span></div>
</div>"""]
    if changes:
        out.append(f'<h2 id="changes">Since {e(changes["since"])}</h2><div class="card">')
        for key, label, cls in (("new", "New problems", "FAIL"), ("fixed", "Fixed", "PASS"),
                                ("unconfirmed", "Failed last time, can't confirm now", "UNKNOWN")):
            out.append(f'<div class="step"><h3><span class="pill {cls}">{len(changes[key])}</span>{label}</h3>' + "".join(
                f'<p>{e(r["name"] if key == "fixed" else r["finding"])} <span class="muted">· {e(r["target"])}</span></p>'
                for r in changes[key]) + "</div>")
        out.append("</div>")
    out.append('<h2 id="fix">Fix first</h2>')
    for sev in ("H", "M", "L"):
        items = [s for s in steps if s["sev"] == sev]
        if not items:
            continue
        label = f'{SEV_NAME[sev]} priority · {len(items)} fixes'
        out.append(f'<h3 class="sev">{label}</h3><div class="card">' if sev == "H"
                   else f'<details class="group"><summary class="sev">{label}</summary><div class="card">')
        for s in items:
            out.append(f"""<div class="step"><h3><span class="pill {s['sev']}">{SEV_NAME[s['sev']]}</span>{e(s['name'])}</h3>
<p class="muted">{e(s['why'])} Expected: {e(s['expected'])}.</p>
<p>{''.join(f'<span class="chip">{e(w)}</span>' for w in s['where'])}</p>
<p class="fix">{linkify(s['fix'])}</p><p class="ref muted">{e(s['ref'])}</p></div>""")
        out.append("</div>" if sev == "H" else "</div></details>")
    if not steps:
        out.append('<div class="card"><div class="step">Nothing failed.</div></div>')
    out.append('<h2 id="targets">By repo</h2><div class="card"><table><thead><tr><th>Target</th><th>Result</th>'
               '<th class="n">Pass</th><th class="n">Fail</th><th class="n">Unknown</th></tr></thead><tbody>')
    for target, rows in by_target().items():
        tc = counts(rows)
        out.append(f'<tr><td>{e(target)}</td><td>{meter(tc)}</td><td class="n">{tc["PASS"]}</td>'
                   f'<td class="n">{tc["FAIL"]}</td><td class="n">{tc["UNKNOWN"]}</td></tr>')
    out.append('</tbody></table></div><h2 id="bench">Benchmarks</h2><div class="card"><table><thead><tr><th>Benchmark</th>'
               '<th>Result</th><th class="n">Pass</th><th class="n">Fail</th><th class="n">Unknown</th></tr></thead><tbody>')
    for label, bc, sub in benchmark_rows():
        cells = (f'<td>{meter(bc)}</td><td class="n">{bc["PASS"]}</td><td class="n">{bc["FAIL"]}</td><td class="n">{bc["UNKNOWN"]}</td>'
                 if sum(bc.values()) else '<td class="muted" colspan="4">not covered by these checks</td>')
        out.append(f'<tr><td class="{"sub" if sub else ""}">{e(label)}</td>{cells}</tr>')
    targets = "".join(f'<option>{e(t)}</option>' for t in by_target())
    out.append(f"""</tbody></table></div><h2 id="all">All checks</h2>
<div class="filters" role="group" aria-label="Filter checks">""")
    out.append("""
<button data-filter="ALL" aria-pressed="true">All</button><button data-filter="FAIL" aria-pressed="false">Fail</button>
<button data-filter="UNKNOWN" aria-pressed="false">Unknown</button><button data-filter="PASS" aria-pressed="false">Pass</button>
<label class="muted" for="sev">Severity</label><select id="sev"><option value="">All</option>
<option value="H">High</option><option value="M">Medium</option><option value="L">Low</option></select>""")
    out.append(f"""<label class="muted" for="tg">Where</label><select id="tg"><option value="">All</option>{targets}</select>
<label class="muted" for="q">Search</label><input id="q" type="search" placeholder="check, finding or benchmark">
<span id="shown" class="muted" aria-live="polite"></span></div><div class="card" id="checks">""")
    order = sorted(results, key=lambda r: ({"FAIL": 0, "UNKNOWN": 1, "PASS": 2}[r["status"]], SEV_ORDER[r["sev"]]))
    for r in order:
        fix = f'<dt>Fix</dt><dd>{linkify(r["fix"])}</dd>' if r["status"] != "PASS" else ""
        seen = f'<dt>Seen</dt><dd>{e(r["detail"])}</dd>' if r["detail"] else ""
        expected = f'<dt>Expected</dt><dd>{e(r["name"])}</dd>' if r["finding"] != r["name"] else ""
        out.append(f"""<details data-status="{r['status']}" data-sev="{r['sev']}" data-target="{e(r['target'])}"><summary><span class="pill {r['status']}">{r['status']}</span>
<span class="pill {r['sev']}">{SEV_NAME[r['sev']]}</span>{e(r['finding'])}<span class="t">{e(r['target'])}</span></summary>
<dl>{expected}<dt>Why</dt><dd>{e(r['why'])}</dd>{seen}{fix}<dt>Ref</dt><dd>{e(r['ref'])}</dd></dl></details>""")
    out.append(f"""</div><footer class="muted">Every request was a GET; nothing was changed. Your workflow files were checked by pattern,
so confirm each flagged line before changing it. This file lists your account's people and settings: keep it private.</footer>
</main><script nonce="{nonce}">{JS}</script></body></html>""")
    private_write(path, "\n".join(out))


def private_write(path, text):
    # 0600: reports name members, secrets and settings.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    if hasattr(os, "fchmod"):  # missing on Windows before Python 3.13
        os.fchmod(fd, 0o600)  # os.open's mode only applies to new files
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)


def progress(text):
    if sys.stderr.isatty():
        sys.stderr.write(f"\r\033[K  {text}")
        sys.stderr.flush()


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("owner", help="an organization, or a personal account (yours shows private repos too)")
    ap.add_argument("--repo", action="append", help="only this repo (repeatable)")
    ap.add_argument("--branches", default="dev,develop,staging,main",
                    help="branches to check rules on, besides each repo's default branch")
    ap.add_argument("--html", help="dashboard path (default: github-security-audit-<owner>-<date>.html)")
    ap.add_argument("--json", help="also write every result as JSON to this path, for jq or diffing runs")
    ap.add_argument("--compare", metavar="OLD_JSON", help="show what's new, fixed or unconfirmed since that --json run")
    ap.add_argument("--forks", action="store_true", help="also check forks on a personal account (orgs always include them)")
    ap.add_argument("--details", action="store_true", help="also print every check in the terminal")
    ap.add_argument("--authorized", action="store_true",
                    help="confirm you have written permission to audit an account or org you don't own or belong to")
    a = ap.parse_args()
    if not shutil.which("gh"):
        sys.exit("This needs the GitHub CLI: install it from https://cli.github.com, then run `gh auth login`.")
    me = api("user")
    if not me.ok:
        sys.exit("gh isn't signed in: run `gh auth login` first.")
    who = api(f"users/{a.owner}")
    if not who.ok:
        sys.exit(f"No GitHub organization or user named {a.owner}.")
    is_org = who.data.get("type") == "Organization"
    a.owner = who.data["login"]  # GitHub's spelling, so the case the user typed doesn't matter
    mine = me.data["login"].lower() == a.owner.lower() or (
        is_org and (api(f"user/memberships/orgs/{a.owner}").data or {}).get("state") == "active")
    if not mine and not a.authorized:
        sys.exit(f"You don't own or belong to {a.owner}. Only audit accounts and organizations you own, or that have "
                 "given you written permission to assess them. If you have that permission, rerun with --authorized.")
    old = None
    if a.compare:
        try:
            with open(a.compare, encoding="utf-8") as f:
                old = json.load(f, object_hook=lambda d: {k: clean(v) if isinstance(v, str) else v for k, v in d.items()})
            old_owner = old["meta"]["owner"]
            # Checked now, so a bad file fails before the audit runs rather than after.
            if not old["meta"]["when"] or any(not {"id", "status", "name", "finding", "target"} <= set(r)
                                              for r in old["checks"]):
                raise ValueError("checks are missing fields")
        except (OSError, ValueError, KeyError, TypeError) as exc:
            sys.exit(f"--compare needs a file this script wrote with --json ({type(exc).__name__}: {exc}).")
        if old_owner.lower() != a.owner.lower():
            sys.exit(f"{a.compare} is a report for {old_owner}, not {a.owner}.")
    head = subprocess.run(["gh", "api", "--method", "GET", "-i", "user"], capture_output=True, text=True).stdout
    scopes = re.search(r"(?im)^x-oauth-scopes:\s*(.*)$", head)
    now = datetime.now(timezone.utc)
    if is_org:
        note, list_path = "organization", f"orgs/{a.owner}/repos?type=all&per_page=100"
    elif me.data["login"].lower() == a.owner.lower():
        note, list_path = "your personal account", "user/repos?affiliation=owner&per_page=100"
    else:
        note, list_path = "someone else's account: public repos only", f"users/{a.owner}/repos?per_page=100"
    meta = dict(owner=a.owner, login=me.data["login"], when=f"{now:%Y-%m-%d %H:%M} UTC", scope_note=note,
                scopes=(scopes.group(1).strip() if scopes else "") or "fine-grained token")
    progress(f"account {a.owner}")
    if is_org:
        owners = org_checks(a.owner)
    else:
        user_checks(a.owner, me.data)
        owners = {a.owner}
    repos = api(list_path, paginate=True)
    if not repos.ok:
        sys.exit(f"Cannot list repos: {repos.msg}")
    # Personal forks are mostly copies of other people's projects; an org's forks can be real, deployed code.
    todo = [r for r in sorted(repos.data, key=lambda x: x["name"].lower())
            if (is_org or a.forks or not r.get("fork")) and (not a.repo or r["name"] in a.repo) and not is_empty(r)]
    done = 0

    def one(r):
        nonlocal done
        try:
            repo_checks(a.owner, r, a.branches.split(","), owners, is_org)
        except Exception as exc:  # one odd repo shouldn't lose the whole report
            add("UNKNOWN", "M", f"repo {r['name']}", "All checks for this repo finished", "Some checks didn't run.",
                "-", "The error is shown under Seen; please report it if it repeats", f"stopped early: {type(exc).__name__}: {exc}")
        done += 1
        progress(f"repos checked: {done}/{len(todo)}")
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(one, todo))
    progress("")
    order = {f"repo {r['name']}": i for i, r in enumerate(todo, 1)}
    results.sort(key=lambda r: order.get(r["target"], 0))
    steps = plan(a.owner)
    # Local date, so the file name matches the day the user ran it.
    path = a.html or f"github-security-audit-{a.owner}-{now.astimezone():%Y-%m-%d}.html"
    changes = compare(old) if old else None
    write_html(path, meta, steps, changes)
    if a.json:
        out = dict(meta=meta, summary=counts(results), plan=steps, checks=results)
        if changes:
            out["changes"] = changes
        private_write(a.json, json.dumps(out, indent=2))
    print_summary(meta, steps, a.details, changes)
    if not todo:
        print("\n No repos to check" + (" (empty repos and personal forks are skipped)." if repos.data else "."))
    print(f"\n Dashboard: {os.path.abspath(path)}" + (f"\n JSON:      {os.path.abspath(a.json)}" if a.json else "")
          + "\n Nothing was changed.\n")

if __name__ == "__main__":
    main()
