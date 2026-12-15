# GitHub Security Audit

Most GitHub break-ins don't need an exploit. They use settings nobody looked at: a branch anyone can push to, a token with too much access, an admin who left a year ago, a workflow that runs a stranger's code.

This script reads your GitHub settings and tells you, in plain words, what's exposed and how to fix it, so you can close those gaps before an attacker finds them. It works on a personal account or an organization. It only reads; it never changes anything.

> **Use it only on accounts and organizations you own, or that have given you written permission to assess them.** See [Authorized use](#authorized-use).

## Quick start

```bash
gh auth login
git clone https://github.com/Akacybersec/github-security-audit.git
cd github-security-audit
python3 github-security-audit.py your-username-or-org   # replace with yours
```

It prints a summary, then the path of the dashboard it saved in the current folder (`github-security-audit-<name>-<date>.html`). Open that file in a browser; on macOS, `open <that path>`.

You need Python 3.9 or newer and the [GitHub CLI](https://cli.github.com) 2.48 or newer. Nothing else is installed. It's tested on macOS, and the tests also run on Linux; Windows is untested.

## What access you need

The script can only see what your login can see. Anything it can't read is marked `UNKNOWN`, with the access it needs. It never guesses.

| You're checking | Sign in as | You'll see |
|---|---|---|
| Your own account | Yourself, with the `repo` scope (the `gh` default) | All your repos, private ones included |
| An organization | An org owner, with `repo` and `read:org` | The whole org. Add `admin:org` and `admin:org_hook` to also read the org's Actions policy, runners, org secrets and webhooks. |
| An account or org you don't own or belong to | Any login, plus `--authorized`, and only with their written permission | Their public repos only, mostly `UNKNOWN` |

`admin:org` can change settings as well as read them. Add it for a run, then remove it:

```bash
gh auth refresh -s admin:org,admin:org_hook
python3 github-security-audit.py my-org
gh auth refresh -r admin:org,admin:org_hook
```

For **GitHub Enterprise Server**, set `GH_HOST=your.github.host` first. That hasn't been tested yet. On **Enterprise Cloud**, organizations work as above; enterprise-wide policies aren't checked.

## What you get

- **Terminal:** a score, a row per repo, and the fixes in priority order.
- **Dashboard:** one HTML file. It shows what to fix first, results per repo, results per benchmark, and every check with filters. It works offline.
- **JSON** (`--json audit.json`): every result, for scripts and `jq`.
- **What changed** (`--compare audit.json`): new problems, fixed ones, and earlier failures it can't confirm now, in the terminal and the dashboard.

Each failed check says why it matters, where it fails, how to fix it (a link or a click path), and which benchmark it comes from: the CIS Software Supply Chain Security Guide, OpenSSF Scorecard, or OWASP Top 10 CI/CD Security Risks.

## What it checks

- **People and access:** 2FA, how many owners, base permissions, outside collaborators, who has admin on each repo, GitHub Apps with write access to every repo, deploy keys.
- **Branches:** protection or rulesets, required reviews, force-push and deletion, who can bypass, required checks, and whether each required check is really produced by a job. A check nothing produces blocks every PR, which pushes people to bypass the rules.
- **Pushes:** direct pushes and force-pushes to protected branches in the last 90 days.
- **Alerts:** secret scanning, Dependabot and code scanning, whether each is on, and open critical or high alerts.
- **Actions:** which actions may run, pinning, default token permissions, self-hosted runners, secrets kept outside protected environments, deploy environments without reviewers, artifact retention, spend limits.
- **Workflow files:** unpinned actions, checkout steps that leave the token on the runner, `pull_request_target` and `workflow_run` running untrusted code, script injection through PR titles or branch names, broad `permissions:`.

## Run it every day

Save the first run, then compare each new run with the last one:

```bash
python3 github-security-audit.py my-org --json last.json
python3 github-security-audit.py my-org --compare last.json --json last.json
```

The second command shows what's new, what's fixed, and which earlier failures it couldn't check this time (for example, because the token lost access), then saves this run for tomorrow. Compare runs made with the same options and the same access. A scheduled run (cron, launchd, a CI job) has no one to log in, so give `gh` a token through the `GH_TOKEN` environment variable.

## Options

| Option | Does |
|---|---|
| `--repo NAME` | Check only this repo. Repeat for more. |
| `--branches dev,main` | Branches to check besides each repo's default (default: `dev,develop,staging,main`) |
| `--forks` | Include forks on a personal account. They're skipped by default, since they're usually copies of other people's projects. Org forks are always checked. Empty repos are always skipped. |
| `--html PATH`, `--json PATH` | Where to save the dashboard and the JSON |
| `--compare OLD.json` | Show what changed since that earlier `--json` run of the same account |
| `--details` | Print every check in the terminal, not just the summary |
| `--authorized` | Confirm you have written permission to audit an account or org you don't own or belong to. Without it, the script stops. |

## Good to know

- Workflow files are read line by line, not fully parsed, so confirm each flagged line before you change it. For a deeper workflow review, use [zizmor](https://github.com/zizmorcore/zizmor).
- Secret scanning and GitHub code scanning on private repos are paid add-ons. The fix tells you when that's the case. Dependabot is free.
- Some things GitHub's API doesn't expose, such as the personal access token policy and, outside Enterprise, the audit log. Check those in your settings.
- Control characters in GitHub text, such as a check name, are shown as `\x1b`-style text, so a repo can't rewrite what your terminal shows.
- Reports list your people, secret names and settings. They're saved readable only by you; don't share or commit them.

## Authorized use

Run this tool only against:

- your own GitHub account,
- an organization you belong to and are allowed to review, or
- an account or organization whose owner has given you **written permission** to assess it (for example, a signed engagement or a written request from an owner).

The script only reads what your own login can already read through GitHub's API. Even so, reviewing someone else's setup without permission may break their trust, GitHub's [Terms of Service](https://docs.github.com/en/site-policy/github-terms/github-terms-of-service) and [Acceptable Use Policies](https://docs.github.com/en/site-policy/acceptable-use-policies/github-acceptable-use-policies), or the law where you live. You are responsible for having that permission and for how you use the results. Keep the reports private and share them only with people the owner has approved.

## Disclaimer

This tool is provided "as is", without warranty of any kind, under the [MIT licence](LICENSE). The authors and contributors aren't liable for any damage, loss or claim arising from its use.

- It is not legal, compliance or audit advice. A clean report doesn't mean an account is secure, and it doesn't prove compliance with any standard.
- Results can be incomplete or wrong. GitHub changes its settings and API, some settings can't be read, and workflow files are checked by pattern. Confirm each finding before you act on it.
- Check every fix before you apply it. Some fixes, such as tighter branch rules, can block your team's normal work.
- GitHub, CIS, OpenSSF and OWASP are named only to show which checks map to which public guidance. This project isn't affiliated with, endorsed by or sponsored by any of them, and their names and marks belong to their owners.

## Contributing and security

Ideas, bug reports and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). If you find a security flaw in the tool itself, report it privately as described in [SECURITY.md](SECURITY.md), not in a public issue.

**Status:** early release. Every check is tested against a fake GitHub: a well-set-up account passes, each gap fails, and a setting the token can't read gives `UNKNOWN`. Tested on 2026-11-26 against a real organization as its owner, a public organization as an outsider, and a personal account both as its owner and as an outsider. Rerun on 2026-12-15 from a fresh clone against a personal account and this repo. GitHub Enterprise Server is untested.

MIT licensed: free to use, change and share.
