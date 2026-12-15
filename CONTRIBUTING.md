# Contributing

Thanks for helping people see and close the gaps in their GitHub setup. Bug reports, new checks, clearer wording and fixes are all welcome.

## Ground rules

- **Read-only, always.** Every request must be a GET. A change that writes to GitHub won't be merged.
- **Never guess.** If a setting can't be read, the check reports `UNKNOWN` and names the access it needs. It must never print `PASS` or `FAIL` without evidence.
- **No secrets in output.** Print names and counts, never secret values or tokens.
- **No dependencies.** Keep it to the Python standard library and the GitHub CLI, so anyone can run it without installing anything.
- **Plain words.** Each check needs a goal title (shown when it passes), a problem title (shown when it fails), one line on why it matters, a fix someone can follow, and its benchmark reference.
- **Authorized testing only.** Test your changes on accounts and organizations you own or have written permission to assess. Don't paste real reports, org names, member names or tokens into issues or pull requests; redact them.

## Adding or changing a check

1. Open an issue first for anything bigger than a small fix, so we can agree on what it should check.
2. Add the check where similar ones live (organization, repository or workflow file), and add its problem wording to `PROBLEM`.
3. Run the tests (`python3 -m unittest discover -s tests`; no network needed). For a new check, add tests in `tests/test_checks.py`: the well-set-up fake account must still pass everything, the gap must fail, and a hidden setting must give `UNKNOWN`. Then run the script against an account you own and confirm the result matches what you see in GitHub's settings.
4. In the pull request, say what you tested it against (for example, "personal account as owner") and paste the relevant output with names removed.

`main` is protected: every change, the maintainer's too, goes through a pull request that must pass `tests`. For pull requests from outside contributors, the tests start once a maintainer approves the run.

## Reporting a bug

Open an issue with your Python version, `gh --version`, the command you ran, and what you expected. Remove any names, emails, tokens and report contents first.

## Code of conduct

Be respectful and patient, and assume good faith. No harassment, insults or personal attacks, and no sharing of anyone's private information. We follow the [Contributor Covenant 2.1](https://www.contributor-covenant.org/version/2/1/code_of_conduct/). Maintainers may remove comments, code or contributors that break it. To report a problem privately, use the repository's **Security** tab → **Report a vulnerability**, start the title with "Conduct:", and a maintainer will follow up. For abuse, you can also use GitHub's **Report content** option.

Don't use this project, its issues or its discussions to plan or share attacks on anyone else's accounts or organizations.
