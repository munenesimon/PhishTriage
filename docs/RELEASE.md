# Release checklist

A release is a tagged commit on `main` that passed every step below. Keep the steps in order; each one is quick.

## 1. Code and tests
- [ ] `main` is clean (`git status` shows nothing) and the CI run for the commit is green on Linux and Windows
      (tests, isolation self-check, dependency audit).
- [ ] On your own Windows PC, in the project's venv:
      `python -m tools.sandbox_check` prints **PASS**, and `python -m pytest -q` passes.
- [ ] Start the app (`streamlit run app.py`), analyse one synthetic sample (`tests/` or the corpus), open each tab,
      export the PDF, switch dark mode on and off.

## 2. Detection and scoring changes
Only if `config/scoring_rules.json` or an analyser changed since the last release:
- [ ] The rules `version` was bumped (e.g. `1.6.0-rc14` to `1.6.0`).
- [ ] A round in `docs/CALIBRATION.md` records what changed, why, and the before/after measurements:
      legitimate sets (false alarms) **and** phishing sets (misses) with `tools/batch_eval.py`; lookup weighting with
      `tools/enrich_eval.py --save` and `tools/ti_compare.py`.
- [ ] The corpus baseline was regenerated deliberately (`python -m tools.build_corpus`), not just to make a test pass.

## 3. Hygiene
- [ ] `tests/test_repo_hygiene.py` passes in a git checkout: no evaluation samples, user data, databases, GeoIP files,
      secrets or real mail are tracked; the app still listens only on `127.0.0.1`.
- [ ] No new network call was added without an opt-in switch, a disclosure of what is sent, and a test.
- [ ] Commits are authored by the maintainer (no tool or assistant identities).

## 4. Version, notes and tag
- [ ] `APP_VERSION` in `config/settings.py` is the release number (drop `-devN`).
- [ ] README screenshots are current if the interface changed (`docs/images/`, made from synthetic mail only).
- [ ] Release notes: the user-visible changes, any change to what leaves the computer, and the calibration rounds
      since the last release. Link `SECURITY.md` if security behaviour changed.
- [ ] Tag: `git tag -a vX.Y.Z -m "PhishTriage X.Y.Z"` then `git push origin vX.Y.Z`, and create the GitHub release
      from the tag.

## Version numbers
`MAJOR.MINOR.PATCH`. The rules file has its own version (`config/scoring_rules.json`), recorded in every report, so a
score can always be traced to the rules that produced it. `-rcN` marks rules still being calibrated; `-devN` an
unreleased app build.

## Repository settings (in place)
* Private vulnerability reporting is on, so the **Report a vulnerability** button that SECURITY.md describes exists.
* `main` is protected: the four CI checks are required, force pushes and deletion are blocked. The maintainer can
  bypass the rule for a direct push; anyone else goes through a pull request with green CI. Rewriting published
  history would mean switching the rule off first.

## Not yet in place
* Exact dependency pinning (a lock file with hashes) for byte-for-byte reproducible installs; requirements currently
  give tested version ranges.
* Signed tags and release artefacts.
* Licence: the PhishTriage Evaluation Licence (LICENSE). Each release keeps LICENSE and the README licence section
  unchanged unless the licence version changes. Third-party licences are listed before each release (see the
  dependency lock file item).
