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
- [ ] Release notes in `docs/release-notes/X.Y.Z.md` (used as the GitHub release text; without it GitHub writes a
      list of changes).
- [ ] From a git clone of the repository on your own computer, with signing set up (below):
      `git tag -s vX.Y.Z -m "PhishTriage X.Y.Z"`, then `git push origin vX.Y.Z`. The Release workflow publishes the
      release by itself, only if the tag is signed by a key in `.github/allowed_signers`, matches `APP_VERSION`, is on
      `main`, and CI passed on that commit. It attaches a source `.zip` and `.tar.gz`, a CycloneDX software bill of
      materials of the locked dependencies, and `SHA256SUMS.txt`.
- [ ] Check: `git verify-tag vX.Y.Z` on your computer, and the release page lists the four files.

## Signing set-up (once per computer)
1. Create a signing key (Windows PowerShell or Linux): `ssh-keygen -t ed25519 -C "PhishTriage release signing"`
   and give it a passphrase. The private key never leaves this computer.
2. Tell Git to sign with it: `git config --global gpg.format ssh`,
   `git config --global user.signingkey "<path to the .pub file>"`, `git config --global tag.gpgSign true`.
3. On GitHub: Settings, SSH and GPG keys, New SSH key, key type **Signing key**, paste the `.pub` file. Tags then
   show as Verified on GitHub.
4. Add the same public key to `.github/allowed_signers` as
   `329637777+munenesimon@users.noreply.github.com namespaces="git" <contents of the .pub file>`, so the Release
   workflow (and anyone with a clone) can verify tags: `git config gpg.ssh.allowedSignersFile .github/allowed_signers`.

A lost or exposed key: remove it from GitHub and from `.github/allowed_signers`, create a new one, and say in the next
release notes which releases the old key signed.

## Version numbers
`MAJOR.MINOR.PATCH`. The rules file has its own version (`config/scoring_rules.json`), recorded in every report, so a
score can always be traced to the rules that produced it. `-rcN` marks rules still being calibrated; `-devN` an
unreleased app build.

## Dependencies (in place)
* `requirements*.txt` list what PhishTriage needs, as version ranges. `requirements.lock` (core and optional) and
  `requirements-dev.lock` (plus test tools) pin every package, including indirect ones, to one version with SHA-256
  hashes, for Python 3.11 and newer on Windows and Linux. Setup and CI install from the lock with `--require-hashes`.
* To update: `uv pip compile requirements.txt requirements-optional.txt --universal --python-version 3.11
  --generate-hashes --no-header -o requirements.lock`, and the same with `requirements-dev.txt` to
  `requirements-dev.lock`. Then install from the lock in a clean venv, run the tests, and regenerate
  `THIRD_PARTY_LICENSES.md` with `python -m tools.third_party_licences`. `tests/test_repo_hygiene.py` fails if a
  listed requirement is missing from a lock or a pin has no hash.
* Before each release: review `THIRD_PARTY_LICENSES.md` for new licences, and check `SECURITY.md` "Accepted
  advisories" (remove an entry once a fixed version is locked).

## Repository settings (in place)
* Private vulnerability reporting is on, so the **Report a vulnerability** button that SECURITY.md describes exists.
* `main` is protected: the four CI checks are required, force pushes and deletion are blocked. The maintainer can
  bypass the rule for a direct push; anyone else goes through a pull request with green CI. Rewriting published
  history would mean switching the rule off first.

## Licence (in place)
* The PhishTriage Evaluation Licence (`LICENSE`). Each release keeps `LICENSE` and the README licence section unchanged
  unless the licence version changes. Third-party licences: `THIRD_PARTY_LICENSES.md`.

## Signing key (in place)
* `.github/allowed_signers` holds the maintainer's key (ED25519, `SHA256:UtK0ge3qFyhucSnP7TnCfi1ycMZDt0XtlbVOqjnaI+A`),
  for the GitHub noreply address that tags are made with. To replace a lost or exposed key, remove it on GitHub, add the new
  public key to that file, and sign the next tag with it. Earlier tags still verify only against the old key.
* First release: 1.6.0 (notes in `docs/release-notes/1.6.0.md`).
* 1.7.0: the isolated worker is network-blocked (notes in `docs/release-notes/1.7.0.md`).
* 1.7.1: rules 1.6.1, disguised display names and call-back scams (notes in `docs/release-notes/1.7.1.md`).
* 1.8.0: the portable Windows download, built and checked by the Release workflow's `windows-download` job
  (notes in `docs/release-notes/1.8.0.md`).
