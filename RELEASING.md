# Releasing wargline

Short maintainer checklist for `.github/workflows/release.yml`.

## Prerequisites

- GitHub environments `testpypi` and `pypi` configured as trusted publishers (OIDC) on TestPyPI and PyPI, with manual owner approval required on `pypi`.
- `packaging/requirements-binary.txt` locked with hashes on Linux from `packaging/requirements-binary.in` whenever dependencies change:

```sh
uv pip compile packaging/requirements-binary.in --universal --python-version 3.12 --generate-hashes --no-emit-package wargline -o packaging/requirements-binary.txt
```

## 1. TestPyPI dry run (pre-release)

1. Set a pre-release version (for example `0.1.0rc1`) in `pyproject.toml` and `src/wargline/__init__.py`, and the release version without the suffix (`0.1.0`) in `integrations/claude-code/.claude-plugin/plugin.json`; Claude Code expects semver there.
2. Commit and push to `main`.
3. Trigger `.github/workflows/release.yml` manually (`workflow_dispatch`). This runs version validation, CI, distribution builds, Linux binary builds (`amd64` and `arm64`), container smoke tests, integration scenario 4, pipx smoke test, checksums/attestations, and publishes to TestPyPI only (no GitHub Release).
4. Install and verify the TestPyPI package in a clean virtual environment:

```sh
python3 -m venv /tmp/wargline-testpypi
/tmp/wargline-testpypi/bin/pip install \
  --index-url https://test.pypi.org/simple/ \
  --extra-index-url https://pypi.org/simple/ \
  wargline==<version>
/tmp/wargline-testpypi/bin/wargline --version
```

## 2. Final release (PyPI and GitHub Release)

1. Set the final version (`X.Y.Z`, no pre-release suffix) in `pyproject.toml`, `src/wargline/__init__.py`, and `integrations/claude-code/.claude-plugin/plugin.json`.
2. Replace `Unreleased` in `CHANGELOG.md` with the release date (`## [X.Y.Z] - YYYY-MM-DD`).
3. Validate the Claude Code plugin before tagging:

```sh
claude plugin validate --strict integrations/claude-code
```

4. Commit, create an annotated or lightweight tag `vX.Y.Z`, and push:

```sh
git tag v<version>
git push origin main v<version>
```

5. Monitor the `Release` workflow run. Once CI, binary smoke tests, scenario 4, pipx smoke test, and provenance attestations pass, approve the `pypi` environment deployment to publish to PyPI and create the GitHub Release.
