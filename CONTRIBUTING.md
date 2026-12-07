# Contributing to wargline

## Development Setup

`wargline` requires Python 3.11 or newer.

With `uv`:

```sh
uv sync --extra tui --extra mcp
```

With `pip`:

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install --upgrade pip
pip install -e '.[tui,mcp]' --group dev
```

For full export validation tests, install `shellcheck` (via your OS package manager) and `ansible-core` (`pip install ansible-core`). Those tests skip automatically when the tools are absent.

## Running Checks

Run the unit test suite:

```sh
pytest -q
```

Run lint, format, and static type checks:

```sh
ruff check .
ruff format --check .
mypy src/wargline/core src/wargline/mcp
```

Run Docker-based systemd integration tests (Linux host with Docker required; skipped by default):

```sh
WARGLINE_INTEGRATION=1 pytest -q tests/integration
```

## Commit Messages

Use Conventional Commits for small, scoped changes:

- `feat(ssh): verify active key auth before apply`
- `fix(exporter): validate sysctl pre-flight key names`
- `docs(readme): document scan exit codes`
- `test(mcp): verify default redaction on server creation`

## Privacy and Fixture Rules

Never include real hostnames, IP addresses, usernames, email addresses, domains, credentials, or local machine paths anywhere in code, tests, fixtures, or documentation.

Use only:

- RFC 5737 test IP addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`)
- RFC 2606 domains (`example.com`, `example.org`)
- Generic hostnames (`srv01`, `web-node`) and generic usernames (`ops`, `deploy`)

Keep code and documentation copy plain ASCII without decorative emojis or promotional phrasing.

## Adding a Rule

Every security rule lives in a single module under `src/wargline/rules/`.

1. **Implement `BaseRule` (`src/wargline/rules/base.py`):**
   - Declare class attributes: `rule_id`, `layer` (`access`, `network`, `services`, or `system`), `severity` (`critical`, `high`, `medium`, `low`, or `info`), `mitre_attack`, `requires_deadman_switch`, and `blast_radius`.
   - Implement the five required methods:
     - `detect(ctx: SystemContext) -> Finding | None`: pure read-only check using `ctx.fs` and `ctx.runner`. Degrade with `permission_notes` when unprivileged instead of failing.
     - `explain(finding: Finding, lang: str = "en") -> Explanation`: load localized strings via `wargline.i18n.t`.
     - `preview(ctx, finding, *, safety=None, watchdog_timeout=None, allow_no_watchdog=False) -> DiffPreview`: build unified diffs and exact command argvs without mutating state.
     - `apply(ctx, finding, safety, *, allow_no_watchdog=False) -> ApplyResult`: snapshot, arm watchdog (when `requires_deadman_switch` is true), write drop-in, validate, verify effective state, and reload.
     - `rollback(snapshot_id: str, safety: SafetyManager) -> RollbackResult`: restore snapshot and reload affected service.
   - Implement `export_plan(lang: str = "en") -> ExportPlan | None` so `wargline export` can emit host-independent automation or manual guidance.
2. **Registration:**
   - `RuleRegistry.discover()` automatically loads concrete `BaseRule` subclasses from modules under `src/wargline/rules/`. No manual engine wiring is needed.
   - If the rule writes a new drop-in path, explicitly add it to the write allowlist in `src/wargline/core/safety.py`.
3. **Locale keys:**
   - Add all user-facing strings under `locales/en.yaml`.
   - `tests/unit/test_i18n.py` verifies that every locale key referenced in `src/wargline/` exists in `locales/en.yaml` and that no unused keys remain.
4. **Tests:**
   - Add unit tests under `tests/unit/` using `FakeCommandRunner`, `FakeFileSystem`, and `FakeSafetyManager` from `tests/conftest.py`. Unit tests must never touch real `/etc`, `/var`, or `/run`.
   - If the rule affects exports, update golden fixtures under `tests/fixtures/export/` and verify `tests/unit/test_export.py`.

## Adding a language

1. Copy `locales/en.yaml` to `locales/<code>.yaml` (for example `locales/tr.yaml` or `locales/pt_br.yaml`) and set `meta.lang` to `<code>`.
2. Translate string values only. Keep all YAML keys, placeholder names (`{rule_id}`, `{snapshot_id}`, etc.), literal commands (`sudo wargline confirm <id>`), and rule IDs unchanged. Do not translate status or severity tags (`[OK]`, `[WARN]`, `[FAIL]`).
3. Run the catalog parity and self-test checks:

```sh
pytest -q tests/unit/test_i18n.py
wargline --self-test
```
