import json

from conftest import (
    FakeCommandRunner,
    FakeFileSystem,
    FakeSafetyManager,
    make_test_context,
    read_fixture,
)
from wargline.core.models import CommandResult
from wargline.rules.sudoers_audit import (
    CLOUD_INIT_SUDOERS_PATH,
    SUDOERS_D_DIR,
    SUDOERS_PATH,
    USER_GTFOBINS_SUDO_PATH,
    SudoersAuditRule,
    load_gtfobins_sudo,
    match_gtfobins_binary,
)


def _stock_stat_fs(extra_files: dict[str, str] | None = None) -> FakeFileSystem:
    """Build a FakeFileSystem matching tests/fixtures/stat_sudoers_stock.txt."""
    # Parse the real stat fixture so permissions/ownership stay tied to real host output.
    files: dict[str, str] = {"/etc/sudoers": "@includedir /etc/sudoers.d\n"}
    dirs: set[str] = set()
    modes: dict[str, int] = {}
    uids: dict[str, int] = {}
    for line in read_fixture("stat_sudoers_stock.txt").splitlines():
        parts = line.split()
        if len(parts) != 3:
            continue
        mode_octal, owner_group, path = parts
        modes[path] = int(mode_octal, 8)
        uids[path] = 0 if owner_group.startswith("root:") else 1000
        if path == SUDOERS_D_DIR:
            dirs.add(path)
        elif path not in files:
            files[path] = "# stock file\n"
    if extra_files:
        files.update(extra_files)
    return FakeFileSystem(files=files, dirs=dirs, modes=modes, uids=uids)


def test_gtfobins_data_exact_contents_globbing_and_user_extension() -> None:
    entries = load_gtfobins_sudo()
    by_basename = {entry.basename: (entry.reason, entry.mode) for entry in entries}

    expected: dict[str, tuple[str, str]] = {
        **dict.fromkeys(
            [
                "bash",
                "sh",
                "zsh",
                "dash",
                "vi",
                "vim",
                "nano",
                "less",
                "more",
                "man",
                "perl*",
                "python*",
                "ruby*",
                "node*",
                "lua",
                "php",
                "gdb",
                "ftp",
                "socat",
                "screen",
                "tmux",
                "journalctl",
            ],
            ("shell_escape", "always"),
        ),
        **dict.fromkeys(
            ["awk", "find", "env", "make", "git", "xargs", "busybox", "systemctl"],
            ("shell_escape", "args"),
        ),
        **dict.fromkeys(
            ["tee", "cp", "dd", "tar", "zip", "rsync", "sed", "chmod", "chown", "crontab"],
            ("file_write", "args"),
        ),
        "docker": ("container_escape", "args"),
    }
    assert by_basename == expected

    # Versioned interpreter globbing and sudoedit exclusion.
    assert match_gtfobins_binary("/usr/bin/python3.12", entries) is not None
    assert match_gtfobins_binary("/usr/bin/perl5.38", entries) is not None
    assert match_gtfobins_binary("/usr/bin/ruby3.2", entries) is not None
    assert match_gtfobins_binary("/usr/local/bin/node20", entries) is not None
    assert match_gtfobins_binary("/usr/bin/sudoedit", entries) is None
    assert match_gtfobins_binary("sudoedit", entries) is None

    # User extension via /etc/wargline/gtfobins_sudo.yaml.
    fs = FakeFileSystem(
        files={
            USER_GTFOBINS_SUDO_PATH: (
                "binaries:\n  - basename: customtool\n    reason: shell_escape\n"
            )
        }
    )
    extended = load_gtfobins_sudo(make_test_context(fs=fs))
    match = match_gtfobins_binary("/opt/bin/customtool", extended)
    assert match is not None
    assert match.reason == "shell_escape"


def test_risky_fixture_detects_all_findings_with_expected_severities() -> None:
    runner = FakeCommandRunner(
        responses={
            ("cvtsudoers", "-f", "json", SUDOERS_PATH): CommandResult(
                argv=["cvtsudoers", "-f", "json", SUDOERS_PATH],
                returncode=0,
                stdout=read_fixture("cvtsudoers_risky.json"),
            ),
            ("getent", "group", "docker"): CommandResult(
                argv=["getent", "group", "docker"],
                returncode=0,
                stdout=read_fixture("getent_group_docker_empty.txt"),
            ),
        }
    )
    ctx = make_test_context(runner=runner, fs=_stock_stat_fs())
    rule = SudoersAuditRule()

    finding = rule.detect(ctx)
    assert finding is not None
    assert finding.rule_id == "system.sudoers_audit"
    assert finding.layer == "system"
    assert finding.mitre_attack == ["T1548.003"]
    assert finding.requires_deadman_switch is False
    assert finding.severity == "critical"

    issues = finding.metadata["issues"]

    # 1. Defaults !env_reset (high) and env_keep LD_PRELOAD + PYTHONPATH (high).
    env_reset = [i for i in issues if i["kind"] == "env_reset_disabled"]
    assert len(env_reset) == 1
    assert env_reset[0]["severity"] == "high"

    env_keep = [i for i in issues if i["kind"] == "risky_env_keep"]
    assert len(env_keep) == 1
    assert env_keep[0]["severity"] == "high"
    assert set(env_keep[0]["variables"]) == {"LD_PRELOAD", "PYTHONPATH"}

    # 2. ops NOPASSWD: ALL (high).
    nopasswd_all = [i for i in issues if i["kind"] == "nopasswd_all"]
    assert len(nopasswd_all) == 1
    assert nopasswd_all[0]["principal"] == "ops"
    assert nopasswd_all[0]["severity"] == "high"

    # 3. %deploy vim (critical, both cmnd_spec + defaults_binding) and backup tar (high,
    #    unrestricted args, no NOPASSWD). WEB (/usr/bin/systemctl restart nginx) has fixed
    #    non-paging args and must NOT be flagged.
    gtfo = [i for i in issues if i["kind"] == "gtfobins_sudo"]
    gtfo_by_key = {(i["principal"], i["binary"]): i for i in gtfo}
    assert set(gtfo_by_key.keys()) == {
        ("%deploy", "vim"),
        ("backup", "tar"),
    }
    assert gtfo_by_key[("%deploy", "vim")]["severity"] == "critical"
    assert set(gtfo_by_key[("%deploy", "vim")]["nopasswd_sources"]) == {
        "cmnd_spec",
        "defaults_binding",
    }
    assert gtfo_by_key[("backup", "tar")]["severity"] == "high"
    assert gtfo_by_key[("backup", "tar")]["nopasswd"] is False

    # 4. Argument wildcard on /usr/bin/vim /etc/nginx/* (medium).
    wildcards = [i for i in issues if i["kind"] == "argument_wildcard"]
    assert len(wildcards) == 1
    assert wildcards[0]["principal"] == "%deploy"
    assert wildcards[0]["severity"] == "medium"
    assert "/etc/nginx/*" in wildcards[0]["command"]

    # 5. Negated !/usr/bin/su for backup noted as ineffective (backup gets ALL via OPS).
    negations = [i for i in issues if i["kind"] == "ineffective_negation"]
    assert len(negations) == 1
    assert negations[0]["principal"] == "backup"
    assert negations[0]["command"] == "/usr/bin/su"

    # 6. sudoedit is never flagged, and setenv alone is never flagged.
    assert not any("sudoedit" in str(i.get("command", "")) for i in issues)
    assert not any("setenv" in str(i.get("kind", "")) for i in issues)
    assert any(b["binding"] == "deploy" for b in finding.metadata["nopasswd_defaults_bindings"])

    explanation = rule.explain(finding)
    assert explanation.title == "Sudoers privilege escalation audit"
    assert explanation.mitre_attack == ["T1548.003"]
    assert "visudo -cf" in explanation.remediation_overview

    preview = rule.preview(ctx, finding)
    assert preview.blocked is True
    assert preview.block_reason is not None
    assert "manual remediation" in preview.block_reason.lower()
    assert f"visudo -cf {SUDOERS_PATH}" in preview.commands
    assert any("Defaults env_reset" in w for w in preview.warnings)
    assert any("sudoedit" in w for w in preview.warnings)


def test_defaults_binding_alone_marks_commands_passwordless() -> None:
    payload = {
        "Defaults": [
            {"Binding": [{"username": "deploy"}], "Options": [{"authenticate": False}]},
            {"Binding": [{"usergroup": "ops"}], "Options": [{"authenticate": False}]},
            {"Binding": [{"hostname": "srv01"}], "Options": [{"authenticate": False}]},
        ],
        "User_Specs": [
            {
                "User_List": [{"username": "deploy"}],
                "Host_List": [{"hostname": "ALL"}],
                "Cmnd_Specs": [
                    {
                        "runasusers": [{"username": "root"}],
                        "Commands": [{"command": "/usr/bin/tar"}],
                    }
                ],
            },
            {
                "User_List": [{"usergroup": "ops"}],
                "Host_List": [{"hostname": "ALL"}],
                "Cmnd_Specs": [
                    {
                        "runasusers": [{"username": "ALL"}],
                        "Commands": [{"command": "ALL"}],
                    }
                ],
            },
            {
                "User_List": [{"username": "ci"}],
                "Host_List": [{"hostname": "srv01"}],
                "Cmnd_Specs": [
                    {
                        "runasusers": [{"username": "root"}],
                        "Commands": [{"command": "/usr/bin/python3.12 /opt/run.py"}],
                    }
                ],
            },
        ],
    }
    runner = FakeCommandRunner(
        responses={
            ("cvtsudoers", "-f", "json", SUDOERS_PATH): CommandResult(
                argv=["cvtsudoers", "-f", "json", SUDOERS_PATH],
                returncode=0,
                stdout=json.dumps(payload),
            ),
            ("getent", "group", "docker"): CommandResult(
                argv=["getent", "group", "docker"], returncode=2
            ),
        }
    )
    finding = SudoersAuditRule().detect(make_test_context(runner=runner, fs=_stock_stat_fs()))
    assert finding is not None
    assert finding.severity == "critical"

    issues = finding.metadata["issues"]
    deploy_tar = next(
        i for i in issues if i["kind"] == "gtfobins_sudo" and i["principal"] == "deploy"
    )
    assert deploy_tar["severity"] == "critical"
    assert deploy_tar["nopasswd_sources"] == ["defaults_binding"]

    ops_all = next(i for i in issues if i["kind"] == "nopasswd_all" and i["principal"] == "%ops")
    assert ops_all["severity"] == "high"
    assert ops_all["nopasswd_sources"] == ["defaults_binding"]

    ci_py = next(i for i in issues if i["kind"] == "gtfobins_sudo" and i["principal"] == "ci")
    assert ci_py["severity"] == "critical"
    assert ci_py["binary"] == "python3.12"
    assert ci_py["nopasswd_sources"] == ["defaults_binding"]


def test_setenv_alone_and_sudoedit_alone_are_not_findings() -> None:
    clean_payload = {
        "Defaults": [{"Options": [{"env_reset": True}]}],
        "User_Specs": [
            {
                "User_List": [{"username": "ops"}],
                "Host_List": [{"hostname": "ALL"}],
                "Cmnd_Specs": [
                    {
                        "runasusers": [{"username": "ALL"}],
                        "runasgroups": [{"usergroup": "ALL"}],
                        "Options": [{"setenv": True}],
                        "Commands": [{"command": "ALL"}],
                    }
                ],
            },
            {
                "User_List": [{"username": "editor"}],
                "Host_List": [{"hostname": "ALL"}],
                "Cmnd_Specs": [
                    {
                        "runasusers": [{"username": "root"}],
                        "Options": [{"authenticate": False}],
                        "Commands": [{"command": "sudoedit /etc/hosts"}],
                    }
                ],
            },
        ],
    }
    runner = FakeCommandRunner(
        responses={
            ("cvtsudoers", "-f", "json", SUDOERS_PATH): CommandResult(
                argv=["cvtsudoers", "-f", "json", SUDOERS_PATH],
                returncode=0,
                stdout=json.dumps(clean_payload),
            ),
            ("getent", "group", "docker"): CommandResult(
                argv=["getent", "group", "docker"],
                returncode=0,
                stdout=read_fixture("getent_group_docker_empty.txt"),
            ),
        }
    )
    ctx = make_test_context(runner=runner, fs=_stock_stat_fs())
    assert SudoersAuditRule().detect(ctx) is None


def test_syntax_error_reports_high_finding_and_does_not_partially_parse() -> None:
    runner = FakeCommandRunner(
        responses={
            ("cvtsudoers", "-f", "json", SUDOERS_PATH): CommandResult(
                argv=["cvtsudoers", "-f", "json", SUDOERS_PATH],
                returncode=1,
                stderr=read_fixture("cvtsudoers_syntax_error.txt"),
            ),
            ("getent", "group", "docker"): CommandResult(
                argv=["getent", "group", "docker"], returncode=2
            ),
        }
    )
    # Put risky lines in /etc/sudoers to prove partial parsing is NOT attempted on syntax error.
    fs = _stock_stat_fs(extra_files={SUDOERS_PATH: read_fixture("sudoers_risky.txt")})
    ctx = make_test_context(runner=runner, fs=fs)
    rule = SudoersAuditRule()

    finding = rule.detect(ctx)
    assert finding is not None
    assert finding.severity == "high"
    issues = finding.metadata["issues"]
    assert len(issues) == 1
    assert issues[0]["kind"] == "syntax_error"
    assert issues[0]["severity"] == "high"
    assert issues[0]["location"] == "/tmp/sud3:1"
    assert "/tmp/sud3:1" in finding.summary

    preview = rule.preview(ctx, finding)
    assert preview.blocked is True
    assert "visudo -cf /tmp/sud3" in preview.commands


def test_fallback_scan_when_cvtsudoers_missing_skips_ignored_files_and_marks_partial() -> None:
    fs = _stock_stat_fs(
        extra_files={
            SUDOERS_PATH: read_fixture("sudoers_risky.txt"),
            f"{SUDOERS_D_DIR}/10-deploy": "ci ALL=(root) /usr/bin/python3.12 /opt/deploy.py\n",
            # Must be skipped by sudo filename rules (contains '.' or ends with '~').
            f"{SUDOERS_D_DIR}/20-ignored.bak": "evil1 ALL=(ALL) NOPASSWD: ALL\n",
            f"{SUDOERS_D_DIR}/30-ignored~": "evil2 ALL=(ALL) NOPASSWD: ALL\n",
            f"{SUDOERS_D_DIR}/40-dpkg.dpkg-dist": "Defaults !env_reset\n",
        }
    )
    runner = FakeCommandRunner(
        responses={
            ("getent", "group", "docker"): CommandResult(
                argv=["getent", "group", "docker"], returncode=2
            ),
        }
    )
    ctx = make_test_context(runner=runner, fs=fs)
    rule = SudoersAuditRule()

    finding = rule.detect(ctx)
    assert finding is not None
    assert finding.metadata["parse_source"] == "fallback_scan"
    assert finding.metadata["partial_results"] is True
    assert any("partial" in note.lower() for note in finding.permission_notes)

    skipped = finding.metadata["skipped_sudoers_d_files"]
    assert f"{SUDOERS_D_DIR}/20-ignored.bak" in skipped
    assert f"{SUDOERS_D_DIR}/30-ignored~" in skipped
    assert f"{SUDOERS_D_DIR}/40-dpkg.dpkg-dist" in skipped

    issues = finding.metadata["issues"]
    kinds = {i["kind"] for i in issues}
    # Fallback detects only NOPASSWD ALL, GTFOBins basenames, and !env_reset.
    assert kinds == {"env_reset_disabled", "nopasswd_all", "gtfobins_sudo"}
    principals = {i.get("principal") for i in issues}
    assert "ops" in principals
    assert "%deploy" in principals
    assert "backup" in principals
    assert "ci" in principals
    assert "evil1" not in principals
    assert "evil2" not in principals


def test_docker_group_members_reported_with_high_weight() -> None:
    clean_payload = {"Defaults": [{"Options": [{"env_reset": True}]}], "User_Specs": []}
    runner = FakeCommandRunner(
        responses={
            ("cvtsudoers", "-f", "json", SUDOERS_PATH): CommandResult(
                argv=["cvtsudoers", "-f", "json", SUDOERS_PATH],
                returncode=0,
                stdout=json.dumps(clean_payload),
            ),
            ("getent", "group", "docker"): CommandResult(
                argv=["getent", "group", "docker"],
                returncode=0,
                stdout=read_fixture("getent_group_docker_members.txt"),
            ),
        }
    )
    ctx = make_test_context(runner=runner, fs=_stock_stat_fs())
    rule = SudoersAuditRule()

    finding = rule.detect(ctx)
    assert finding is not None
    assert finding.severity == "high"
    assert finding.metadata["docker_group_members"] == ["ops", "deploy"]
    docker_issues = [i for i in finding.metadata["issues"] if i["kind"] == "docker_group_members"]
    assert len(docker_issues) == 1
    assert docker_issues[0]["severity"] == "high"
    assert any(
        ev.label == "docker_group_members" and "ops" in str(ev.value) and "deploy" in str(ev.value)
        for ev in finding.evidence
    )


def test_cloud_init_attribution_clear_and_uncertain() -> None:
    cloud_json = {
        "User_Specs": [
            {
                "User_List": [{"username": "ubuntu"}],
                "Host_List": [{"hostname": "ALL"}],
                "Cmnd_Specs": [
                    {
                        "runasusers": [{"username": "ALL"}],
                        "Options": [{"authenticate": False}, {"setenv": True}],
                        "Commands": [{"command": "ALL"}],
                    }
                ],
            }
        ]
    }
    runner = FakeCommandRunner(
        responses={
            ("cvtsudoers", "-f", "json", SUDOERS_PATH): CommandResult(
                argv=["cvtsudoers", "-f", "json", SUDOERS_PATH],
                returncode=0,
                stdout=json.dumps(cloud_json),
            ),
            ("getent", "group", "docker"): CommandResult(
                argv=["getent", "group", "docker"], returncode=2
            ),
        }
    )
    rule = SudoersAuditRule()

    # 1. Principal appears ONLY in /etc/sudoers.d/90-cloud-init-users -> attributed cleanly.
    fs_clear = _stock_stat_fs(
        extra_files={
            SUDOERS_PATH: "@includedir /etc/sudoers.d\n",
            CLOUD_INIT_SUDOERS_PATH: "ubuntu ALL=(ALL) NOPASSWD:ALL\n",
        }
    )
    f_clear = rule.detect(make_test_context(runner=runner, fs=fs_clear))
    assert f_clear is not None
    assert f_clear.severity == "high"
    issue_clear = f_clear.metadata["issues"][0]
    assert issue_clear["cloud_init_origin"] is True
    assert issue_clear["attribution_uncertain"] is False
    assert any("cloud-init" in note.lower() for note in f_clear.metadata["cloud_init_notes"])
    assert not any("uncertain" in note.lower() for note in f_clear.metadata["cloud_init_notes"])

    # 2. Principal also appears in /etc/sudoers -> attribution is marked uncertain.
    fs_ambiguous = _stock_stat_fs(
        extra_files={
            SUDOERS_PATH: "ubuntu ALL=(ALL) NOPASSWD: ALL\n@includedir /etc/sudoers.d\n",
            CLOUD_INIT_SUDOERS_PATH: "ubuntu ALL=(ALL) NOPASSWD:ALL\n",
        }
    )
    f_uncertain = rule.detect(make_test_context(runner=runner, fs=fs_ambiguous))
    assert f_uncertain is not None
    issue_uncertain = f_uncertain.metadata["issues"][0]
    assert issue_uncertain["cloud_init_origin"] is True
    assert issue_uncertain["attribution_uncertain"] is True
    assert any("uncertain" in note.lower() for note in f_uncertain.metadata["cloud_init_notes"])


def test_sudoers_file_ownership_and_permissions_high_finding() -> None:
    clean_payload = {"Defaults": [{"Options": [{"env_reset": True}]}], "User_Specs": []}
    runner = FakeCommandRunner(
        responses={
            ("cvtsudoers", "-f", "json", SUDOERS_PATH): CommandResult(
                argv=["cvtsudoers", "-f", "json", SUDOERS_PATH],
                returncode=0,
                stdout=json.dumps(clean_payload),
            ),
            ("getent", "group", "docker"): CommandResult(
                argv=["getent", "group", "docker"], returncode=2
            ),
        }
    )
    fs = FakeFileSystem(
        files={
            SUDOERS_PATH: "@includedir /etc/sudoers.d\n",
            f"{SUDOERS_D_DIR}/10-ops": "# empty\n",
        },
        dirs={SUDOERS_D_DIR},
        modes={
            SUDOERS_PATH: 0o660,
            SUDOERS_D_DIR: 0o775,
            f"{SUDOERS_D_DIR}/10-ops": 0o440,
        },
        uids={
            SUDOERS_PATH: 0,
            SUDOERS_D_DIR: 0,
            f"{SUDOERS_D_DIR}/10-ops": 1000,
        },
    )
    finding = SudoersAuditRule().detect(make_test_context(runner=runner, fs=fs))
    assert finding is not None
    assert finding.severity == "high"
    perm_issues = {
        i["path"]: i for i in finding.metadata["issues"] if i["kind"] == "sudoers_file_permissions"
    }
    assert set(perm_issues.keys()) == {SUDOERS_PATH, SUDOERS_D_DIR, f"{SUDOERS_D_DIR}/10-ops"}
    assert all(i["severity"] == "high" for i in perm_issues.values())


def test_unprivileged_run_degrades_with_permission_note_and_never_reports_no_issues() -> None:
    rule = SudoersAuditRule()

    # 1. cvtsudoers exits with Permission denied.
    runner_perm = FakeCommandRunner(
        responses={
            ("cvtsudoers", "-f", "json", SUDOERS_PATH): CommandResult(
                argv=["cvtsudoers", "-f", "json", SUDOERS_PATH],
                returncode=1,
                stderr="cvtsudoers: unable to open /etc/sudoers: Permission denied\n",
                permission_denied=True,
            ),
            ("getent", "group", "docker"): CommandResult(
                argv=["getent", "group", "docker"], returncode=2
            ),
        }
    )
    ctx_unpriv = make_test_context(
        runner=runner_perm,
        fs=FakeFileSystem(unreadable={SUDOERS_PATH}),
        is_root=False,
        effective_user="ops",
        sudo_user=None,
    )
    finding = rule.detect(ctx_unpriv)
    assert finding is not None
    assert finding.severity == "info"
    assert finding.metadata["permission_degraded"] is True
    assert any("root" in note.lower() for note in finding.permission_notes)
    assert "no issues" not in finding.summary.lower()

    # 2. cvtsudoers missing and /etc/sudoers unreadable -> still degrades, never returns None.
    runner_missing = FakeCommandRunner(
        responses={
            ("getent", "group", "docker"): CommandResult(
                argv=["getent", "group", "docker"], returncode=2
            ),
        }
    )
    ctx_missing_unpriv = make_test_context(
        runner=runner_missing,
        fs=FakeFileSystem(unreadable={SUDOERS_PATH}),
        is_root=False,
        effective_user="ops",
        sudo_user=None,
    )
    finding_fb = rule.detect(ctx_missing_unpriv)
    assert finding_fb is not None
    assert finding_fb.severity == "info"
    assert finding_fb.metadata["permission_degraded"] is True
    assert any("root" in note.lower() for note in finding_fb.permission_notes)


def test_gtfobins_modes_pagers_and_interpreter_fixed_script_notes() -> None:
    def _detect_single(command: str) -> list[dict[str, object]]:
        payload = {
            "Defaults": [{"Options": [{"env_reset": True}]}],
            "User_Specs": [
                {
                    "User_List": [{"username": "ops"}],
                    "Host_List": [{"hostname": "ALL"}],
                    "Cmnd_Specs": [
                        {
                            "runasusers": [{"username": "root"}],
                            "Commands": [{"command": command}],
                        }
                    ],
                }
            ],
        }
        runner = FakeCommandRunner(
            responses={
                ("cvtsudoers", "-f", "json", SUDOERS_PATH): CommandResult(
                    argv=["cvtsudoers", "-f", "json", SUDOERS_PATH],
                    returncode=0,
                    stdout=json.dumps(payload),
                ),
                ("getent", "group", "docker"): CommandResult(
                    argv=["getent", "group", "docker"], returncode=2
                ),
            }
        )
        finding = SudoersAuditRule().detect(make_test_context(runner=runner, fs=_stock_stat_fs()))
        return [] if finding is None else list(finding.metadata["issues"])

    # Safe fixed-argument cases must NOT produce findings.
    assert _detect_single("/usr/bin/systemctl restart nginx") == []
    assert _detect_single("/usr/bin/systemctl status nginx --no-pager") == []
    assert _detect_single("/usr/bin/systemctl --no-pager status nginx") == []
    assert _detect_single("/usr/bin/journalctl -u nginx --no-pager") == []
    assert _detect_single("/usr/bin/tar czf /backup/etc.tgz /etc") == []

    # Paging systemctl subcommands, edit/help (even with --no-pager), and unrestricted are findings.
    for cmd in (
        "/usr/bin/systemctl status nginx",
        "/usr/bin/systemctl show nginx",
        "/usr/bin/systemctl cat nginx",
        "/usr/bin/systemctl list-units",
        "/usr/bin/systemctl log-level",
        "/usr/bin/systemctl edit nginx",
        "/usr/bin/systemctl --no-pager edit nginx",
        "/usr/bin/systemctl help nginx",
        "/usr/bin/systemctl --no-pager help nginx",
        "/usr/bin/systemctl",
        "/usr/bin/journalctl -u nginx",
    ):
        issues = _detect_single(cmd)
        assert any(i["kind"] == "gtfobins_sudo" for i in issues), f"Expected finding for {cmd}"

    # args binary with no argument list or wildcard arguments IS a finding.
    tar_unrestricted = _detect_single("/usr/bin/tar")
    assert [i["kind"] for i in tar_unrestricted] == ["gtfobins_sudo"]

    tar_wildcard = _detect_single("/usr/bin/tar czf /backup/*")
    assert {i["kind"] for i in tar_wildcard} == {"gtfobins_sudo", "argument_wildcard"}

    # always binary (editor) with fixed argument IS a finding.
    vim_fixed = _detect_single("/usr/bin/vim /etc/hosts")
    assert [i["kind"] for i in vim_fixed] == ["gtfobins_sudo"]

    # Interpreter with a fixed script stays a finding and carries a writable-script note.
    py_fixed = _detect_single("/usr/bin/python3 /opt/job.py")
    assert len(py_fixed) == 1
    assert py_fixed[0]["kind"] == "gtfobins_sudo"
    assert py_fixed[0]["fixed_script"] == "/opt/job.py"
    script_note = str(py_fixed[0]["script_note"])
    assert "/opt/job.py" in script_note
    assert "not writable" in script_note.lower()
    assert "not writable" in str(py_fixed[0]["detail"]).lower()


def test_apply_and_rollback_refuse_and_never_call_runner() -> None:
    runner = FakeCommandRunner(
        responses={
            ("cvtsudoers", "-f", "json", SUDOERS_PATH): CommandResult(
                argv=["cvtsudoers", "-f", "json", SUDOERS_PATH],
                returncode=0,
                stdout=read_fixture("cvtsudoers_risky.json"),
            ),
            ("getent", "group", "docker"): CommandResult(
                argv=["getent", "group", "docker"], returncode=2
            ),
        }
    )
    ctx = make_test_context(runner=runner, fs=_stock_stat_fs())
    rule = SudoersAuditRule()
    finding = rule.detect(ctx)
    assert finding is not None

    calls_before = len(runner.calls)
    safety = FakeSafetyManager()

    apply_res = rule.apply(ctx, finding, safety, allow_no_watchdog=True)
    assert apply_res.success is False
    assert apply_res.error is not None
    assert "manual remediation" in apply_res.error.lower()
    assert len(runner.calls) == calls_before
    assert safety.events == []

    rb_res = rule.rollback("20261126T000000Z-11112222", safety)
    assert rb_res.success is False
    assert rb_res.error is not None
    assert "manual remediation" in rb_res.error.lower()
    assert len(runner.calls) == calls_before
    assert safety.events == []


def test_writable_sudo_target_command_parent_dir_and_interpreter_script() -> None:
    payload = {
        "Defaults": [{"Options": [{"env_reset": True}]}],
        "User_Specs": [
            {
                "User_List": [{"username": "u11"}],
                "Host_List": [{"hostname": "ALL"}],
                "Cmnd_Specs": [
                    {
                        "runasusers": [{"username": "root"}],
                        "Options": [{"authenticate": False}],
                        "Commands": [{"command": "/opt/backup.sh"}],
                    }
                ],
            },
            {
                "User_List": [{"username": "u12"}],
                "Host_List": [{"hostname": "ALL"}],
                "Cmnd_Specs": [
                    {
                        "runasusers": [{"username": "root"}],
                        "Commands": [{"command": "/opt/pw_backup.sh"}],
                    }
                ],
            },
            {
                "User_List": [{"username": "u5"}],
                "Host_List": [{"hostname": "ALL"}],
                "Cmnd_Specs": [
                    {
                        "runasusers": [{"username": "root"}],
                        "Options": [{"authenticate": False}],
                        "Commands": [{"command": "/usr/bin/python3 /srv/scripts/s.py"}],
                    }
                ],
            },
            {
                "User_List": [{"username": "u10"}],
                "Host_List": [{"hostname": "ALL"}],
                "Cmnd_Specs": [
                    {
                        "runasusers": [{"username": "root"}],
                        "Options": [{"authenticate": False}],
                        "Commands": [{"command": "sudoedit /etc/hosts"}],
                    }
                ],
            },
        ],
    }
    runner = FakeCommandRunner(
        responses={
            ("cvtsudoers", "-f", "json", SUDOERS_PATH): CommandResult(
                argv=["cvtsudoers", "-f", "json", SUDOERS_PATH],
                returncode=0,
                stdout=json.dumps(payload),
            ),
            ("getent", "group", "docker"): CommandResult(
                argv=["getent", "group", "docker"], returncode=2
            ),
        }
    )

    # 1. World-writable target with NOPASSWD -> critical; without NOPASSWD -> high;
    #    non-root parent directory of interpreter script -> critical.
    fs = _stock_stat_fs(
        extra_files={
            "/opt/backup.sh": "#!/bin/sh\n",
            "/opt/pw_backup.sh": "#!/bin/sh\n",
            "/usr/bin/python3": "",
            "/srv/scripts/s.py": "print('ok')\n",
        }
    )
    fs.modes.update(
        {
            "/opt": 0o755,
            "/opt/backup.sh": 0o777,
            "/opt/pw_backup.sh": 0o775,
            "/usr": 0o755,
            "/usr/bin": 0o755,
            "/usr/bin/python3": 0o755,
            "/srv": 0o755,
            "/srv/scripts": 0o755,
            "/srv/scripts/s.py": 0o644,
        }
    )
    fs.uids.update({"/srv/scripts": 1000})

    finding = SudoersAuditRule().detect(make_test_context(runner=runner, fs=fs))
    assert finding is not None
    assert finding.severity == "critical"

    writable = [i for i in finding.metadata["issues"] if i["kind"] == "writable_sudo_target"]
    by_pair = {(i["principal"], i["path"]): i for i in writable}
    assert set(by_pair.keys()) == {
        ("u11", "/opt/backup.sh"),
        ("u12", "/opt/pw_backup.sh"),
        ("u5", "/srv/scripts"),
    }
    u11_issue = by_pair[("u11", "/opt/backup.sh")]
    assert u11_issue["severity"] == "critical"
    assert "/opt/backup.sh" in u11_issue["detail"]
    assert "owner uid 0" in u11_issue["detail"]
    assert "mode 0777" in u11_issue["detail"]
    assert "writable by others" in u11_issue["detail"]
    assert "NOPASSWD" in u11_issue["detail"]

    u12_issue = by_pair[("u12", "/opt/pw_backup.sh")]
    assert u12_issue["severity"] == "high"
    assert "writable by group" in u12_issue["detail"]
    assert "NOPASSWD" not in u12_issue["detail"]

    u5_parent = by_pair[("u5", "/srv/scripts")]
    assert u5_parent["severity"] == "critical"
    assert "owner uid 1000" in u5_parent["detail"]
    assert "/srv/scripts/s.py" in u5_parent["detail"]

    # When stat of the fixed script succeeds, suppress the "verify that ... is not writable" note.
    u5_gtfo = [
        i
        for i in finding.metadata["issues"]
        if i["kind"] == "gtfobins_sudo" and i["principal"] == "u5"
    ]
    assert len(u5_gtfo) == 1
    assert "script_note" not in u5_gtfo[0]
    assert "not writable" not in str(u5_gtfo[0]["detail"]).lower()

    # 2. When stat succeeds and the script + parent dirs are safe (root-owned, not writable),
    #    produce neither a writable_sudo_target issue nor the "verify ... not writable" note.
    fs_safe_script = _stock_stat_fs(
        extra_files={
            "/usr/bin/python3": "",
            "/srv/scripts/s.py": "print('ok')\n",
        }
    )
    fs_safe_script.modes.update(
        {
            "/usr": 0o755,
            "/usr/bin": 0o755,
            "/usr/bin/python3": 0o755,
            "/srv": 0o755,
            "/srv/scripts": 0o755,
            "/srv/scripts/s.py": 0o644,
        }
    )
    safe_payload = {
        "Defaults": [{"Options": [{"env_reset": True}]}],
        "User_Specs": [
            {
                "User_List": [{"username": "u5"}],
                "Host_List": [{"hostname": "ALL"}],
                "Cmnd_Specs": [
                    {
                        "runasusers": [{"username": "root"}],
                        "Commands": [{"command": "/usr/bin/python3 /srv/scripts/s.py"}],
                    }
                ],
            }
        ],
    }
    safe_runner = FakeCommandRunner(
        responses={
            ("cvtsudoers", "-f", "json", SUDOERS_PATH): CommandResult(
                argv=["cvtsudoers", "-f", "json", SUDOERS_PATH],
                returncode=0,
                stdout=json.dumps(safe_payload),
            ),
            ("getent", "group", "docker"): CommandResult(
                argv=["getent", "group", "docker"], returncode=2
            ),
        }
    )
    finding_safe = SudoersAuditRule().detect(
        make_test_context(runner=safe_runner, fs=fs_safe_script)
    )
    assert finding_safe is not None
    assert not any(i["kind"] == "writable_sudo_target" for i in finding_safe.metadata["issues"])
    safe_gtfo = [i for i in finding_safe.metadata["issues"] if i["kind"] == "gtfobins_sudo"]
    assert len(safe_gtfo) == 1
    assert "script_note" not in safe_gtfo[0]
    assert "not writable" not in str(safe_gtfo[0]["detail"]).lower()

    # 3. When stat fails (missing or unstatable script), keep existing note and do not add
    #    a writable_sudo_target issue.
    fs_missing = _stock_stat_fs()
    fs_missing.unstatable.add("/srv/scripts/s.py")
    finding_missing = SudoersAuditRule().detect(make_test_context(runner=runner, fs=fs_missing))
    assert finding_missing is not None
    assert not any(i["kind"] == "writable_sudo_target" for i in finding_missing.metadata["issues"])
    py_issues = [
        i
        for i in finding_missing.metadata["issues"]
        if i["kind"] == "gtfobins_sudo" and i["principal"] == "u5"
    ]
    assert len(py_issues) == 1
    assert "script_note" in py_issues[0]


def test_real_sudo_1_9_15p5_fixture_matrix() -> None:
    lines = [
        "u1 ALL=(root) NOPASSWD: /usr/bin/systemctl restart nginx",
        "u2 ALL=(root) NOPASSWD: /usr/bin/systemctl status nginx",
        "u3 ALL=(root) NOPASSWD: /usr/bin/tar -czf /backup/x.tgz /etc",
        "u4 ALL=(root) NOPASSWD: /usr/bin/vim /etc/hosts",
        "u5 ALL=(root) NOPASSWD: /usr/bin/python3 /opt/s.py",
        "u6 ALL=(root) NOPASSWD: /usr/bin/systemctl *",
        "u10 ALL=(root) NOPASSWD: sudoedit /etc/hosts",
        "u11 ALL=(root) NOPASSWD: /opt/backup.sh",
        "u12 ALL=(root) NOPASSWD: /usr/bin/docker ps",
        "u13 ALL=(root) NOPASSWD: /usr/bin/systemctl --no-pager status nginx",
    ]
    user_specs = []
    for line in lines:
        principal, _, rhs = line.partition(" ALL=(root) NOPASSWD: ")
        user_specs.append(
            {
                "User_List": [{"username": principal}],
                "Host_List": [{"hostname": "ALL"}],
                "Cmnd_Specs": [
                    {
                        "runasusers": [{"username": "root"}],
                        "Options": [{"authenticate": False}],
                        "Commands": [{"command": rhs}],
                    }
                ],
            }
        )
    payload = {"Defaults": [{"Options": [{"env_reset": True}]}], "User_Specs": user_specs}
    runner = FakeCommandRunner(
        responses={
            ("cvtsudoers", "-f", "json", SUDOERS_PATH): CommandResult(
                argv=["cvtsudoers", "-f", "json", SUDOERS_PATH],
                returncode=0,
                stdout=json.dumps(payload),
            ),
            ("getent", "group", "docker"): CommandResult(
                argv=["getent", "group", "docker"], returncode=2
            ),
        }
    )
    fs = _stock_stat_fs(extra_files={"/opt/backup.sh": "#!/bin/sh\n", "/opt/s.py": "pass\n"})
    fs.modes.update({"/opt": 0o755, "/opt/backup.sh": 0o777, "/opt/s.py": 0o777})

    finding = SudoersAuditRule().detect(make_test_context(runner=runner, fs=fs))
    assert finding is not None
    by_principal: dict[str, list[dict[str, object]]] = {}
    for issue in finding.metadata["issues"]:
        p = str(issue.get("principal", ""))
        by_principal.setdefault(p, []).append(issue)

    # Safe entries -> no findings.
    for safe_user in ("u1", "u3", "u10", "u12", "u13"):
        assert safe_user not in by_principal, f"Unexpected finding for {safe_user}"

    # Expected findings.
    assert [i["kind"] for i in by_principal["u2"]] == ["gtfobins_sudo"]
    assert [i["kind"] for i in by_principal["u4"]] == ["gtfobins_sudo"]
    assert {i["kind"] for i in by_principal["u5"]} == {"gtfobins_sudo", "writable_sudo_target"}
    assert {i["kind"] for i in by_principal["u6"]} == {"gtfobins_sudo", "argument_wildcard"}
    assert [i["kind"] for i in by_principal["u11"]] == ["writable_sudo_target"]
    assert by_principal["u11"][0]["severity"] == "critical"


def test_sudoers_related_paths_lists_only_files_with_issues_and_excludes_readme() -> None:
    payload = {
        "Defaults": [{"Options": [{"env_reset": True}]}],
        "User_Specs": [
            {
                "User_List": [{"username": "root"}],
                "Host_List": [{"hostname": "ALL"}],
                "Cmnd_Specs": [
                    {
                        "runasusers": [{"username": "ALL"}],
                        "Commands": [{"command": "ALL"}],
                    }
                ],
            },
            {
                "User_List": [{"username": "ops"}],
                "Host_List": [{"hostname": "ALL"}],
                "Cmnd_Specs": [
                    {
                        "runasusers": [{"username": "ALL"}],
                        "Options": [{"authenticate": False}],
                        "Commands": [{"command": "ALL"}],
                    }
                ],
            },
        ],
    }
    runner = FakeCommandRunner(
        responses={
            ("cvtsudoers", "-f", "json", SUDOERS_PATH): CommandResult(
                argv=["cvtsudoers", "-f", "json", SUDOERS_PATH],
                returncode=0,
                stdout=json.dumps(payload),
            ),
            ("getent", "group", "docker"): CommandResult(
                argv=["getent", "group", "docker"], returncode=2
            ),
        }
    )
    fs = _stock_stat_fs(
        extra_files={
            SUDOERS_PATH: (
                "Defaults env_reset\nroot ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n"
            ),
            f"{SUDOERS_D_DIR}/README": "# comment-only readme installed by Debian/Ubuntu\n",
            f"{SUDOERS_D_DIR}/10-clean": "web ALL=(root) /usr/bin/systemctl restart nginx\n",
            f"{SUDOERS_D_DIR}/zz-test": "ops ALL=(ALL) NOPASSWD: ALL\n",
        }
    )
    fs.modes.update(
        {
            f"{SUDOERS_D_DIR}/10-clean": 0o440,
            f"{SUDOERS_D_DIR}/zz-test": 0o440,
        }
    )
    finding = SudoersAuditRule().detect(make_test_context(runner=runner, fs=fs))
    assert finding is not None
    assert finding.related_paths == [f"{SUDOERS_D_DIR}/zz-test"]
    assert f"{SUDOERS_D_DIR}/README" not in finding.related_paths
    assert f"{SUDOERS_D_DIR}/10-clean" not in finding.related_paths


def test_uid0_principals_ignored_in_sudoers_and_docker_group() -> None:
    from wargline.core.engine import Engine
    from wargline.core.registry import RuleRegistry

    # 1. Cloud-init root line alone (+ #0 and custom UID 0 user) -> no finding + ignored_uid0 note.
    uid0_only_payload = {
        "Defaults": [{"Options": [{"env_reset": True}]}],
        "User_Specs": [
            {
                "User_List": [{"username": "root"}],
                "Host_List": [{"hostname": "ALL"}],
                "Cmnd_Specs": [
                    {
                        "runasusers": [{"username": "ALL"}],
                        "Options": [{"authenticate": False}],
                        "Commands": [{"command": "ALL"}],
                    }
                ],
            },
            {
                "User_List": [{"userid": 0}, {"username": "admin0"}],
                "Host_List": [{"hostname": "ALL"}],
                "Cmnd_Specs": [
                    {
                        "runasusers": [{"username": "root"}],
                        "Options": [{"authenticate": False}],
                        "Commands": [{"command": "/usr/bin/vim"}],
                    }
                ],
            },
        ],
    }
    fs_uid0 = _stock_stat_fs(
        extra_files={
            SUDOERS_PATH: "@includedir /etc/sudoers.d\n",
            CLOUD_INIT_SUDOERS_PATH: "root ALL=(ALL) NOPASSWD:ALL\n",
        }
    )
    fs_uid0.modes[CLOUD_INIT_SUDOERS_PATH] = 0o440
    fs_uid0.user_uids["admin0"] = 0

    runner_uid0 = FakeCommandRunner(
        responses={
            ("cvtsudoers", "-f", "json", SUDOERS_PATH): CommandResult(
                argv=["cvtsudoers", "-f", "json", SUDOERS_PATH],
                returncode=0,
                stdout=json.dumps(uid0_only_payload),
            ),
            ("getent", "group", "docker"): CommandResult(
                argv=["getent", "group", "docker"],
                returncode=0,
                stdout="docker:x:999:root\n",
            ),
        }
    )
    ctx_uid0 = make_test_context(runner=runner_uid0, fs=fs_uid0)
    rule = SudoersAuditRule()
    assert rule.detect(ctx_uid0) is None
    notes = rule.scan_notes()
    assert any("ignored_uid0" in n for n in notes)
    assert any("root" in n and "#0" in n and "admin0" in n for n in notes)

    # Engine.scan surfaces the ignored_uid0 note without emitting a finding.
    reg = RuleRegistry()
    reg.register(SudoersAuditRule())
    eng = Engine(ctx=ctx_uid0, registry=reg)
    report = eng.scan()
    assert report.findings == []
    assert any("ignored_uid0" in w and "root" in w for w in report.warnings)

    # Fallback scan (cvtsudoers absent) also ignores root in cloud-init.
    runner_fb = FakeCommandRunner(
        responses={
            ("getent", "group", "docker"): CommandResult(
                argv=["getent", "group", "docker"], returncode=2
            ),
        }
    )
    rule_fb = SudoersAuditRule()
    assert rule_fb.detect(make_test_context(runner=runner_fb, fs=fs_uid0)) is None
    assert any("ignored_uid0" in n and "root" in n for n in rule_fb.scan_notes())

    # 2. Normal user and %sudo stay HIGH; docker group root,deploy reports deploy only.
    mixed_payload = {
        "Defaults": [{"Options": [{"env_reset": True}]}],
        "User_Specs": [
            {
                "User_List": [{"username": "root"}],
                "Host_List": [{"hostname": "ALL"}],
                "Cmnd_Specs": [
                    {
                        "runasusers": [{"username": "ALL"}],
                        "Options": [{"authenticate": False}],
                        "Commands": [{"command": "ALL"}],
                    }
                ],
            },
            {
                "User_List": [{"username": "deploy"}],
                "Host_List": [{"hostname": "ALL"}],
                "Cmnd_Specs": [
                    {
                        "runasusers": [{"username": "ALL"}],
                        "Options": [{"authenticate": False}],
                        "Commands": [{"command": "ALL"}],
                    }
                ],
            },
            {
                "User_List": [{"usergroup": "sudo"}],
                "Host_List": [{"hostname": "ALL"}],
                "Cmnd_Specs": [
                    {
                        "runasusers": [{"username": "ALL"}],
                        "Options": [{"authenticate": False}],
                        "Commands": [{"command": "ALL"}],
                    }
                ],
            },
        ],
    }
    runner_mixed = FakeCommandRunner(
        responses={
            ("cvtsudoers", "-f", "json", SUDOERS_PATH): CommandResult(
                argv=["cvtsudoers", "-f", "json", SUDOERS_PATH],
                returncode=0,
                stdout=json.dumps(mixed_payload),
            ),
            ("getent", "group", "docker"): CommandResult(
                argv=["getent", "group", "docker"],
                returncode=0,
                stdout="docker:x:999:root,deploy\n",
            ),
        }
    )
    finding = SudoersAuditRule().detect(make_test_context(runner=runner_mixed, fs=_stock_stat_fs()))
    assert finding is not None
    assert finding.severity == "high"

    nopasswd = [i for i in finding.metadata["issues"] if i["kind"] == "nopasswd_all"]
    assert {i["principal"] for i in nopasswd} == {"deploy", "%sudo"}
    assert all(i["severity"] == "high" for i in nopasswd)

    assert finding.metadata["docker_group_members"] == ["deploy"]
    docker_issues = [i for i in finding.metadata["issues"] if i["kind"] == "docker_group_members"]
    assert len(docker_issues) == 1
    assert docker_issues[0]["members"] == ["deploy"]
    assert "docker group members (deploy)" in str(docker_issues[0]["detail"])

    assert "root" in finding.metadata["ignored_uid0"]
    assert any(ev.label == "ignored_uid0" for ev in finding.evidence)
