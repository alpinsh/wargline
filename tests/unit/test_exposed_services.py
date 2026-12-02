from conftest import (
    FakeCommandRunner,
    FakeFileSystem,
    FakeSafetyManager,
    make_test_context,
    read_fixture,
)
from wargline.core.engine import run_scan
from wargline.core.models import CommandResult
from wargline.core.registry import RuleRegistry
from wargline.rules.exposed_services import DOCKER_SOCK_PATH, ExposedServicesRule


def test_detect_skips_loopback_vpn_and_docker_ports_and_avoids_double_reporting() -> None:
    runner = FakeCommandRunner(
        responses={
            ("ss", "-H", "-tulpn"): CommandResult(
                argv=["ss", "-H", "-tulpn"],
                returncode=0,
                stdout=read_fixture("ss_tulpn_sample.txt"),
            ),
            ("ufw", "status", "verbose"): CommandResult(
                argv=["ufw", "status", "verbose"],
                returncode=0,
                stdout=read_fixture("ufw_status_active.txt"),
            ),
            ("ip", "-j", "addr"): CommandResult(
                argv=["ip", "-j", "addr"],
                returncode=0,
                stdout=read_fixture("ip_addr_vpn.json"),
            ),
            ("docker", "ps", "--format", "{{json .}}"): CommandResult(
                argv=["docker", "ps", "--format", "{{json .}}"],
                returncode=0,
                stdout=read_fixture("docker_ps_sample.jsonl"),
            ),
            ("docker", "inspect", "a1b2c3d4e5f6", "b2c3d4e5f607", "c3d4e5f60718"): CommandResult(
                argv=["docker", "inspect", "a1b2c3d4e5f6", "b2c3d4e5f607", "c3d4e5f60718"],
                returncode=0,
                stdout=read_fixture("docker_inspect_sample.json"),
            ),
        }
    )
    ctx = make_test_context(runner=runner)

    registry = RuleRegistry.discover()
    report = run_scan(ctx, registry, rule_ids=["firewall.docker_bypass", "services.exposed_ports"])
    by_rule = {f.rule_id: f for f in report.findings}

    assert set(by_rule.keys()) == {"firewall.docker_bypass", "services.exposed_ports"}

    # Docker-published ports 5432 and 8080 belong ONLY to firewall.docker_bypass.
    docker_ports = {
        item["host_port"] for item in by_rule["firewall.docker_bypass"].metadata["exposed_ports"]
    }
    assert docker_ports == {5432, 8080}

    exposed_finding = by_rule["services.exposed_ports"]
    exposed_ports = {item["port"] for item in exposed_finding.metadata["exposed_services"]}
    # 5432 (docker), 8080 (docker-proxy), 6379 (loopback), 9200 (tailscale0 VPN IP) skipped.
    # Only 11434 (Ollama) and 11211 (Memcached) remain.
    assert exposed_ports == {11434, 11211}
    assert "firewall.docker_bypass" in exposed_finding.metadata["see_also"]
    assert "tcp/5432" in exposed_finding.metadata["skipped_docker_ports"]
    assert "tcp/8080" in exposed_finding.metadata["skipped_docker_ports"]
    # Active UFW with default deny incoming and no allow rule for 11434/11211 -> medium.
    assert exposed_finding.severity == "medium"

    # Wording says "high risk if reachable from untrusted networks", never "unauthenticated",
    # and uses "port <N> (commonly <Name>)" instead of "service=".
    ev_values = [str(ev.value) for ev in exposed_finding.evidence]
    assert any("port 11434 (commonly Ollama)" in val for val in ev_values)
    assert all("service=" not in val for val in ev_values)
    assert "port 11434/tcp (commonly Ollama)" in exposed_finding.summary

    explanation = ExposedServicesRule().explain(exposed_finding, lang="en")
    assert "high risk if reachable from untrusted networks" in explanation.risk.lower()
    assert "unauthenticated" not in explanation.risk.lower()
    assert "firewall.docker_bypass" in explanation.evidence_summary
    assert "commonly Ollama" in explanation.evidence_summary

    # Preview suggests binding to detected VPN address (tailscale0: 198.51.100.42).
    preview = ExposedServicesRule().preview(ctx, exposed_finding)
    assert preview.blocked is True
    assert preview.block_reason is not None
    assert "manual remediation" in preview.block_reason.lower()
    assert any("tailscale0" in w and "198.51.100.42:11434" in w for w in preview.warnings)
    assert any("commonly Ollama" in w for w in preview.warnings)
    assert any("firewall.docker_bypass" in w for w in preview.warnings)


def test_severity_by_firewall_evidence_high_vs_medium() -> None:
    rule = ExposedServicesRule()
    ss_pg_and_ollama = (
        'tcp LISTEN 0 4096 0.0.0.0:5432 0.0.0.0:* users:(("postgres",pid=2100,fd=6))\n'
        'tcp LISTEN 0 4096 0.0.0.0:11434 0.0.0.0:* users:(("ollama",pid=2300,fd=4))\n'
    )

    # 1. No active host firewall -> high.
    ctx_no_fw = make_test_context(
        runner=FakeCommandRunner(
            responses={
                ("ss", "-H", "-tulpn"): CommandResult(
                    argv=["ss", "-H", "-tulpn"], returncode=0, stdout=ss_pg_and_ollama
                ),
                ("ufw", "status", "verbose"): CommandResult(
                    argv=["ufw", "status", "verbose"],
                    returncode=0,
                    stdout=read_fixture("ufw_status_inactive.txt"),
                ),
            }
        )
    )
    f_no_fw = rule.detect(ctx_no_fw)
    assert f_no_fw is not None
    assert f_no_fw.severity == "high"
    assert all(s["severity"] == "high" for s in f_no_fw.metadata["exposed_services"])

    # 2. UFW active: allows 5432/tcp (high), default deny for 11434/tcp (medium).
    ctx_ufw_allow = make_test_context(
        runner=FakeCommandRunner(
            responses={
                ("ss", "-H", "-tulpn"): CommandResult(
                    argv=["ss", "-H", "-tulpn"], returncode=0, stdout=ss_pg_and_ollama
                ),
                ("ufw", "status", "verbose"): CommandResult(
                    argv=["ufw", "status", "verbose"],
                    returncode=0,
                    stdout=read_fixture("ufw_status_active.txt"),
                ),
            }
        )
    )
    f_ufw_allow = rule.detect(ctx_ufw_allow)
    assert f_ufw_allow is not None
    assert f_ufw_allow.severity == "high"
    by_port = {s["port"]: s["severity"] for s in f_ufw_allow.metadata["exposed_services"]}
    assert by_port == {5432: "high", 11434: "medium"}

    # 3. UFW active with default deny and NO allow rule for 11434 -> medium.
    ss_ollama_only = 'tcp LISTEN 0 4096 0.0.0.0:11434 0.0.0.0:* users:(("ollama",pid=2300,fd=4))\n'
    ctx_ufw_deny = make_test_context(
        runner=FakeCommandRunner(
            responses={
                ("ss", "-H", "-tulpn"): CommandResult(
                    argv=["ss", "-H", "-tulpn"], returncode=0, stdout=ss_ollama_only
                ),
                ("ufw", "status", "verbose"): CommandResult(
                    argv=["ufw", "status", "verbose"],
                    returncode=0,
                    stdout=read_fixture("ufw_status_active.txt"),
                ),
            }
        )
    )
    f_ufw_deny = rule.detect(ctx_ufw_deny)
    assert f_ufw_deny is not None
    assert f_ufw_deny.severity == "medium"


def test_critical_for_world_accessible_docker_sock_and_port_2375() -> None:
    rule = ExposedServicesRule()

    # Safe 0660 docker.sock -> no finding.
    ctx_safe_sock = make_test_context(fs=FakeFileSystem(modes={DOCKER_SOCK_PATH: 0o660}))
    assert rule.detect(ctx_safe_sock) is None

    # World-readable/writable 0666 docker.sock -> critical.
    ctx_bad_sock = make_test_context(fs=FakeFileSystem(modes={DOCKER_SOCK_PATH: 0o666}))
    f_sock = rule.detect(ctx_bad_sock)
    assert f_sock is not None
    assert f_sock.severity == "critical"
    assert f_sock.metadata["docker_sock"]["mode"] == "0o0666"
    preview_sock = rule.preview(ctx_bad_sock, f_sock)
    assert preview_sock.blocked is True
    assert any("chmod 0660 /var/run/docker.sock" in w for w in preview_sock.warnings)

    # Unencrypted Docker TCP API on 2375 -> critical even with UFW default deny.
    ss_2375 = 'tcp LISTEN 0 4096 0.0.0.0:2375 0.0.0.0:* users:(("dockerd",pid=900,fd=8))\n'
    ctx_2375 = make_test_context(
        runner=FakeCommandRunner(
            responses={
                ("ss", "-H", "-tulpn"): CommandResult(
                    argv=["ss", "-H", "-tulpn"], returncode=0, stdout=ss_2375
                ),
                ("ufw", "status", "verbose"): CommandResult(
                    argv=["ufw", "status", "verbose"],
                    returncode=0,
                    stdout=read_fixture("ufw_status_active.txt"),
                ),
            }
        )
    )
    f_2375 = rule.detect(ctx_2375)
    assert f_2375 is not None
    assert f_2375.severity == "critical"
    preview_2375 = rule.preview(ctx_2375, f_2375)
    assert any("2375" in w for w in preview_2375.warnings)


def test_unprivileged_run_degrades_with_permission_notes_and_apply_never_mutates() -> None:
    rule = ExposedServicesRule()
    unpriv_ss = "tcp LISTEN 0 4096 0.0.0.0:6379 0.0.0.0:*\n"
    runner = FakeCommandRunner(
        responses={
            ("ss", "-H", "-tulpn"): CommandResult(
                argv=["ss", "-H", "-tulpn"], returncode=0, stdout=unpriv_ss
            ),
            ("ufw", "status", "verbose"): CommandResult(
                argv=["ufw", "status", "verbose"],
                returncode=1,
                stderr="ERROR: You need to be root to run this script\n",
            ),
        }
    )
    ctx = make_test_context(runner=runner, is_root=False, effective_user="ops", sudo_user=None)
    finding = rule.detect(ctx)
    assert finding is not None
    # Unverified firewall must NOT downgrade severity to medium or safe.
    assert finding.severity == "high"
    assert any("ss -H -tulpn" in note for note in finding.permission_notes)
    assert any("ufw status verbose" in note for note in finding.permission_notes)

    calls_before = len(runner.calls)
    safety = FakeSafetyManager()
    apply_res = rule.apply(ctx, finding, safety, allow_no_watchdog=True)
    assert apply_res.success is False
    assert apply_res.error is not None
    assert "manual remediation" in apply_res.error.lower()
    assert safety.events == []
    assert len(runner.calls) == calls_before

    rb_res = rule.rollback("20261126T000000Z-11112222", safety)
    assert rb_res.success is False
    assert rb_res.error is not None
    assert "manual remediation" in rb_res.error.lower()
    assert safety.events == []


def test_loopback_listeners_are_skipped_without_docker() -> None:
    rule = ExposedServicesRule()
    ss_loopback_only = (
        'tcp LISTEN 0 4096 127.0.0.1:5432 0.0.0.0:* users:(("postgres",pid=2100,fd=6))\n'
        'tcp LISTEN 0 511 [::1]:6379 [::]:* users:(("redis-server",pid=2200,fd=6))\n'
        'tcp LISTEN 0 128 127.0.0.1:2375 0.0.0.0:* users:(("dockerd",pid=900,fd=8))\n'
    )
    ctx = make_test_context(
        runner=FakeCommandRunner(
            responses={
                ("ss", "-H", "-tulpn"): CommandResult(
                    argv=["ss", "-H", "-tulpn"], returncode=0, stdout=ss_loopback_only
                ),
            }
        )
    )
    assert rule.detect(ctx) is None


def test_firewall_protection_unverified_path_stays_high() -> None:
    rule = ExposedServicesRule()
    ss_redis = 'tcp LISTEN 0 511 [::]:6379 [::]:* users:(("redis-server",pid=2200,fd=6))\n'

    # 1. Active firewalld without default-deny proof -> firewall_protection_unverified -> high.
    ctx_fwd = make_test_context(
        runner=FakeCommandRunner(
            responses={
                ("ss", "-H", "-tulpn"): CommandResult(
                    argv=["ss", "-H", "-tulpn"], returncode=0, stdout=ss_redis
                ),
                ("firewall-cmd", "--state"): CommandResult(
                    argv=["firewall-cmd", "--state"], returncode=0, stdout="running\n"
                ),
                ("firewall-cmd", "--get-active-zones"): CommandResult(
                    argv=["firewall-cmd", "--get-active-zones"],
                    returncode=0,
                    stdout="public\n  interfaces: eth0\n",
                ),
            }
        )
    )
    f_fwd = rule.detect(ctx_fwd)
    assert f_fwd is not None
    assert f_fwd.severity == "high"
    svc = f_fwd.metadata["exposed_services"][0]
    assert svc["address"] == "::"
    assert svc["family"] == "ipv6"
    assert svc["firewall_assessment"] == "firewall_protection_unverified"
    assert svc["severity"] == "high"

    # 2. Active UFW with Default: allow (incoming) -> firewall_protection_unverified -> high.
    ufw_default_allow = (
        "Status: active\nDefault: allow (incoming), allow (outgoing), disabled (routed)\n"
    )
    ctx_allow = make_test_context(
        runner=FakeCommandRunner(
            responses={
                ("ss", "-H", "-tulpn"): CommandResult(
                    argv=["ss", "-H", "-tulpn"], returncode=0, stdout=ss_redis
                ),
                ("ufw", "status", "verbose"): CommandResult(
                    argv=["ufw", "status", "verbose"], returncode=0, stdout=ufw_default_allow
                ),
            }
        )
    )
    f_allow = rule.detect(ctx_allow)
    assert f_allow is not None
    assert f_allow.severity == "high"
    assert f_allow.metadata["exposed_services"][0]["firewall_assessment"] == (
        "firewall_protection_unverified"
    )


def test_docker_dedup_uses_wildcard_address_port_protocol_only() -> None:
    import json

    rule = ExposedServicesRule()
    # Docker binds:
    # - 127.0.0.1:6379 (loopback) -> must NOT hide host listener on 0.0.0.0:6379.
    # - 192.0.2.10:3306 (address-specific) -> must NOT hide host listener on 0.0.0.0:3306.
    # - 0.0.0.0:5432 (IPv4 wildcard only) -> skips 0.0.0.0:5432 but NOT [::]:5432.
    ps_text = (
        '{"ID":"c1","Image":"redis:7","Names":"c-redis"}\n'
        '{"ID":"c2","Image":"mysql:8","Names":"c-mysql"}\n'
        '{"ID":"c3","Image":"postgres:16","Names":"c-pg"}\n'
    )
    inspect_text = json.dumps(
        [
            {
                "Id": "c1",
                "Name": "/c-redis",
                "Config": {"Image": "redis:7", "Labels": {}},
                "NetworkSettings": {
                    "Ports": {"6379/tcp": [{"HostIp": "127.0.0.1", "HostPort": "6379"}]}
                },
            },
            {
                "Id": "c2",
                "Name": "/c-mysql",
                "Config": {"Image": "mysql:8", "Labels": {}},
                "NetworkSettings": {
                    "Ports": {"3306/tcp": [{"HostIp": "192.0.2.10", "HostPort": "3306"}]}
                },
            },
            {
                "Id": "c3",
                "Name": "/c-pg",
                "Config": {"Image": "postgres:16", "Labels": {}},
                "NetworkSettings": {
                    "Ports": {"5432/tcp": [{"HostIp": "0.0.0.0", "HostPort": "5432"}]}
                },
            },
        ]
    )
    ss_listeners = (
        'tcp LISTEN 0 511 0.0.0.0:6379 0.0.0.0:* users:(("custom-srv",pid=3001,fd=4))\n'
        'tcp LISTEN 0 511 0.0.0.0:3306 0.0.0.0:* users:(("mysqld",pid=3002,fd=4))\n'
        'tcp LISTEN 0 511 0.0.0.0:5432 0.0.0.0:* users:(("postgres",pid=3003,fd=4))\n'
        'tcp LISTEN 0 511 [::]:5432 [::]:* users:(("postgres",pid=3003,fd=5))\n'
    )
    ctx = make_test_context(
        runner=FakeCommandRunner(
            responses={
                ("ss", "-H", "-tulpn"): CommandResult(
                    argv=["ss", "-H", "-tulpn"], returncode=0, stdout=ss_listeners
                ),
                ("docker", "ps", "--format", "{{json .}}"): CommandResult(
                    argv=["docker", "ps", "--format", "{{json .}}"],
                    returncode=0,
                    stdout=ps_text,
                ),
                ("docker", "inspect", "c1", "c2", "c3"): CommandResult(
                    argv=["docker", "inspect", "c1", "c2", "c3"],
                    returncode=0,
                    stdout=inspect_text,
                ),
            }
        )
    )
    finding = rule.detect(ctx)
    assert finding is not None
    found = {(s["address"], s["port"], s["protocol"]) for s in finding.metadata["exposed_services"]}
    # 0.0.0.0:5432 is skipped (matches Docker IPv4 wildcard), while 0.0.0.0:6379, 0.0.0.0:3306,
    # and [::]:5432 remain reported.
    assert found == {
        ("0.0.0.0", 6379, "tcp"),
        ("0.0.0.0", 3306, "tcp"),
        ("::", 5432, "tcp"),
    }


def test_ufw_app_profiles_source_only_and_unresolved_rules_affect_severity_and_evidence() -> None:
    rule = ExposedServicesRule()
    ss_out = (
        'tcp LISTEN 0 511 0.0.0.0:5432 0.0.0.0:* users:(("postgres",pid=2100,fd=6))\n'
        'tcp LISTEN 0 511 0.0.0.0:6379 0.0.0.0:* users:(("redis-server",pid=2200,fd=6))\n'
    )

    # 1. Real ufw 0.36.2 verbose output with source-only rule `Anywhere ALLOW IN 203.0.113.0/24`:
    # both 5432 and 6379 are high, evidence records source_restriction=203.0.113.0/24, and
    # `ufw app info` is never called for `22/tcp (OpenSSH)`.
    runner_src = FakeCommandRunner(
        responses={
            ("ss", "-H", "-tulpn"): CommandResult(
                argv=["ss", "-H", "-tulpn"], returncode=0, stdout=ss_out
            ),
            ("ufw", "status", "verbose"): CommandResult(
                argv=["ufw", "status", "verbose"],
                returncode=0,
                stdout=read_fixture("ufw_status_profiles_and_source.txt"),
            ),
        }
    )
    f_src = rule.detect(make_test_context(runner=runner_src))
    assert f_src is not None
    assert f_src.severity == "high"
    assert not any(call[:3] == ["ufw", "app", "info"] for call in runner_src.calls)
    by_port = {s["port"]: s for s in f_src.metadata["exposed_services"]}
    assert by_port[6379]["severity"] == "high"
    assert by_port[6379]["firewall_assessment"] == "ufw_source_only_allow"
    assert "203.0.113.0/24" in by_port[6379]["ufw_source_restrictions"]
    assert any("source_restriction=203.0.113.0/24" in str(ev.value) for ev in f_src.evidence)

    # 2. Same real ufw 0.36.2 verbose fixture with the source-only lines removed:
    # only 22/tcp, 80,443/tcp, and 60000:61000/udp are allowed, so a native listener on
    # 0.0.0.0:5432 is medium (default deny, no allow), NOT high.
    no_source_verbose = "\n".join(
        line
        for line in read_fixture("ufw_status_profiles_and_source.txt").splitlines()
        if not line.lstrip().startswith("Anywhere")
    )
    ss_pg_only = 'tcp LISTEN 0 511 0.0.0.0:5432 0.0.0.0:* users:(("postgres",pid=2100,fd=6))\n'
    ctx_closed_pg = make_test_context(
        runner=FakeCommandRunner(
            responses={
                ("ss", "-H", "-tulpn"): CommandResult(
                    argv=["ss", "-H", "-tulpn"], returncode=0, stdout=ss_pg_only
                ),
                ("ufw", "status", "verbose"): CommandResult(
                    argv=["ufw", "status", "verbose"], returncode=0, stdout=no_source_verbose
                ),
            }
        )
    )
    f_closed_pg = rule.detect(ctx_closed_pg)
    assert f_closed_pg is not None
    assert f_closed_pg.severity == "medium"
    assert f_closed_pg.metadata["ufw_unresolved_rules"] == []
    assert f_closed_pg.metadata["exposed_services"][0]["firewall_assessment"] == (
        "firewall_default_deny_no_allow_rule"
    )

    # 3. Bare app profile (non-verbose form) resolved via `ufw app info` (singular "Port:"):
    # PostgreSQL allowed (high), Redis denied (medium).
    ufw_profile_only = (
        "Status: active\n"
        "Default: deny (incoming), allow (outgoing), disabled (routed)\n\n"
        "To                         Action      From\n"
        "--                         ------      ----\n"
        "PostgreSQL                 ALLOW IN    Anywhere\n"
    )
    ctx_prof = make_test_context(
        runner=FakeCommandRunner(
            responses={
                ("ss", "-H", "-tulpn"): CommandResult(
                    argv=["ss", "-H", "-tulpn"], returncode=0, stdout=ss_out
                ),
                ("ufw", "status", "verbose"): CommandResult(
                    argv=["ufw", "status", "verbose"], returncode=0, stdout=ufw_profile_only
                ),
                ("ufw", "app", "info", "PostgreSQL"): CommandResult(
                    argv=["ufw", "app", "info", "PostgreSQL"],
                    returncode=0,
                    stdout="Profile: PostgreSQL\n\nPort:\n  5432/tcp\n",
                ),
            }
        )
    )
    f_prof = rule.detect(ctx_prof)
    assert f_prof is not None
    by_port_prof = {s["port"]: s for s in f_prof.metadata["exposed_services"]}
    assert by_port_prof[5432]["severity"] == "high"
    assert by_port_prof[5432]["firewall_assessment"] == "ufw_app_profile_allow"
    assert by_port_prof[5432]["ufw_app_profiles"] == ["PostgreSQL"]
    assert by_port_prof[6379]["severity"] == "medium"

    # 4. Unresolved bare UFW app profile -> severity is NOT downgraded (stays high).
    ufw_unresolved = (
        "Status: active\n"
        "Default: deny (incoming), allow (outgoing), disabled (routed)\n\n"
        "To                         Action      From\n"
        "--                         ------      ----\n"
        "UnknownProfile             ALLOW IN    Anywhere\n"
    )
    ctx_unres = make_test_context(
        runner=FakeCommandRunner(
            responses={
                ("ss", "-H", "-tulpn"): CommandResult(
                    argv=["ss", "-H", "-tulpn"], returncode=0, stdout=ss_out
                ),
                ("ufw", "status", "verbose"): CommandResult(
                    argv=["ufw", "status", "verbose"], returncode=0, stdout=ufw_unresolved
                ),
                ("ufw", "app", "info", "UnknownProfile"): CommandResult(
                    argv=["ufw", "app", "info", "UnknownProfile"],
                    returncode=1,
                    stderr="ERROR: Could not find a profile matching 'UnknownProfile'\n",
                ),
            }
        )
    )
    f_unres = rule.detect(ctx_unres)
    assert f_unres is not None
    assert f_unres.severity == "high"
    assert f_unres.metadata["ufw_unresolved_rules"] == ["UnknownProfile"]
    assert all(
        s["severity"] == "high" and s["firewall_assessment"] == "ufw_unresolved_allow_rule"
        for s in f_unres.metadata["exposed_services"]
    )


def test_nftables_docker_compat_does_not_downgrade_exposed_services_while_drop_policy_does() -> (
    None
):
    rule = ExposedServicesRule()
    ss_redis = 'tcp LISTEN 0 511 0.0.0.0:6379 0.0.0.0:* users:(("redis-server",pid=2200,fd=6))\n'

    ctx_compat = make_test_context(
        runner=FakeCommandRunner(
            responses={
                ("ss", "-H", "-tulpn"): CommandResult(
                    argv=["ss", "-H", "-tulpn"], returncode=0, stdout=ss_redis
                ),
                ("nft", "list", "ruleset"): CommandResult(
                    argv=["nft", "list", "ruleset"],
                    returncode=0,
                    stdout=read_fixture("nft_docker_compat_accept.txt"),
                ),
            }
        )
    )
    f_compat = rule.detect(ctx_compat)
    assert f_compat is not None
    assert f_compat.severity == "high"
    assert f_compat.metadata["active_firewalls"] == []
    assert f_compat.metadata["nftables_raw"]["input_policy"] == "accept"
    assert any(ev.label == "nftables_raw_facts" for ev in f_compat.evidence)

    ctx_drop = make_test_context(
        runner=FakeCommandRunner(
            responses={
                ("ss", "-H", "-tulpn"): CommandResult(
                    argv=["ss", "-H", "-tulpn"], returncode=0, stdout=ss_redis
                ),
                ("nft", "list", "ruleset"): CommandResult(
                    argv=["nft", "list", "ruleset"],
                    returncode=0,
                    stdout=read_fixture("nft_input_drop.txt"),
                ),
            }
        )
    )
    f_drop = rule.detect(ctx_drop)
    assert f_drop is not None
    assert f_drop.severity == "medium"
    assert f_drop.metadata["active_firewalls"] == ["nftables"]
