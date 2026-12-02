import json

from conftest import (
    FakeCommandRunner,
    FakeFileSystem,
    FakeSafetyManager,
    make_test_context,
    read_fixture,
)
from wargline.core.models import CommandResult
from wargline.rules.docker_ufw_bypass import DockerBypassRule


def _docker_primary_responses(
    *,
    ufw_fixture: str = "ufw_status_active.txt",
    inspect_json: str | None = None,
    ps_jsonl: str | None = None,
) -> dict[tuple[str, ...], CommandResult]:
    ps_text = read_fixture("docker_ps_sample.jsonl") if ps_jsonl is None else ps_jsonl
    inspect_text = (
        read_fixture("docker_inspect_sample.json") if inspect_json is None else inspect_json
    )
    ids = [json.loads(line)["ID"] for line in ps_text.splitlines() if line.strip()]
    responses: dict[tuple[str, ...], CommandResult] = {
        ("ufw", "status", "verbose"): CommandResult(
            argv=["ufw", "status", "verbose"],
            returncode=0,
            stdout=read_fixture(ufw_fixture),
        ),
        ("docker", "ps", "--format", "{{json .}}"): CommandResult(
            argv=["docker", "ps", "--format", "{{json .}}"],
            returncode=0,
            stdout=ps_text,
        ),
        ("ip", "-j", "addr"): CommandResult(
            argv=["ip", "-j", "addr"],
            returncode=0,
            stdout=read_fixture("ip_addr_vpn.json"),
        ),
    }
    if ids:
        responses[("docker", "inspect", *ids)] = CommandResult(
            argv=["docker", "inspect", *ids],
            returncode=0,
            stdout=inspect_text,
        )
    return responses


def test_detect_critical_for_high_risk_port_with_ufw_and_compose_diff_preview() -> None:
    rule = DockerBypassRule()
    runner = FakeCommandRunner(responses=_docker_primary_responses())
    fs = FakeFileSystem(files={"/srv/app/compose.yaml": read_fixture("compose_wildcard.yaml")})
    ctx = make_test_context(runner=runner, fs=fs)

    finding = rule.detect(ctx)
    assert finding is not None
    assert finding.rule_id == "firewall.docker_bypass"
    assert finding.layer == "network"
    assert finding.mitre_attack == ["T1190", "T1562.004"]
    # 5432 (PostgreSQL) is in high_risk_ports.yaml -> critical.
    assert finding.severity == "critical"
    assert finding.metadata["exposure_label"] == "firewall_bypassed"
    assert finding.metadata["firewall_backend"] == "iptables"
    assert finding.metadata["docker_source"] == "docker_cli"
    assert finding.metadata["active_firewalls"] == ["ufw"]

    # Service naming says "port 5432 (commonly PostgreSQL", never "service=".
    ev_values = [str(ev.value) for ev in finding.evidence]
    assert any("port 5432 (commonly PostgreSQL" in val for val in ev_values)
    assert all("service=" not in val for val in ev_values)

    # Loopback-only app-cache-1 (127.0.0.1:6379) must NOT be included.
    exposed_names = {item["container_name"] for item in finding.metadata["exposed_ports"]}
    assert exposed_names == {"app-db-1", "app-web-1"}

    explanation = rule.explain(finding, lang="en")
    assert explanation.rule_id == "firewall.docker_bypass"
    assert "PREROUTING" in explanation.risk
    assert "firewalld" in explanation.risk
    assert "app-db-1" in explanation.evidence_summary

    preview = rule.preview(ctx, finding)
    assert preview.blocked is True
    assert preview.block_reason is not None
    assert "Manual remediation" in preview.block_reason
    assert preview.file_operations == []
    assert preview.command_argvs == []

    # Suggested compose diff rewrites wildcard ports to 127.0.0.1 while keeping loopback intact.
    assert len(preview.file_diffs) == 1
    diff_text = preview.file_diffs[0].unified_diff
    assert preview.file_diffs[0].path == "/srv/app/compose.yaml"
    assert '-      - "5432:5432"' in diff_text
    assert '+      - "127.0.0.1:5432:5432"' in diff_text
    assert '-      - "0.0.0.0:8080:80"' in diff_text
    assert '+      - "127.0.0.1:8080:80"' in diff_text
    assert "6379:6379" not in diff_text

    # iptables backend emits DOCKER-USER rules using conntrack --ctorigdstport --ctdir ORIGINAL.
    assert any(
        "iptables -I DOCKER-USER" in cmd
        and "-m conntrack --ctorigdstport 5432 --ctdir ORIGINAL" in cmd
        for cmd in preview.commands
    )
    assert any(
        "ip6tables -I DOCKER-USER" in cmd
        and "-m conntrack --ctorigdstport 5432 --ctdir ORIGINAL" in cmd
        for cmd in preview.commands
    )
    assert any(
        "iptables -I DOCKER-USER" in cmd
        and "-m conntrack --ctorigdstport 8080 --ctdir ORIGINAL" in cmd
        for cmd in preview.commands
    )


def test_detect_high_severity_non_high_risk_and_text_guidance_when_compose_unreadable() -> None:
    rule = DockerBypassRule()
    ps_web = (
        '{"ID":"c3d4e5f60718","Image":"nginx:1.27-alpine","Names":"app-web-1",'
        '"Ports":"0.0.0.0:8080->80/tcp"}\n'
    )
    inspect_web = json.dumps(
        [
            {
                "Id": "c3d4e5f60718",
                "Name": "/app-web-1",
                "Config": {
                    "Image": "nginx:1.27-alpine",
                    "Labels": {"com.docker.compose.project.config_files": "/srv/app/compose.yaml"},
                },
                "NetworkSettings": {
                    "Ports": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]}
                },
            }
        ]
    )
    runner = FakeCommandRunner(
        responses=_docker_primary_responses(ps_jsonl=ps_web, inspect_json=inspect_web)
    )
    fs = FakeFileSystem(unreadable={"/srv/app/compose.yaml"})
    ctx = make_test_context(runner=runner, fs=fs)

    finding = rule.detect(ctx)
    assert finding is not None
    assert finding.severity == "high"

    preview = rule.preview(ctx, finding)
    assert preview.blocked is True
    assert preview.file_diffs == []
    assert any("127.0.0.1:8080:80" in w for w in preview.warnings)
    assert any("tailscale0" in w and "198.51.100.42:8080:80" in w for w in preview.warnings)


def test_detect_with_firewalld_docker_zone() -> None:
    rule = DockerBypassRule()
    responses = _docker_primary_responses(ufw_fixture="ufw_status_inactive.txt")
    responses.update(
        {
            ("firewall-cmd", "--state"): CommandResult(
                argv=["firewall-cmd", "--state"], returncode=0, stdout="running\n"
            ),
            ("firewall-cmd", "--get-active-zones"): CommandResult(
                argv=["firewall-cmd", "--get-active-zones"],
                returncode=0,
                stdout=read_fixture("firewalld_active_zones_docker.txt"),
            ),
            ("firewall-cmd", "--get-zones"): CommandResult(
                argv=["firewall-cmd", "--get-zones"],
                returncode=0,
                stdout="block docker public\n",
            ),
        }
    )
    ctx = make_test_context(runner=FakeCommandRunner(responses=responses))

    finding = rule.detect(ctx)
    assert finding is not None
    assert finding.metadata["active_firewalls"] == ["firewalld"]
    assert finding.metadata["firewalld_docker_zone"] is True
    assert any(ev.label == "firewalld_docker_zone" and ev.value is True for ev in finding.evidence)


def test_returns_none_for_loopback_only_bindings_and_reports_no_host_firewall_cases() -> None:
    rule = DockerBypassRule()

    # 1. Active UFW, container binds 127.0.0.1 only -> compliant (None).
    ps_lo = '{"ID":"b2c3d4e5f607","Image":"redis:7-alpine","Names":"app-cache-1"}\n'
    inspect_lo = json.dumps(
        [
            {
                "Id": "b2c3d4e5f607",
                "Name": "/app-cache-1",
                "Config": {"Image": "redis:7-alpine", "Labels": {}},
                "NetworkSettings": {
                    "Ports": {"6379/tcp": [{"HostIp": "127.0.0.1", "HostPort": "6379"}]}
                },
            }
        ]
    )
    ctx_lo = make_test_context(
        runner=FakeCommandRunner(
            responses=_docker_primary_responses(ps_jsonl=ps_lo, inspect_json=inspect_lo)
        )
    )
    assert rule.detect(ctx_lo) is None

    # 2. UFW installed but inactive -> Finding labeled `no_host_firewall` (not None).
    ctx_ufw_inactive = make_test_context(
        runner=FakeCommandRunner(
            responses=_docker_primary_responses(ufw_fixture="ufw_status_inactive.txt")
        )
    )
    f_inactive = rule.detect(ctx_ufw_inactive)
    assert f_inactive is not None
    assert f_inactive.severity == "critical"
    assert f_inactive.metadata["exposure_label"] == "no_host_firewall"
    assert f_inactive.metadata["active_firewalls"] == []
    assert all(
        item["exposure_label"] == "no_host_firewall"
        for item in f_inactive.metadata["exposed_ports"]
    )

    # 3. No firewall installed at all (ufw, firewalld, nft all not_found) -> `no_host_firewall`.
    no_fw_responses = {
        k: v for k, v in _docker_primary_responses().items() if k != ("ufw", "status", "verbose")
    }
    f_no_fw = rule.detect(make_test_context(runner=FakeCommandRunner(responses=no_fw_responses)))
    assert f_no_fw is not None
    assert f_no_fw.severity == "critical"
    assert f_no_fw.metadata["exposure_label"] == "no_host_firewall"
    assert f_no_fw.metadata["active_firewalls"] == []

    # 4. UFW not installed + Docker iptables-nft compat tables (policy accept) -> NOT a firewall.
    compat_responses = dict(no_fw_responses)
    compat_responses[("nft", "list", "ruleset")] = CommandResult(
        argv=["nft", "list", "ruleset"],
        returncode=0,
        stdout=read_fixture("nft_docker_compat_accept.txt"),
    )
    f_compat = rule.detect(make_test_context(runner=FakeCommandRunner(responses=compat_responses)))
    assert f_compat is not None
    assert f_compat.metadata["exposure_label"] == "no_host_firewall"
    assert f_compat.metadata["active_firewalls"] == []
    assert f_compat.metadata["nftables_raw"]["tables_present"] is True
    assert f_compat.metadata["nftables_raw"]["input_policy"] == "accept"
    assert any(ev.label == "nftables_raw_facts" for ev in f_compat.evidence)

    # 5. Real nftables input drop policy -> counts as active firewall (`firewall_bypassed`).
    nft_drop_responses = dict(no_fw_responses)
    nft_drop_responses[("nft", "list", "ruleset")] = CommandResult(
        argv=["nft", "list", "ruleset"],
        returncode=0,
        stdout=read_fixture("nft_input_drop.txt"),
    )
    f_nft_drop = rule.detect(
        make_test_context(runner=FakeCommandRunner(responses=nft_drop_responses))
    )
    assert f_nft_drop is not None
    assert f_nft_drop.metadata["exposure_label"] == "firewall_bypassed"
    assert f_nft_drop.metadata["active_firewalls"] == ["nftables"]

    # 6. Userland-proxy disabled (no docker-proxy listener in ss; docker ps/inspect only).
    userland_off_responses = dict(_docker_primary_responses())
    userland_off_responses[("ss", "-H", "-tulpn")] = CommandResult(
        argv=["ss", "-H", "-tulpn"],
        returncode=0,
        stdout='tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1012,fd=3))\n',
    )
    f_no_proxy = rule.detect(
        make_test_context(runner=FakeCommandRunner(responses=userland_off_responses))
    )
    assert f_no_proxy is not None
    assert f_no_proxy.metadata["docker_source"] == "docker_cli"
    assert f_no_proxy.metadata["exposure_label"] == "firewall_bypassed"
    assert f_no_proxy.severity == "critical"


def test_nftables_backend_never_reports_safe_from_empty_iptables_and_omits_docker_user() -> None:
    rule = DockerBypassRule()
    fs_nft = FakeFileSystem(
        files={
            "/etc/docker/daemon.json": read_fixture("daemon_nftables.json"),
            "/srv/app/compose.yaml": read_fixture("compose_wildcard.yaml"),
        }
    )

    # Case 1: Docker CLI available, iptables empty -> Finding + nftables guidance, no DOCKER-USER.
    responses_cli = _docker_primary_responses()
    responses_cli[("iptables", "-t", "nat", "-S", "DOCKER")] = CommandResult(
        argv=["iptables", "-t", "nat", "-S", "DOCKER"], returncode=0, stdout=""
    )
    ctx_cli = make_test_context(runner=FakeCommandRunner(responses=responses_cli), fs=fs_nft)
    finding_cli = rule.detect(ctx_cli)
    assert finding_cli is not None
    assert finding_cli.severity == "critical"
    assert finding_cli.metadata["firewall_backend"] == "nftables"

    preview_cli = rule.preview(ctx_cli, finding_cli)
    assert preview_cli.blocked is True
    assert preview_cli.commands == []
    assert all("DOCKER-USER" not in cmd for cmd in preview_cli.commands)
    assert all("DOCKER-USER" not in w for w in preview_cli.warnings)
    assert any("nftables" in w.lower() and "table" in w.lower() for w in preview_cli.warnings)

    # Case 2: Docker CLI unavailable AND iptables returns empty -> must NOT return None ("safe").
    runner_empty_ipt = FakeCommandRunner(
        responses={
            ("ufw", "status", "verbose"): CommandResult(
                argv=["ufw", "status", "verbose"],
                returncode=0,
                stdout=read_fixture("ufw_status_active.txt"),
            ),
            ("docker", "ps", "--format", "{{json .}}"): CommandResult(
                argv=["docker", "ps", "--format", "{{json .}}"],
                returncode=1,
                stderr="permission denied while trying to connect to the Docker daemon socket\n",
                permission_denied=True,
            ),
            ("iptables", "-t", "nat", "-S", "DOCKER"): CommandResult(
                argv=["iptables", "-t", "nat", "-S", "DOCKER"],
                returncode=0,
                stdout="",
            ),
        }
    )
    ctx_unverified = make_test_context(runner=runner_empty_ipt, fs=fs_nft, is_root=False)
    finding_unverified = rule.detect(ctx_unverified)
    assert finding_unverified is not None
    assert finding_unverified.metadata["firewall_backend"] == "nftables"
    assert finding_unverified.metadata["unverified_nftables_backend"] is True
    assert any("permission denied" in n.lower() for n in finding_unverified.permission_notes)


def test_fallback_to_iptables_and_docker_proxy_records_source_note() -> None:
    rule = DockerBypassRule()
    # Fallback 1: iptables -t nat -S DOCKER
    runner_ipt = FakeCommandRunner(
        responses={
            ("ufw", "status", "verbose"): CommandResult(
                argv=["ufw", "status", "verbose"],
                returncode=0,
                stdout=read_fixture("ufw_status_active.txt"),
            ),
            ("iptables", "-t", "nat", "-S", "DOCKER"): CommandResult(
                argv=["iptables", "-t", "nat", "-S", "DOCKER"],
                returncode=0,
                stdout=read_fixture("iptables_nat_docker.txt"),
            ),
        }
    )
    finding_ipt = rule.detect(make_test_context(runner=runner_ipt))
    assert finding_ipt is not None
    assert finding_ipt.metadata["docker_source"] == "iptables_nat_docker"
    assert finding_ipt.severity == "critical"  # 5432 is in iptables_nat_docker.txt
    assert any("iptables -t nat -S DOCKER" in n for n in finding_ipt.permission_notes)

    # Fallback 2: docker-proxy listeners from netinfo
    runner_proxy = FakeCommandRunner(
        responses={
            ("ufw", "status", "verbose"): CommandResult(
                argv=["ufw", "status", "verbose"],
                returncode=0,
                stdout=read_fixture("ufw_status_active.txt"),
            ),
            ("ss", "-H", "-tulpn"): CommandResult(
                argv=["ss", "-H", "-tulpn"],
                returncode=0,
                stdout=read_fixture("ss_tulpn_sample.txt"),
            ),
        }
    )
    finding_proxy = rule.detect(make_test_context(runner=runner_proxy))
    assert finding_proxy is not None
    assert finding_proxy.metadata["docker_source"] == "docker_proxy"
    assert finding_proxy.severity == "high"  # 8080 is non-high-risk
    assert any("docker-proxy" in n for n in finding_proxy.permission_notes)


def test_apply_and_rollback_refuse_and_never_mutate() -> None:
    rule = DockerBypassRule()
    runner = FakeCommandRunner(responses=_docker_primary_responses())
    ctx = make_test_context(runner=runner)
    finding = rule.detect(ctx)
    assert finding is not None

    calls_before = len(runner.calls)
    safety = FakeSafetyManager()

    apply_res = rule.apply(ctx, finding, safety, allow_no_watchdog=True)
    assert apply_res.success is False
    assert apply_res.error is not None
    assert "manual remediation" in apply_res.error.lower()
    assert safety.events == []
    assert safety.written_files == {}
    assert len(runner.calls) == calls_before

    rb_res = rule.rollback("20261126T000000Z-abcd1234", safety)
    assert rb_res.success is False
    assert rb_res.error is not None
    assert "manual remediation" in rb_res.error.lower()
    assert safety.events == []


def test_docker_user_conntrack_drop_mitigates_matching_port_only() -> None:
    rule = DockerBypassRule()
    # 1. Both 8080 (app-web-1) and 5432 (app-db-1) published; DOCKER-USER drops 8080 only.
    responses = _docker_primary_responses()
    responses[("iptables", "-S", "DOCKER-USER")] = CommandResult(
        argv=["iptables", "-S", "DOCKER-USER"],
        returncode=0,
        stdout=(
            "-N DOCKER-USER\n"
            "-A DOCKER-USER -i eth0 -p tcp -m conntrack --ctorigdstport 8080 "
            "--ctdir ORIGINAL -j DROP\n"
            "-A DOCKER-USER -j RETURN\n"
        ),
    )
    finding = rule.detect(make_test_context(runner=FakeCommandRunner(responses=responses)))
    assert finding is not None
    assert finding.severity == "critical"
    assert finding.metadata["exposure_label"] == "firewall_bypassed"

    by_port = {
        (item["host_ip"], item["host_port"]): item for item in finding.metadata["exposed_ports"]
    }
    assert by_port[("0.0.0.0", 8080)]["exposure_label"] == "mitigated"
    assert by_port[("0.0.0.0", 5432)]["exposure_label"] == "firewall_bypassed"

    # 2. Only 8080 published and mitigated -> severity info, label mitigated.
    ps_8080 = (
        '{"ID":"c3d4e5f60718","Image":"nginx:1.27-alpine","Names":"app-web-1",'
        '"Ports":"0.0.0.0:8080->80/tcp"}\n'
    )
    inspect_8080 = json.dumps(
        [
            {
                "Id": "c3d4e5f60718",
                "Name": "/app-web-1",
                "Config": {"Image": "nginx:1.27-alpine", "Labels": {}},
                "NetworkSettings": {
                    "Ports": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]}
                },
            }
        ]
    )
    resp_only_8080 = _docker_primary_responses(ps_jsonl=ps_8080, inspect_json=inspect_8080)
    resp_only_8080[("iptables", "-S", "DOCKER-USER")] = responses[("iptables", "-S", "DOCKER-USER")]
    finding_mit = rule.detect(make_test_context(runner=FakeCommandRunner(responses=resp_only_8080)))
    assert finding_mit is not None
    assert finding_mit.severity == "info"
    assert finding_mit.metadata["exposure_label"] == "mitigated"
    assert finding_mit.metadata["exposed_ports"][0]["exposure_label"] == "mitigated"


def test_docker_user_dport_without_conntrack_is_not_mitigation_and_explains_why() -> None:
    rule = DockerBypassRule()
    ps_8080 = (
        '{"ID":"c3d4e5f60718","Image":"nginx:1.27-alpine","Names":"app-web-1",'
        '"Ports":"0.0.0.0:8080->80/tcp"}\n'
    )
    inspect_8080 = json.dumps(
        [
            {
                "Id": "c3d4e5f60718",
                "Name": "/app-web-1",
                "Config": {"Image": "nginx:1.27-alpine", "Labels": {}},
                "NetworkSettings": {
                    "Ports": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]}
                },
            }
        ]
    )
    responses = _docker_primary_responses(ps_jsonl=ps_8080, inspect_json=inspect_8080)
    responses[("iptables", "-S", "DOCKER-USER")] = CommandResult(
        argv=["iptables", "-S", "DOCKER-USER"],
        returncode=0,
        stdout=(
            "-N DOCKER-USER\n"
            "-A DOCKER-USER -i eth0 -p tcp -m tcp --dport 8080 -j DROP\n"
            "-A DOCKER-USER -j RETURN\n"
        ),
    )
    finding = rule.detect(make_test_context(runner=FakeCommandRunner(responses=responses)))
    assert finding is not None
    assert finding.severity == "high"
    assert finding.metadata["exposure_label"] == "firewall_bypassed"
    ev_texts = [str(ev.value).lower() for ev in finding.evidence]
    assert any("dnat" in text and "ctorigdstport" in text for text in ev_texts)


def test_docker_user_conntrack_reject_mitigates_and_ipv6_handled_separately() -> None:
    rule = DockerBypassRule()
    ps_dual = (
        '{"ID":"c3d4e5f60718","Image":"nginx:1.27-alpine","Names":"app-web-1",'
        '"Ports":"0.0.0.0:8080->80/tcp, [::]:8080->80/tcp"}\n'
    )
    inspect_dual = json.dumps(
        [
            {
                "Id": "c3d4e5f60718",
                "Name": "/app-web-1",
                "Config": {"Image": "nginx:1.27-alpine", "Labels": {}},
                "NetworkSettings": {
                    "Ports": {
                        "80/tcp": [
                            {"HostIp": "0.0.0.0", "HostPort": "8080"},
                            {"HostIp": "::", "HostPort": "8080"},
                        ]
                    }
                },
            }
        ]
    )
    responses = _docker_primary_responses(ps_jsonl=ps_dual, inspect_json=inspect_dual)
    responses[("iptables", "-S", "DOCKER-USER")] = CommandResult(
        argv=["iptables", "-S", "DOCKER-USER"],
        returncode=0,
        stdout=(
            "-N DOCKER-USER\n"
            "-A DOCKER-USER -i eth0 -p tcp -m conntrack --ctorigdstport 8080 --ctdir ORIGINAL "
            "-j REJECT --reject-with icmp-port-unreachable\n"
            "-A DOCKER-USER -j RETURN\n"
        ),
    )
    responses[("ip6tables", "-S", "DOCKER-USER")] = CommandResult(
        argv=["ip6tables", "-S", "DOCKER-USER"],
        returncode=0,
        stdout="-N DOCKER-USER\n-A DOCKER-USER -j RETURN\n",
    )

    finding_v4_only = rule.detect(make_test_context(runner=FakeCommandRunner(responses=responses)))
    assert finding_v4_only is not None
    assert finding_v4_only.severity == "high"
    assert finding_v4_only.metadata["exposure_label"] == "firewall_bypassed"
    by_ip = {item["host_ip"]: item for item in finding_v4_only.metadata["exposed_ports"]}
    assert by_ip["0.0.0.0"]["exposure_label"] == "mitigated"
    assert by_ip["::"]["exposure_label"] == "firewall_bypassed"

    # Now add matching ip6tables DOCKER-USER REJECT rule -> both families mitigated (info).
    responses[("ip6tables", "-S", "DOCKER-USER")] = CommandResult(
        argv=["ip6tables", "-S", "DOCKER-USER"],
        returncode=0,
        stdout=(
            "-N DOCKER-USER\n"
            "-A DOCKER-USER -i eth0 -p tcp -m conntrack --ctorigdstport 8080 --ctdir ORIGINAL "
            "-j REJECT --reject-with icmp6-port-unreachable\n"
            "-A DOCKER-USER -j RETURN\n"
        ),
    )
    finding_both = rule.detect(make_test_context(runner=FakeCommandRunner(responses=responses)))
    assert finding_both is not None
    assert finding_both.severity == "info"
    assert finding_both.metadata["exposure_label"] == "mitigated"
    assert all(
        item["exposure_label"] == "mitigated" for item in finding_both.metadata["exposed_ports"]
    )


def test_nftables_forward_chain_before_docker_mitigates_port() -> None:
    rule = DockerBypassRule()
    fs_nft = FakeFileSystem(files={"/etc/docker/daemon.json": read_fixture("daemon_nftables.json")})
    ps_8080 = (
        '{"ID":"c3d4e5f60718","Image":"nginx:1.27-alpine","Names":"app-web-1",'
        '"Ports":"0.0.0.0:8080->80/tcp"}\n'
    )
    inspect_8080 = json.dumps(
        [
            {
                "Id": "c3d4e5f60718",
                "Name": "/app-web-1",
                "Config": {"Image": "nginx:1.27-alpine", "Labels": {}},
                "NetworkSettings": {
                    "Ports": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]}
                },
            }
        ]
    )
    responses = _docker_primary_responses(ps_jsonl=ps_8080, inspect_json=inspect_8080)
    responses[("nft", "list", "ruleset")] = CommandResult(
        argv=["nft", "list", "ruleset"],
        returncode=0,
        stdout=(
            "table inet filter {\n"
            "  chain docker_guard {\n"
            "    type filter hook forward priority -10; policy accept;\n"
            '    iifname "eth0" meta l4proto tcp ct original proto-dst 8080 drop\n'
            "  }\n"
            "}\n"
            "table ip docker-bridges {\n"
            "  chain filter-FORWARD {\n"
            "    type filter hook forward priority filter; policy accept;\n"
            "  }\n"
            "}\n"
        ),
    )
    finding = rule.detect(
        make_test_context(runner=FakeCommandRunner(responses=responses), fs=fs_nft)
    )
    assert finding is not None
    assert finding.severity == "info"
    assert finding.metadata["exposure_label"] == "mitigated"

    # Using tcp dport without ct original proto-dst is NOT mitigation and explains why.
    responses_partial = dict(responses)
    responses_partial[("nft", "list", "ruleset")] = CommandResult(
        argv=["nft", "list", "ruleset"],
        returncode=0,
        stdout=(
            "table inet filter {\n"
            "  chain docker_guard {\n"
            "    type filter hook forward priority -10; policy accept;\n"
            '    iifname "eth0" tcp dport 8080 drop\n'
            "  }\n"
            "}\n"
        ),
    )
    finding_partial = rule.detect(
        make_test_context(runner=FakeCommandRunner(responses=responses_partial), fs=fs_nft)
    )
    assert finding_partial is not None
    assert finding_partial.severity == "high"
    assert finding_partial.metadata["exposure_label"] == "firewall_bypassed"
    ev_texts = [str(ev.value).lower() for ev in finding_partial.evidence]
    assert any("dnat" in text and "ct original proto-dst" in text for text in ev_texts)


def test_docker_user_rule_order_ctstate_and_interface_scope() -> None:
    rule = DockerBypassRule()
    ps_8080 = (
        '{"ID":"c3d4e5f60718","Image":"nginx:1.27-alpine","Names":"app-web-1",'
        '"Ports":"0.0.0.0:8080->80/tcp"}\n'
    )
    inspect_8080 = json.dumps(
        [
            {
                "Id": "c3d4e5f60718",
                "Name": "/app-web-1",
                "Config": {"Image": "nginx:1.27-alpine", "Labels": {}},
                "NetworkSettings": {
                    "Ports": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]}
                },
            }
        ]
    )

    def _run_with_docker_user(stdout: str) -> object:
        responses = _docker_primary_responses(ps_jsonl=ps_8080, inspect_json=inspect_8080)
        responses[("iptables", "-S", "DOCKER-USER")] = CommandResult(
            argv=["iptables", "-S", "DOCKER-USER"],
            returncode=0,
            stdout=stdout,
        )
        return rule.detect(make_test_context(runner=FakeCommandRunner(responses=responses)))

    # 1. ACCEPT for 8080 before conntrack DROP for 8080 -> NOT mitigated, reason in evidence.
    f_accept_first = _run_with_docker_user(
        "-N DOCKER-USER\n"
        "-A DOCKER-USER -p tcp -m conntrack --ctorigdstport 8080 --ctdir ORIGINAL -j ACCEPT\n"
        "-A DOCKER-USER -i eth0 -p tcp -m conntrack --ctorigdstport 8080 "
        "--ctdir ORIGINAL -j DROP\n"
        "-A DOCKER-USER -j RETURN\n"
    )
    assert f_accept_first is not None
    assert f_accept_first.severity == "high"
    assert f_accept_first.metadata["exposure_label"] == "firewall_bypassed"
    assert any("accept" in str(ev.value).lower() for ev in f_accept_first.evidence)

    # 2. RELATED,ESTABLISHED ACCEPT first, then DROP -> MITIGATED (and names eth0).
    f_rel_est = _run_with_docker_user(
        "-N DOCKER-USER\n"
        "-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n"
        "-A DOCKER-USER -i eth0 -p tcp -m conntrack --ctorigdstport 8080 "
        "--ctdir ORIGINAL -j DROP\n"
        "-A DOCKER-USER -j RETURN\n"
    )
    assert f_rel_est is not None
    assert f_rel_est.severity == "info"
    assert f_rel_est.metadata["exposure_label"] == "mitigated"
    assert f_rel_est.metadata["exposed_ports"][0]["mitigated_interface"] == "eth0"
    assert any("mitigated on eth0" in str(ev.value) for ev in f_rel_est.evidence)

    # 3. -i docker0 DROP (and -i br-*, ! -i eth0) -> NOT mitigation.
    for bad_rule in (
        "-A DOCKER-USER -i docker0 -p tcp -m conntrack --ctorigdstport 8080 "
        "--ctdir ORIGINAL -j DROP\n",
        "-A DOCKER-USER -i br-1234567890ab -p tcp -m conntrack --ctorigdstport 8080 "
        "--ctdir ORIGINAL -j DROP\n",
        "-A DOCKER-USER ! -i eth0 -p tcp -m conntrack --ctorigdstport 8080 "
        "--ctdir ORIGINAL -j DROP\n",
    ):
        f_bad_iface = _run_with_docker_user(f"-N DOCKER-USER\n{bad_rule}-A DOCKER-USER -j RETURN\n")
        assert f_bad_iface is not None
        assert f_bad_iface.severity == "high", f"Expected unmitigated for {bad_rule}"
        assert f_bad_iface.metadata["exposure_label"] == "firewall_bypassed"
