from conftest import FakeCommandRunner, FakeFileSystem, make_test_context, read_fixture
from wargline.core.models import CommandResult
from wargline.core.netinfo import (
    collect_docker_published_ports,
    collect_firewall_state,
    collect_listening_sockets,
    collect_vpn_interfaces,
    detect_docker_firewall_backend,
    load_high_risk_ports,
    parse_nft_ruleset,
    parse_proc_net_table,
    parse_ss_output,
    parse_ufw_app_info,
)


def test_parse_ss_output_normalizes_wildcards_loopback_and_processes() -> None:
    sockets = parse_ss_output(read_fixture("ss_tulpn_sample.txt"))
    by_key = {(s.protocol, s.family, s.address, s.port): s for s in sockets}

    pg4 = by_key[("tcp", "ipv4", "0.0.0.0", 5432)]
    assert pg4.is_wildcard is True
    assert pg4.is_loopback is False
    assert pg4.process_name == "postgres"
    assert pg4.pid == 2100

    pg6 = by_key[("tcp", "ipv6", "::", 5432)]
    assert pg6.is_wildcard is True
    assert pg6.is_loopback is False
    assert pg6.process_name == "postgres"

    redis4 = by_key[("tcp", "ipv4", "127.0.0.1", 6379)]
    assert redis4.is_loopback is True
    assert redis4.is_wildcard is False

    redis6 = by_key[("tcp", "ipv6", "::1", 6379)]
    assert redis6.is_loopback is True
    assert redis6.is_wildcard is False

    ollama = by_key[("tcp", "ipv4", "0.0.0.0", 11434)]
    assert ollama.is_wildcard is True
    assert ollama.raw_address == "*"
    assert ollama.process_name == "ollama"

    memcached = by_key[("udp", "ipv4", "0.0.0.0", 11211)]
    assert memcached.is_wildcard is True
    assert memcached.process_name == "memcached"
    assert memcached.pid == 2500


def test_collect_listening_sockets_unprivileged_adds_permission_note() -> None:
    unpriv_ss = (
        "tcp   LISTEN 0      4096         0.0.0.0:5432           0.0.0.0:*\n"
        "tcp   LISTEN 0      511        127.0.0.1:6379           0.0.0.0:*\n"
    )
    runner = FakeCommandRunner(
        responses={
            ("ss", "-H", "-tulpn"): CommandResult(
                argv=["ss", "-H", "-tulpn"], returncode=0, stdout=unpriv_ss
            )
        }
    )
    ctx = make_test_context(runner=runner, is_root=False, effective_user="ops", sudo_user=None)
    result = collect_listening_sockets(ctx)

    assert result.source == "ss -H -tulpn"
    assert len(result.sockets) == 2
    assert result.sockets[0].process_name is None
    assert any("without root" in note for note in result.permission_notes)


def test_collect_listening_sockets_falls_back_to_proc_net_when_ss_missing() -> None:
    proc_tcp6 = (
        "  sl  local_address                         remote_address                        st\n"
        "   0: 00000000000000000000000000000000:1538 00000000000000000000000000000000:0000 0A\n"
        "   1: 00000000000000000000000001000000:18EB 00000000000000000000000000000000:0000 0A\n"
    )
    proc_udp = "  sl  local_address rem_address   st\n   0: 00000000:2BCB 00000000:0000 07\n"
    fs = FakeFileSystem(
        files={
            "/proc/net/tcp": read_fixture("proc_net_tcp_sample.txt"),
            "/proc/net/tcp6": proc_tcp6,
            "/proc/net/udp": proc_udp,
        }
    )
    ctx = make_test_context(runner=FakeCommandRunner(), fs=fs)
    result = collect_listening_sockets(ctx)

    assert result.source == "/proc/net/*"
    assert any("ss binary not found" in note for note in result.permission_notes)

    by_key = {(s.protocol, s.family, s.address, s.port): s for s in result.sockets}
    # 00000000:1538 -> 0.0.0.0:5432, 0100007F:18EB -> 127.0.0.1:6379,
    # 0A0200C0:2CAA -> 192.0.2.10:11434.
    assert ("tcp", "ipv4", "0.0.0.0", 5432) in by_key
    assert ("tcp", "ipv4", "127.0.0.1", 6379) in by_key
    assert by_key[("tcp", "ipv4", "127.0.0.1", 6379)].is_loopback is True
    assert ("tcp", "ipv4", "192.0.2.10", 11434) in by_key
    # ESTABLISHED port 22 row in proc_net_tcp_sample.txt must be ignored.
    assert not any(s.port == 22 for s in result.sockets)
    # IPv6 wildcards and loopback decoded cleanly.
    assert ("tcp", "ipv6", "::", 5432) in by_key
    assert ("tcp", "ipv6", "::1", 6379) in by_key
    assert by_key[("tcp", "ipv6", "::1", 6379)].is_loopback is True
    # UDP 0x2BCB -> 11211.
    assert ("udp", "ipv4", "0.0.0.0", 11211) in by_key


def test_parse_proc_net_table_ignores_connected_udp_sockets() -> None:
    content = "  sl  local_address rem_address   st\n   0: 00000000:2BCB 0A0200C0:0035 07\n"
    assert parse_proc_net_table(content, protocol="udp", family="ipv4") == []


def test_collect_firewall_state_parses_ufw_firewalld_and_nftables() -> None:
    nft_ruleset = (
        "table inet filter {\n"
        "    chain input {\n"
        "        type filter hook input priority 0; policy drop;\n"
        "    }\n"
        "}\n"
    )
    runner = FakeCommandRunner(
        responses={
            ("ufw", "status", "verbose"): CommandResult(
                argv=["ufw", "status", "verbose"],
                returncode=0,
                stdout=read_fixture("ufw_status_active.txt"),
            ),
            ("firewall-cmd", "--state"): CommandResult(
                argv=["firewall-cmd", "--state"],
                returncode=0,
                stdout="running\n",
            ),
            ("firewall-cmd", "--get-active-zones"): CommandResult(
                argv=["firewall-cmd", "--get-active-zones"],
                returncode=0,
                stdout=read_fixture("firewalld_active_zones_docker.txt"),
            ),
            ("firewall-cmd", "--get-zones"): CommandResult(
                argv=["firewall-cmd", "--get-zones"],
                returncode=0,
                stdout="block dmz docker drop public trusted\n",
            ),
            ("nft", "list", "ruleset"): CommandResult(
                argv=["nft", "list", "ruleset"],
                returncode=0,
                stdout=nft_ruleset,
            ),
        }
    )
    ctx = make_test_context(runner=runner)
    fw = collect_firewall_state(ctx)

    assert fw.ufw.active is True
    assert fw.ufw.default_incoming == "deny"
    assert fw.ufw.allows_port(5432, "tcp") is True
    assert fw.ufw.allows_port(6379, "tcp") is False
    assert fw.firewalld.active is True
    assert fw.firewalld.docker_zone_present is True
    assert "docker" in fw.firewalld.active_zones
    assert fw.nftables.active is True
    assert fw.nftables.has_input_hook is True
    assert fw.nftables.input_policy == "drop"
    assert fw.active_firewalls == ["ufw", "firewalld", "nftables"]
    assert fw.has_active_host_firewall is True


def test_collect_firewall_state_never_infers_protected_without_evidence() -> None:
    runner = FakeCommandRunner(
        responses={
            ("ufw", "status", "verbose"): CommandResult(
                argv=["ufw", "status", "verbose"],
                returncode=1,
                stderr="ERROR: You need to be root to run this script\n",
            ),
            ("firewall-cmd", "--state"): CommandResult(
                argv=["firewall-cmd", "--state"],
                returncode=252,
                stderr="not running\n",
            ),
            ("nft", "list", "ruleset"): CommandResult(
                argv=["nft", "list", "ruleset"],
                returncode=0,
                stdout="",
            ),
        }
    )
    ctx = make_test_context(runner=runner, is_root=False)
    fw = collect_firewall_state(ctx)

    assert fw.ufw.active is None
    assert fw.ufw.permission_denied is True
    assert fw.firewalld.active is False
    assert fw.nftables.active is False
    assert fw.nftables.has_input_hook is False
    assert fw.has_active_host_firewall is False
    assert fw.has_default_deny_without_allow(5432, "tcp") is False
    assert any("ufw status verbose" in note for note in fw.permission_notes)

    accept_nft = parse_nft_ruleset(
        "table inet filter { chain input { type filter hook input priority 0; policy accept; } }\n"
    )
    assert accept_nft.has_input_hook is True
    assert accept_nft.input_policy == "accept"


def test_collect_vpn_interfaces_detects_tailscale_wg_and_zt() -> None:
    runner = FakeCommandRunner(
        responses={
            ("ip", "-j", "addr"): CommandResult(
                argv=["ip", "-j", "addr"],
                returncode=0,
                stdout=read_fixture("ip_addr_vpn.json"),
            )
        }
    )
    ctx = make_test_context(runner=runner)
    vpns = collect_vpn_interfaces(ctx)

    names = [v.name for v in vpns]
    assert names == ["tailscale0", "wg0"]
    assert vpns[0].ipv4_addresses == ["198.51.100.42"]
    assert vpns[0].preferred_address == "198.51.100.42"
    assert vpns[1].ipv4_addresses == ["203.0.113.10"]


def test_collect_docker_published_ports_primary_and_fallbacks_and_caching() -> None:
    # 1. Primary source: docker ps + docker inspect
    runner_primary = FakeCommandRunner(
        responses={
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
    ctx_primary = make_test_context(runner=runner_primary)
    first = collect_docker_published_ports(ctx_primary)
    second = collect_docker_published_ports(ctx_primary)

    assert first is second
    assert first.source == "docker_cli"
    assert len(runner_primary.calls) == 2
    assert len([p for p in first.ports if p.is_wildcard]) == 3
    assert len([p for p in first.ports if p.is_loopback]) == 1

    # 2. Fallback 1: iptables -t nat -S DOCKER
    runner_ipt = FakeCommandRunner(
        responses={
            ("iptables", "-t", "nat", "-S", "DOCKER"): CommandResult(
                argv=["iptables", "-t", "nat", "-S", "DOCKER"],
                returncode=0,
                stdout=read_fixture("iptables_nat_docker.txt"),
            ),
        }
    )
    ctx_ipt = make_test_context(runner=runner_ipt)
    ipt_res = collect_docker_published_ports(ctx_ipt)
    assert ipt_res.source == "iptables_nat_docker"
    assert any("iptables -t nat -S DOCKER" in n for n in ipt_res.notes)
    assert len([p for p in ipt_res.ports if p.is_wildcard]) == 2
    assert len([p for p in ipt_res.ports if p.is_loopback]) == 1

    # 3. Fallback 2: docker-proxy listeners from netinfo
    runner_proxy = FakeCommandRunner(
        responses={
            ("ss", "-H", "-tulpn"): CommandResult(
                argv=["ss", "-H", "-tulpn"],
                returncode=0,
                stdout=read_fixture("ss_tulpn_sample.txt"),
            ),
        }
    )
    ctx_proxy = make_test_context(runner=runner_proxy)
    proxy_res = collect_docker_published_ports(ctx_proxy)
    assert proxy_res.source == "docker_proxy"
    assert any("docker-proxy" in n for n in proxy_res.notes)
    assert all(p.host_port == 8080 for p in proxy_res.ports)


def test_detect_docker_firewall_backend_and_high_risk_ports_extension() -> None:
    fs_nft = FakeFileSystem(
        files={
            "/etc/docker/daemon.json": read_fixture("daemon_nftables.json"),
            "/etc/wargline/high_risk_ports.yaml": (
                "ports:\n"
                "  - port: 9090\n"
                "    protocol: tcp\n"
                "    service: Prometheus\n"
                "    risk_key: metrics\n"
            ),
        }
    )
    ctx = make_test_context(fs=fs_nft)
    backend = detect_docker_firewall_backend(ctx)
    assert backend.backend == "nftables"
    assert backend.explicit is True

    ports = load_high_risk_ports(ctx)
    port_numbers = {p.port for p in ports}
    # Verify all 14 SPEC 4.3 default ports plus user extension.
    expected_defaults = {
        5432,
        3306,
        6379,
        27017,
        9200,
        11211,
        2375,
        2376,
        2379,
        10250,
        11434,
        1234,
        8188,
        8888,
    }
    assert expected_defaults.issubset(port_numbers)
    assert 9090 in port_numbers


def test_parse_ss_output_normalizes_ipv6_bracket_wildcard() -> None:
    ss_ipv6 = (
        'tcp LISTEN 0 4096 [::]:5432 [::]:* users:(("postgres",pid=2100,fd=7))\n'
        "tcp LISTEN 0 511 [::]:6379 [::]:*\n"
        'tcp LISTEN 0 4096 :::11434 :::* users:(("ollama",pid=2300,fd=5))\n'
    )
    sockets = parse_ss_output(ss_ipv6)
    assert len(sockets) == 3
    for sock in sockets:
        assert sock.family == "ipv6"
        assert sock.address == "::"
        assert sock.is_wildcard is True
        assert sock.is_loopback is False
    assert sockets[0].raw_address == "[::]"
    assert sockets[0].port == 5432
    assert sockets[1].raw_address == "[::]"
    assert sockets[1].port == 6379
    assert sockets[2].port == 11434


def test_nftables_docker_compat_accept_is_not_active_firewall_while_drop_and_verdicts_are() -> None:
    # Docker's iptables-nft compat tables (INPUT policy accept, FORWARD policy drop) must NOT
    # count as an active host firewall, while raw facts remain recorded.
    compat_runner = FakeCommandRunner(
        responses={
            ("nft", "list", "ruleset"): CommandResult(
                argv=["nft", "list", "ruleset"],
                returncode=0,
                stdout=read_fixture("nft_docker_compat_accept.txt"),
            ),
        }
    )
    compat_fw = collect_firewall_state(make_test_context(runner=compat_runner))
    assert compat_fw.nftables.installed is True
    assert compat_fw.nftables.tables_present is True
    assert compat_fw.nftables.has_input_hook is True
    assert compat_fw.nftables.input_policy == "accept"
    assert compat_fw.nftables.input_has_filtering_verdicts is False
    assert compat_fw.nftables.active is False
    assert compat_fw.active_firewalls == []
    assert compat_fw.has_active_host_firewall is False

    # Real nftables input drop policy counts as an active host firewall.
    drop_runner = FakeCommandRunner(
        responses={
            ("nft", "list", "ruleset"): CommandResult(
                argv=["nft", "list", "ruleset"],
                returncode=0,
                stdout=read_fixture("nft_input_drop.txt"),
            ),
        }
    )
    drop_fw = collect_firewall_state(make_test_context(runner=drop_runner))
    assert drop_fw.nftables.active is True
    assert drop_fw.nftables.tables_present is True
    assert drop_fw.nftables.has_input_hook is True
    assert drop_fw.nftables.input_policy == "drop"
    assert drop_fw.active_firewalls == ["nftables"]
    assert drop_fw.has_active_host_firewall is True
    assert drop_fw.has_default_deny_without_allow(6379, "tcp") is True

    # Input hook with policy accept + explicit drop/reject verdict counts as active firewall
    # (but NOT default-deny).
    verdict_state = parse_nft_ruleset(
        "table inet filter {\n"
        "    chain input {\n"
        "        type filter hook input priority 0; policy accept;\n"
        "        tcp dport 6379 drop\n"
        "    }\n"
        "}\n"
    )
    assert verdict_state.active is True
    assert verdict_state.input_policy == "accept"
    assert verdict_state.input_has_filtering_verdicts is True


def test_ufw_resolves_app_profiles_ranges_source_only_and_tracks_unresolved() -> None:
    # 1. Real ufw 0.36.2 `ufw app info OpenSSH` uses singular "Port:" header.
    openssh_specs = parse_ufw_app_info(read_fixture("ufw_app_info_openssh.txt"))
    assert len(openssh_specs) == 1
    assert openssh_specs[0].matches(22, "tcp") is True
    assert openssh_specs[0].matches(22, "udp") is False

    # 2. Mixed comma lists, ranges, and pipe-separated protocol groups under "Ports:".
    multi_app = (
        "Profile: MediaStack\n"
        "Title: Media Stack\n"
        "Description: Sample profile\n\n"
        "Ports:\n"
        "  80,443,8000:8100/tcp|60000:61000/udp\n"
    )
    specs = parse_ufw_app_info(multi_app)
    assert any(s.matches(80, "tcp") for s in specs)
    assert any(s.matches(443, "tcp") for s in specs)
    assert any(s.matches(8050, "tcp") for s in specs)
    assert not any(s.matches(443, "udp") for s in specs)
    assert any(s.matches(60500, "udp") for s in specs)
    assert not any(s.matches(60500, "tcp") for s in specs)

    # 3. Real ufw 0.36.2 `ufw status verbose` expands profiles inline (`22/tcp (OpenSSH)`)
    # and uses comma lists (`80,443/tcp`) and ranges (`60000:61000/udp`); must NOT call
    # `ufw app info` for inline numeric rules.
    verbose_runner = FakeCommandRunner(
        responses={
            ("ufw", "status", "verbose"): CommandResult(
                argv=["ufw", "status", "verbose"],
                returncode=0,
                stdout=read_fixture("ufw_status_profiles_and_source.txt"),
            ),
        }
    )
    fw_verbose = collect_firewall_state(make_test_context(runner=verbose_runner))
    assert fw_verbose.ufw.active is True
    assert fw_verbose.ufw.default_incoming == "deny"
    assert fw_verbose.ufw.default_routed == "deny"
    assert fw_verbose.ufw.unresolved_rules == []
    assert not any(call[:3] == ["ufw", "app", "info"] for call in verbose_runner.calls)

    # Profile name is preserved as metadata on `22/tcp (OpenSSH)`.
    ssh_rules = [r for r in fw_verbose.ufw.rules if r.profile_name == "OpenSSH"]
    assert len(ssh_rules) == 2  # IPv4 and (v6)
    assert all(r.kind == "port" and r.resolved is True for r in ssh_rules)

    # Source-only rule `Anywhere ALLOW IN 203.0.113.0/24` matches every port.
    matched_5432 = fw_verbose.ufw.matching_allow_rules(5432, "tcp")
    assert any(r.kind == "source_only" and r.from_spec == "203.0.113.0/24" for r in matched_5432)

    # 4. Same real verbose fixture with the source-only lines removed:
    # 22/tcp, 80/tcp, 443/tcp, 60500/udp allowed; 5432/tcp NOT allowed.
    no_source_verbose = "\n".join(
        line
        for line in read_fixture("ufw_status_profiles_and_source.txt").splitlines()
        if not line.lstrip().startswith("Anywhere")
    )
    no_src_runner = FakeCommandRunner(
        responses={
            ("ufw", "status", "verbose"): CommandResult(
                argv=["ufw", "status", "verbose"], returncode=0, stdout=no_source_verbose
            ),
        }
    )
    fw_no_src = collect_firewall_state(make_test_context(runner=no_src_runner))
    assert fw_no_src.ufw.unresolved_rules == []
    assert not any(call[:3] == ["ufw", "app", "info"] for call in no_src_runner.calls)
    assert fw_no_src.ufw.allows_port(22, "tcp") is True
    assert fw_no_src.ufw.allows_port(80, "tcp") is True
    assert fw_no_src.ufw.allows_port(443, "tcp") is True
    assert fw_no_src.ufw.allows_port(60500, "udp") is True
    assert fw_no_src.ufw.allows_port(5432, "tcp") is False
    assert fw_no_src.has_default_deny_without_allow(5432, "tcp") is True

    # 5. Mixed comma+range list directly in the To column (`80,443,8000:8100/tcp`).
    mixed_status = (
        "Status: active\n"
        "Default: deny (incoming), allow (outgoing), deny (routed)\n\n"
        "To                         Action      From\n"
        "--                         ------      ----\n"
        "80,443,8000:8100/tcp       ALLOW IN    Anywhere\n"
    )
    fw_mixed = collect_firewall_state(
        make_test_context(
            runner=FakeCommandRunner(
                responses={
                    ("ufw", "status", "verbose"): CommandResult(
                        argv=["ufw", "status", "verbose"], returncode=0, stdout=mixed_status
                    )
                }
            )
        )
    )
    assert fw_mixed.ufw.allows_port(80, "tcp") is True
    assert fw_mixed.ufw.allows_port(443, "tcp") is True
    assert fw_mixed.ufw.allows_port(8050, "tcp") is True
    assert fw_mixed.ufw.allows_port(5432, "tcp") is False

    # 6. Bare profile name (non-verbose form) calls `ufw app info <name>` and handles failure.
    bare_status = (
        "Status: active\n"
        "Default: deny (incoming), allow (outgoing), disabled (routed)\n\n"
        "To                         Action      From\n"
        "--                         ------      ----\n"
        "OpenSSH                    ALLOW IN    Anywhere\n"
        "CustomProfile              ALLOW IN    Anywhere\n"
    )
    runner_bare = FakeCommandRunner(
        responses={
            ("ufw", "status", "verbose"): CommandResult(
                argv=["ufw", "status", "verbose"], returncode=0, stdout=bare_status
            ),
            ("ufw", "app", "info", "OpenSSH"): CommandResult(
                argv=["ufw", "app", "info", "OpenSSH"],
                returncode=0,
                stdout=read_fixture("ufw_app_info_openssh.txt"),
            ),
            ("ufw", "app", "info", "CustomProfile"): CommandResult(
                argv=["ufw", "app", "info", "CustomProfile"],
                returncode=1,
                stderr="ERROR: Could not find a profile matching 'CustomProfile'\n",
            ),
        }
    )
    fw_bare = collect_firewall_state(make_test_context(runner=runner_bare))
    assert ["ufw", "app", "info", "OpenSSH"] in runner_bare.calls
    assert ["ufw", "app", "info", "CustomProfile"] in runner_bare.calls
    assert fw_bare.ufw.allows_port(22, "tcp") is True
    assert fw_bare.ufw.has_unresolved_allow_rules is True
    assert fw_bare.ufw.unresolved_rules == ["CustomProfile"]
    assert fw_bare.has_default_deny_without_allow(6379, "tcp") is False
