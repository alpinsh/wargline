from wargline.rules.base import BaseRule

BUILTIN_RULE_MODULES: tuple[str, ...] = (
    "wargline.rules.docker_ufw_bypass",
    "wargline.rules.exposed_services",
    "wargline.rules.ssh_hardening",
    "wargline.rules.sudoers_audit",
    "wargline.rules.sysctl_network",
    "wargline.rules.unattended_upgrades",
)

EXPECTED_RULE_IDS: frozenset[str] = frozenset(
    {
        "firewall.docker_bypass",
        "services.exposed_ports",
        "ssh.hardening",
        "system.sudoers_audit",
        "system.sysctl_network",
        "system.unattended_upgrades",
    }
)

__all__ = ["BUILTIN_RULE_MODULES", "EXPECTED_RULE_IDS", "BaseRule"]
