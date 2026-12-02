# Wizard refuses to apply after the system changed

Captured with wargline 0.1.0 in a disposable Ubuntu 24.04 systemd container (host name `srv01`), in an 80x24 terminal over SSH as `ops`. Screens are plain-text captures of the terminal.

```
sudo wargline fix
```

The findings list:

```text
 Host: srv01 | Privileges: root | Findings: 4
 Layer: all  [f: cycle | 0:all 1:access 2:network 3:services 4:system]
 Sev     Rule                        Title
 [CRIT]  ssh.hardening               OpenSSH daemon hardening
 [HIGH]  system.sudoers_audit        Sudoers privilege escalation audit
 [MED]   system.sysctl_network       Kernel network sysctl hardening
 [MED]   system.unattended_upgrades  Automatic security updates

 enter Detail  f Filter  r Refresh  q Quit
```

`enter` opens the detail screen with the evidence:

```text
 [CRIT] OpenSSH daemon hardening (ssh.hardening)
 Layer: access | MITRE: T1110, T1021.004

 Risk:
   Permissive SSH daemon settings expose remote login to credential stuffing,
 brute-force guessing, and direct root compromise.

 Evidence summary:
   Detected 4 non-compliant sshd setting(s): PermitRootLogin=yes -> no,
 PasswordAuthentication=yes -> no, MaxAuthTries=6 -> <= 3, X11Forwarding=yes
 -> no. Last 24h telemetry: 0 failed connection(s) (0 auth event(s)) from 0
 unique IP(s) via journalctl. Key pre-flight check: verified valid           ▇▇
 authorized_keys for ops.

 Evidence:
   - PermitRootLogin: yes (recommended: no) (sshd -T)
   - PasswordAuthentication: yes (recommended: no) (sshd -T)
   - MaxAuthTries: 6 (recommended: <= 3) (sshd -T)
   - X11Forwarding: yes (recommended: no) (sshd -T)
   - failed_ssh_connections_24h: 0 (journalctl)
 ▔▔▔▔▔▔▔▔▔▔ ▔▔▔▔▔▔▔▔▔▔
    Back     Preview
 ▁▁▁▁▁▁▁▁▁▁ ▁▁▁▁▁▁▁▁▁▁
 p Preview  b Back  q Quit
```

`p` shows the exact change and commands:

```text
 Preview: ssh.hardening [READY]
 File changes:
   [create] /etc/ssh/sshd_config.d/00-wargline.conf
     --- /dev/null
     +++ b/etc/ssh/sshd_config.d/00-wargline.conf
     @@ -0,0 +1,6 @@
     +# Managed by wargline (ssh.hardening)
     +PermitRootLogin no
     +PasswordAuthentication no
     +KbdInteractiveAuthentication no
     +MaxAuthTries 3
     +X11Forwarding no

 Commands:
   -> systemd-run '--unit=wargline-rollback-<snapshot-id>' --on-active=60s
 --timer-property=AccuracySec=1s --collect /opt/wargline/bin/python -m
 wargline rollback --snapshot '<snapshot-id>' --force                        ▂▂
   -> systemctl is-active 'wargline-rollback-<snapshot-id>.timer'
   -> sshd -t
   -> sshd -T
 ▔▔▔▔▔▔▔▔▔▔ ▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔
    Back     Confirm apply
 ▁▁▁▁▁▁▁▁▁▁ ▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁
 a Confirm  b Back  q Quit
```

`a` opens the confirm screen. Apply stays disabled until the rule id is typed:

```text
 Confirm apply: ssh.hardening
 Rule: ssh.hardening (OpenSSH daemon hardening)
 Files: [create] /etc/ssh/sshd_config.d/00-wargline.conf
 Services reloaded: ssh
 Active sessions may drop: no
 Watchdog timeout: 60s

 Type `ssh.hardening` to enable Apply:
 ▊▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔▎
 ▊  Type the rule id                                                          ▎
 ▊▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▎
 ▔▔▔▔▔▔▔▔▔▔ ▔▔▔▔▔▔▔▔▔▔
    Back      Apply
 ▁▁▁▁▁▁▁▁▁▁ ▁▁▁▁▁▁▁▁▁▁
 esc Back
```

While this screen is open, someone else edits the same drop-in from another session:

```
printf '# Managed by wargline (ssh.hardening)\nMaxAuthTries 4\n' | sudo tee /etc/ssh/sshd_config.d/00-wargline.conf
```

Typing `ssh.hardening` and pressing Enter does not apply the old plan. The rule is detected again, the plan no longer matches the reviewed preview hash, and the wizard goes back to the preview with the new diff:

```text
 Preview: ssh.hardening [READY]
  [WARN] The system changed since the preview; review the new plan
 File changes:
   [modify] /etc/ssh/sshd_config.d/00-wargline.conf
     --- a/etc/ssh/sshd_config.d/00-wargline.conf
     +++ b/etc/ssh/sshd_config.d/00-wargline.conf
     @@ -1,2 +1,6 @@
      # Managed by wargline (ssh.hardening)
     -MaxAuthTries 4
     +PermitRootLogin no
     +PasswordAuthentication no
     +KbdInteractiveAuthentication no
     +MaxAuthTries 3
     +X11Forwarding no

 Commands:                                                                   ▄▄
   -> systemd-run '--unit=wargline-rollback-<snapshot-id>' --on-active=60s
 --timer-property=AccuracySec=1s --collect /opt/wargline/bin/python -m
 wargline rollback --snapshot '<snapshot-id>' --force
   -> systemctl is-active 'wargline-rollback-<snapshot-id>.timer'
 ▔▔▔▔▔▔▔▔▔▔ ▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔
    Back     Confirm apply
 ▁▁▁▁▁▁▁▁▁▁ ▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁
 a Confirm  b Back  q Quit
```

Nothing was written; the file still holds the other session's content until the operator reviews and confirms the new plan.
