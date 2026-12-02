# Unconfirmed SSH change rolled back by the timer

Captured with wargline 0.1.0 in a disposable Ubuntu 24.04 systemd container (host name `srv01`). Addresses and identifiers are documentation placeholders or were generated for the run.

The host starts with password logins and root login enabled through a cloud-init drop-in. The operator is logged in over SSH as `ops`, a sudo user with a key in `~/.ssh/authorized_keys`.

```
sudo sshd -T | grep -E '^(passwordauthentication|permitrootlogin|x11forwarding|maxauthtries) '
```

```text
maxauthtries 6
permitrootlogin yes
passwordauthentication yes
x11forwarding yes
```

Preview the change. Nothing is written.

```
sudo wargline fix --rule ssh.hardening --dry-run
```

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
--timer-property=AccuracySec=1s --collect /opt/wargline/bin/python -m wargline rollback --snapshot 
'<snapshot-id>' --force
  -> systemctl is-active 'wargline-rollback-<snapshot-id>.timer'
  -> sshd -t
  -> sshd -T
  -> systemctl try-reload-or-restart ssh
Preview hash: bf7727fb4101662c442c6c713e5a0b16227c9445cb33ee40479ac1a12b5b034d
```

Apply it with a 30 second rollback timer.

```
sudo wargline fix --rule ssh.hardening --timeout 30
```

```text
[OK] Applied ssh.hardening (snapshot: 20261128T204733Z-22833d58).
[WARN] Dead-man's switch 'wargline-rollback-20261128T204733Z-22833d58.timer' armed for 30s.
Open a new SSH connection and run `sudo wargline confirm 20261128T204733Z-22833d58` before the timer expires.
```

```
sudo sshd -T | grep -E '^(passwordauthentication|permitrootlogin|x11forwarding|maxauthtries) '
```

```text
maxauthtries 3
permitrootlogin no
passwordauthentication no
x11forwarding no
```

Now assume the new settings cut off access and nobody runs `wargline confirm`. After 30 seconds the timer fires:

```
sudo sshd -T | grep -E '^(passwordauthentication|permitrootlogin|x11forwarding|maxauthtries) '
```

```text
maxauthtries 6
permitrootlogin yes
passwordauthentication yes
x11forwarding yes
```

```
sudo wargline rollback --list
```

```text
20261128T204733Z-22833d58  state=rolled_back  rule=ssh.hardening  created=2026-11-28T20:47:33.656818+00:00  watchdog=wargline-rollback-20261128T204733Z-22833d58.timer
```

```
ls /etc/ssh/sshd_config.d/
```

```text
50-cloud-init.conf
```
