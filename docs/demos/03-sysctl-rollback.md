# sysctl runtime values restored by the timer

Captured with wargline 0.1.0 in a disposable Ubuntu 24.04 systemd container (host name `srv01`). wargline refuses sysctl changes inside containers, so the container markers were hidden for this run to stand in for a VM.

Runtime kernel values before the change:

```
sysctl net.ipv4.conf.all.send_redirects net.ipv4.conf.all.accept_redirects net.ipv4.conf.all.log_martians net.ipv4.conf.all.rp_filter
```

```text
net.ipv4.conf.all.send_redirects = 1
net.ipv4.conf.all.accept_redirects = 1
net.ipv4.conf.all.log_martians = 0
net.ipv4.conf.all.rp_filter = 2
```

```
sudo wargline fix --rule system.sysctl_network --timeout 30
```

```text
[OK] Applied system.sysctl_network (snapshot: 20261128T204820Z-59a13c1d).
[WARN] Dead-man's switch 'wargline-rollback-20261128T204820Z-59a13c1d.timer' armed for 30s.
Open a new SSH connection and run `sudo wargline confirm 20261128T204820Z-59a13c1d` before the timer expires.
```

The drop-in is written and loaded, so the running kernel changes at once:

```
sysctl net.ipv4.conf.all.send_redirects net.ipv4.conf.all.accept_redirects net.ipv4.conf.all.log_martians net.ipv4.conf.all.rp_filter
```

```text
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.all.rp_filter = 2
```

```
cat /etc/sysctl.d/99-wargline.conf
```

```text
# Managed by wargline (system.sysctl_network)
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
```

No confirm. The timer restores the file and the runtime values recorded in the snapshot, not only the file:

```
sysctl net.ipv4.conf.all.send_redirects net.ipv4.conf.all.accept_redirects net.ipv4.conf.all.log_martians net.ipv4.conf.all.rp_filter
```

```text
net.ipv4.conf.all.send_redirects = 1
net.ipv4.conf.all.accept_redirects = 1
net.ipv4.conf.all.log_martians = 0
net.ipv4.conf.all.rp_filter = 2
```

```
ls /etc/sysctl.d/99-wargline.conf
```

```text
ls: cannot access '/etc/sysctl.d/99-wargline.conf': No such file or directory
```

```
sudo wargline rollback --list | grep sysctl
```

```text
20261128T204820Z-59a13c1d  state=rolled_back  rule=system.sysctl_network  created=2026-11-28T20:48:20.207811+00:00  watchdog=wargline-rollback-20261128T204820Z-59a13c1d.timer
```
