# Docker published port reachable through ufw

Captured with wargline 0.1.0 in a disposable Ubuntu 24.04 systemd container (host name `srv01`) running Docker and ufw. The host's address is shown as `203.0.113.10` (documentation range); the curl requests came from outside the host.

ufw is active and only allows SSH:

```
sudo ufw status verbose
```

```text
Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), deny (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp (OpenSSH)           ALLOW IN    Anywhere                  
```

A container publishes port 8080 on all addresses:

```
sudo docker ps --format '{{.Names}} {{.Ports}}'
```

```text
app 0.0.0.0:8080->8080/tcp
```

From another machine, the port answers anyway. Docker's DNAT happens in the nat table before ufw's input rules see the packet:

```
curl -s -m 5 http://203.0.113.10:8080/
```

```text
hello from app
```

```
sudo wargline scan --rule firewall.docker_bypass
```

```text
Host: srv01 | OS: Ubuntu 24.04.5 LTS | Kernel: 6.18.44-fc-v880 | Session: console | Privileges: root

== Layer: network ==
[HIGH] Docker wildcard published ports exposed (firewall.docker_bypass)
  Summary: 1 Docker wildcard port binding(s) [firewall_bypassed] bypass active firewall(s) [ufw, 
nftables] (backend=iptables): app (0.0.0.0:8080->8080/tcp)
  Evidence:
    - active_firewalls: ufw, nftables
    - exposure_label: firewall_bypassed
    - docker_firewall_backend: iptables
    - published_ports_source: docker_cli
    - nftables_raw_facts: tables_present=True, input_hook=True, input_policy=drop, 
filtering_verdicts=True
    - docker_published_tcp_8080: container=app, image=web:local, host=0.0.0.0:8080, 
container_port=8080/tcp, exposure=firewall_bypassed
  MITRE: T1190, T1562.004
  Remediation: Manual remediation in v0.1. Bind container ports to 127.0.0.1 or a VPN interface 
address in Docker Compose ("127.0.0.1:HOST:CONTAINER"), or enforce host-side filtering appropriate 
for the active Docker firewall backend (conntrack --ctorigdstport rules in DOCKER-USER for iptables,
or a dedicated nftables table for the nftables backend).

0 critical, 1 high, 0 medium, 0 low, 0 info
```

Apply the host-side filter the remediation describes. The rule matches the original destination port, so it holds even though Docker rewrites the destination:

```
sudo iptables -I DOCKER-USER -p tcp -m conntrack --ctorigdstport 8080 --ctdir ORIGINAL -j DROP
```

```
curl -s -m 5 -o /dev/null -w '%{http_code}\n' http://203.0.113.10:8080/; echo "exit=$?"
```

```text
000
exit=28
```

Local access on the host still works:

```
curl -s http://127.0.0.1:8080/
```

```text
hello from app
```

For a permanent fix, bind the port to `127.0.0.1` or a VPN address in Compose (`"127.0.0.1:8080:8080"`). In v0.1 this rule is read-only: wargline reports the exposure and the remediation, and does not change firewall rules or Compose files.
