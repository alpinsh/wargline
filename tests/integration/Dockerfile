FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
ENV container=docker

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    iproute2 \
    openssh-client \
    openssh-server \
    procps \
    python3 \
    python3-venv \
    sudo \
    systemd \
    systemd-sysv \
    ufw \
    unattended-upgrades \
    && rm -rf /var/lib/apt/lists/*

# Create non-root sudo user with a build-time ed25519 key pair for test SSH sessions.
RUN useradd -m -s /bin/bash ops \
    && chmod 0750 /home/ops \
    && printf 'ops ALL=(ALL) NOPASSWD:ALL\n' > /etc/sudoers.d/90-ops \
    && chmod 0440 /etc/sudoers.d/90-ops \
    && install -d -m 0700 -o ops -g ops /home/ops/.ssh \
    && ssh-keygen -t ed25519 -N "" -C "ops@srv01.example.com" -f /home/ops/.ssh/id_ed25519 \
    && cp /home/ops/.ssh/id_ed25519.pub /home/ops/.ssh/authorized_keys \
    && chmod 0600 /home/ops/.ssh/id_ed25519 /home/ops/.ssh/authorized_keys \
    && chmod 0644 /home/ops/.ssh/id_ed25519.pub \
    && chown -R ops:ops /home/ops/.ssh \
    && mkdir -p /run/sshd /etc/ssh/sshd_config.d

# Enabling ssh.service during image build may fail without a running systemd PID 1.
RUN systemctl enable ssh || true

COPY pyproject.toml README.md LICENSE /tmp/wargline-src/
COPY locales /tmp/wargline-src/locales
COPY integrations /tmp/wargline-src/integrations
COPY src /tmp/wargline-src/src

ARG INSTALL_VENV=1

RUN if [ "${INSTALL_VENV}" = "1" ]; then \
        python3 -m venv /opt/wargline \
        && /opt/wargline/bin/pip install --no-cache-dir '/tmp/wargline-src[tui]' \
        && ln -sf /opt/wargline/bin/wargline /usr/local/bin/wargline; \
    fi \
    && rm -rf /tmp/wargline-src

STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
