import os
import secrets
import shutil
import subprocess
import time
from collections.abc import Iterator, Sequence
from pathlib import Path

import pytest

INTEGRATION_ENV_VAR = "WARGLINE_INTEGRATION"
TARBALL_ENV_VAR = "WARGLINE_INTEGRATION_TARBALL"
INTEGRATION_DIR = Path(__file__).resolve().parent
REPO_ROOT = INTEGRATION_DIR.parents[1]
DOCKERFILE_PATH = INTEGRATION_DIR / "Dockerfile"
BOOT_TIMEOUT_SECONDS = 60.0
DEFAULT_EXEC_TIMEOUT = 60.0


def _integration_enabled() -> bool:
    return os.environ.get(INTEGRATION_ENV_VAR) == "1"


def _integration_tarball() -> Path | None:
    raw = os.environ.get(TARBALL_ENV_VAR, "").strip()
    if not raw:
        return None
    return Path(raw).expanduser().resolve()


def pytest_collection_modifyitems(
    config: pytest.Config,
    items: list[pytest.Item],
) -> None:
    del config
    enabled = _integration_enabled()
    skip_marker = pytest.mark.skip(
        reason=f"Set {INTEGRATION_ENV_VAR}=1 to run Docker systemd integration tests."
    )
    for item in items:
        item_path = Path(str(item.path)).resolve()
        if not item_path.is_relative_to(INTEGRATION_DIR):
            continue
        item.add_marker(pytest.mark.integration)
        if not enabled:
            item.add_marker(skip_marker)


class ContainerRunner:
    """Thin wrapper executing commands inside the running systemd integration container."""

    def __init__(self, container_name: str, docker_bin: str) -> None:
        self.container_name = container_name
        self.docker_bin = docker_bin

    def exec(
        self,
        argv: Sequence[str],
        *,
        timeout: float = DEFAULT_EXEC_TIMEOUT,
        check: bool = False,
        user: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        cmd = [self.docker_bin, "exec"]
        if user is not None:
            cmd.extend(["-u", user])
        cmd.append(self.container_name)
        cmd.extend(argv)
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if check and proc.returncode != 0:
            raise AssertionError(
                f"Container command failed (rc={proc.returncode}): {argv}\n"
                f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
            )
        return proc

    def exec_sh(
        self,
        script: str,
        *,
        timeout: float = DEFAULT_EXEC_TIMEOUT,
        check: bool = False,
        user: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        return self.exec(["bash", "-c", script], timeout=timeout, check=check, user=user)


def _wait_for_systemd(container: ContainerRunner, *, timeout: float = BOOT_TIMEOUT_SECONDS) -> None:
    deadline = time.monotonic() + timeout
    last_state = ""
    while time.monotonic() < deadline:
        proc = container.exec(["systemctl", "is-system-running"], timeout=10.0)
        state = proc.stdout.strip()
        if state in {"running", "degraded"}:
            return
        last_state = state or proc.stderr.strip()
        time.sleep(1.0)
    raise RuntimeError(
        f"systemd did not reach running/degraded within {timeout:.0f}s (last state: {last_state!r})"
    )


def _ensure_sshd_ready(container: ContainerRunner, *, timeout: float = 30.0) -> None:
    container.exec(["systemctl", "start", "ssh"], timeout=15.0)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        proc = container.exec(
            [
                "ssh",
                "-i",
                "/home/ops/.ssh/id_ed25519",
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "ConnectTimeout=5",
                "ops@127.0.0.1",
                "true",
            ],
            timeout=10.0,
        )
        if proc.returncode == 0:
            return
        time.sleep(1.0)
    raise RuntimeError("sshd did not accept test key connections on 127.0.0.1:22")


def _install_tarball_in_container(
    container: ContainerRunner,
    tarball_path: Path,
) -> None:
    cp_proc = subprocess.run(
        [
            container.docker_bin,
            "cp",
            str(tarball_path),
            f"{container.container_name}:/tmp/wargline-release.tar.gz",
        ],
        capture_output=True,
        text=True,
        timeout=60.0,
        check=False,
    )
    if cp_proc.returncode != 0:
        raise AssertionError(
            f"Failed to copy release tarball into container:\n{cp_proc.stdout}\n{cp_proc.stderr}"
        )
    container.exec_sh(
        """
        set -eu
        rm -rf /opt/wargline /usr/local/bin/wargline
        tar -xzf /tmp/wargline-release.tar.gz -C /opt
        rm -f /tmp/wargline-release.tar.gz
        ln -sf /opt/wargline/wargline /usr/local/bin/wargline
        test -x /opt/wargline/wargline
        test -d /opt/wargline/_internal
        test ! -e /opt/wargline/pyvenv.cfg
        wargline --version
        """,
        check=True,
        timeout=60.0,
    )


@pytest.fixture(scope="session")
def integration_container() -> Iterator[ContainerRunner]:
    if not _integration_enabled():
        pytest.skip(f"Set {INTEGRATION_ENV_VAR}=1 to run Docker systemd integration tests.")

    docker_bin = shutil.which("docker")
    if docker_bin is None:
        pytest.fail("docker CLI not found in PATH while WARGLINE_INTEGRATION=1 is set.")

    tarball_path = _integration_tarball()
    if tarball_path is not None and not tarball_path.is_file():
        pytest.fail(f"{TARBALL_ENV_VAR} does not point to an existing file: {tarball_path}")

    token = secrets.token_hex(4)
    image_tag = f"wargline-integration:{token}"
    container_name = f"wargline-it-{token}"

    build_cmd = [
        docker_bin,
        "build",
        "-f",
        str(DOCKERFILE_PATH),
    ]
    if tarball_path is not None:
        build_cmd.extend(["--build-arg", "INSTALL_VENV=0"])
    build_cmd.extend(["-t", image_tag, str(REPO_ROOT)])

    build_proc = subprocess.run(
        build_cmd,
        capture_output=True,
        text=True,
        timeout=600.0,
        check=False,
    )
    if build_proc.returncode != 0:
        pytest.fail(f"Failed to build integration image:\n{build_proc.stdout}\n{build_proc.stderr}")

    run_proc = subprocess.run(
        [
            docker_bin,
            "run",
            "-d",
            "--name",
            container_name,
            "--privileged",
            "--cgroupns=host",
            "-v",
            "/sys/fs/cgroup:/sys/fs/cgroup:rw",
            "--tmpfs",
            "/run",
            "--tmpfs",
            "/run/lock",
            image_tag,
        ],
        capture_output=True,
        text=True,
        timeout=60.0,
        check=False,
    )
    if run_proc.returncode != 0:
        pytest.fail(f"Failed to start integration container:\n{run_proc.stdout}\n{run_proc.stderr}")

    runner = ContainerRunner(container_name=container_name, docker_bin=docker_bin)
    try:
        _wait_for_systemd(runner)
        _ensure_sshd_ready(runner)
        if tarball_path is not None:
            _install_tarball_in_container(runner, tarball_path)
        yield runner
    finally:
        subprocess.run(
            [docker_bin, "rm", "-f", container_name],
            capture_output=True,
            text=True,
            timeout=30.0,
            check=False,
        )
        subprocess.run(
            [docker_bin, "rmi", "-f", image_tag],
            capture_output=True,
            text=True,
            timeout=30.0,
            check=False,
        )
