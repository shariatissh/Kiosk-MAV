"""2.8.3: the central console's device (mutual-TLS agent) port is changeable.

Before 2.8.3 ``listen 8443`` was fixed in nginx's agent file, so a console on a server where another program already
used 8443 (Saeed's test VM) could not be installed. The port now comes from ``central.agent_port`` in config.yaml
(``install.sh --role central --agent-port N`` or ``kiosk-mav-ctl central-port N``); 8443 stays the default.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from backend.app import manage
from backend.app.config import RESERVED_AGENT_PORTS, CentralConfig, check_agent_port

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("port", [1024, 8443, 9443, 65535])
def test_valid_ports(port):
    assert check_agent_port(port) == port
    assert CentralConfig(agent_port=port).agent_port == port


@pytest.mark.parametrize("port", [0, 22, 80, 443, 1023, 8440, 65536, -1])
def test_invalid_ports(port):
    with pytest.raises(ValueError):
        check_agent_port(port)
    with pytest.raises(ValueError):
        CentralConfig(agent_port=port)
    assert {22, 80, 443, 8440} <= RESERVED_AGENT_PORTS


def test_default_is_still_8443():
    assert CentralConfig().agent_port == 8443


class FakeCM:
    def __init__(self, role="central", port=8443):
        self.config = SimpleNamespace(deployment=SimpleNamespace(role=role), central=SimpleNamespace(agent_port=port))
        self.saved: list[dict] = []

    def update_section(self, name, values):
        assert name == "central"
        self.saved.append(values)
        self.config.central.agent_port = values["agent_port"]


def test_manage_central_port_show_set_check(capsys):
    cm = FakeCM()
    assert manage._central_port(cm, []) == 0
    assert capsys.readouterr().out.strip() == "8443"
    assert manage._central_port(cm, ["--check", "9443"]) == 0 and cm.saved == []
    assert manage._central_port(cm, ["9443"]) == 0
    assert cm.saved == [{"agent_port": 9443}]
    assert manage._central_port(cm, []) == 0
    assert capsys.readouterr().out.strip().splitlines()[-1] == "9443"


@pytest.mark.parametrize("bad", ["443", "8440", "22", "abc", "70000", "--check"])
def test_manage_central_port_rejects(bad, capsys):
    cm = FakeCM()
    assert manage._central_port(cm, [bad]) == 2
    assert cm.saved == []


def test_manage_central_port_only_on_a_console(capsys):
    cm = FakeCM(role="kiosk")
    assert manage._central_port(cm, ["9443"]) == 1
    assert cm.saved == []


def _render(tmp_path: Path, yaml_text: str | None) -> str:
    """Run the port lookup + sed of install-system.sh's install_nginx() against a temporary config.yaml."""
    script = (ROOT / "system" / "deploy" / "install-system.sh").read_text(encoding="utf-8")
    lines = script.splitlines()
    start = next(i for i, ln in enumerate(lines) if ln.lstrip().startswith("aport=\"$(awk"))
    end = next(i for i in range(start, len(lines)) if lines[i].lstrip().startswith("sed -E"))
    snippet = "\n".join(lines[start:end + 1])
    cfg = tmp_path / "config.yaml"
    if yaml_text is not None:
        cfg.write_text(yaml_text, encoding="utf-8")
    snippet = snippet.replace("/etc/kiosk-mav/config.yaml", str(cfg).replace("\\", "/"))
    snippet = snippet.replace('"$REL/system/nginx/kiosk-mav-agent.conf"',
                              '"' + str(ROOT / "system" / "nginx" / "kiosk-mav-agent.conf").replace("\\", "/") + '"')
    out = tmp_path / "agent.out"
    snippet = snippet.replace('> "$agent"', f'> "{str(out).replace(chr(92), "/")}"')
    res = subprocess.run(["bash", "-c", "set -e\n" + snippet + "\n"], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    return out.read_text(encoding="utf-8")


needs_bash = pytest.mark.skipif(shutil.which("bash") is None or shutil.which("awk") is None, reason="needs bash and awk")


@needs_bash
def test_nginx_default_port(tmp_path):
    conf = _render(tmp_path, "deployment:\n  role: central\ncentral:\n  public_address: ''\n  agent_port: 8443\n")
    assert re.search(r"^\s*listen 8443 ssl;", conf, re.M) and re.search(r"^\s*listen \[::\]:8443 ssl;", conf, re.M)


@needs_bash
def test_nginx_custom_port(tmp_path):
    conf = _render(tmp_path, "paths:\n  agent_port: 1111\ncentral:\n  public_address: x\n  agent_port: 9443\nagent:\n  checkin_minutes: 5\n")
    assert re.search(r"^\s*listen 9443 ssl;", conf, re.M) and re.search(r"^\s*listen \[::\]:9443 ssl;", conf, re.M)
    assert "8443" not in conf and "1111" not in conf
    assert "ssl_client_certificate" in conf and "proxy_pass http://127.0.0.1:8440" in conf


@needs_bash
@pytest.mark.parametrize("yaml_text", [None, "central:\n  public_address: ''\n", "central:\n  agent_port: abc\n",
                                       "central:\n  agent_port: 80\n", "central:\n  agent_port: 99999\n"])
def test_nginx_falls_back_to_8443(tmp_path, yaml_text):
    conf = _render(tmp_path, yaml_text)
    assert re.search(r"^\s*listen 8443 ssl;", conf, re.M)


@needs_bash
def test_nginx_port_quoted_in_yaml(tmp_path):
    conf = _render(tmp_path, "central:\n  agent_port: '9443'\n")
    assert re.search(r"^\s*listen 9443 ssl;", conf, re.M)


def test_installer_accepts_agent_port():
    from wizard import installer

    args = installer.parse_args(["--role", "central", "--agent-port", "9443"])
    assert args.agent_port == 9443
    assert installer.parse_args(["--role", "central"]).agent_port is None


def test_ctl_and_install_scripts():
    ctl = (ROOT / "system" / "bin" / "kiosk-mav-ctl").read_text(encoding="utf-8")
    assert "central-port)" in ctl and "central-port [N]" in ctl
    assert "--only-nginx" in ctl and "going back to" in ctl and "manage central-port --check" in ctl
    assert "set -o pipefail" not in ctl or "grep -q ." not in ctl.split("central-port)")[1].split("central-connect)")[0]
    sysinst = (ROOT / "system" / "deploy" / "install-system.sh").read_text(encoding="utf-8")
    assert "is NOT served by nginx" in sysinst        # a busy port is reported instead of failing quietly
    inst = (ROOT / "install.sh").read_text(encoding="utf-8")
    assert "--agent-port" in inst
    if shutil.which("bash"):
        for f in ("system/bin/kiosk-mav-ctl", "system/deploy/install-system.sh", "install.sh"):
            r = subprocess.run(["bash", "-n", str(ROOT / f)], capture_output=True, text=True)
            assert r.returncode == 0, (f, r.stderr)


def test_nginx_template_keeps_the_default_lines_for_rendering():
    conf = (ROOT / "system" / "nginx" / "kiosk-mav-agent.conf").read_text(encoding="utf-8")
    assert "    listen 8443 ssl;" in conf and "    listen [::]:8443 ssl;" in conf


def test_guide_and_docs_explain_the_port():
    guide = (ROOT / "backend" / "app" / "admin_guide.js").read_text(encoding="utf-8")
    assert guide.count("central-port") >= 4          # fa + en tip, install text fa + en
    assert "--agent-port" in guide
    app = (ROOT / "frontend" / "app.js").read_text(encoding="utf-8")
    assert "kiosk-mav-ctl central-port" in app
    for doc in ("CENTRAL.md", "INSTALL.md", "CONFIG.md", "UPGRADE.md", "STATUS.md"):
        assert "agent-port" in (ROOT / "docs" / doc).read_text(encoding="utf-8") or "central-port" in (
            ROOT / "docs" / doc).read_text(encoding="utf-8"), doc
    assert "2.8.3" in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
