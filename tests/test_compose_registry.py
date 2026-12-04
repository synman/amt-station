"""deploy/compose.yaml pulls both images from the Shipyard registry and carries a healthcheck and a log cap.

Stdlib text checks, no YAML parser: the compose file is the contract, and these pin its shape per service.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COMPOSE = (ROOT / "deploy" / "compose.yaml").read_text()
SITE_VARS = (ROOT / "deploy" / "site.vars.example").read_text()

SERVICES = {
    "amt-mcp": {"port": "8765", "port_env": 'AMT_PORT: "8765"'},
    "amt-console": {"port": "8767", "port_env": 'AMT_CONSOLE_PORT: "8767"'},
}


def _block(name):
    m = re.search(rf"^  {re.escape(name)}:\n(.*?)(?=^  \S|\Z)", COMPOSE, re.M | re.S)
    assert m, f"service {name} missing from compose"
    return m.group(1)


def test_compose_names_its_own_project():
    assert re.search(r"^name: amt-mcp$", COMPOSE, re.M)


def test_each_service_pulls_its_registry_image_and_has_no_build():
    for name in SERVICES:
        block = _block(name)
        assert f"image: ${{SHIPYARD_REGISTRY:?set in site.vars}}/{name}:latest" in block, name
        assert "build:" not in block, name
        assert f"container_name: {name}" in block, name


def test_each_service_has_a_secretless_tcp_healthcheck_on_its_own_port():
    for name, cfg in SERVICES.items():
        block = _block(name)
        assert cfg["port_env"] in block, name
        assert f"socket.create_connection(('127.0.0.1', {cfg['port']}), 5)" in block, name
        assert "interval: 30s" in block and "timeout: 5s" in block, name
        assert "retries: 3" in block and "start_period: 60s" in block, name


def test_each_service_caps_json_file_logging():
    for name in SERVICES:
        block = _block(name)
        assert "driver: json-file" in block, name
        assert 'max-size: "10m"' in block and 'max-file: "3"' in block, name


def test_site_vars_example_names_the_registry():
    assert re.search(r"^SHIPYARD_REGISTRY=\S+$", SITE_VARS, re.M)
