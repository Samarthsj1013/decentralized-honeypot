import http.client
import socket

import pytest

from app.events.models import InteractionRequest
from app.honeypot.loopback_runtime import LoopbackDecoyRuntime


def _free_loopback_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_loopback_decoy_serves_escaped_synthetic_asset_and_records_minimal_interaction():
    records = []
    runtime = LoopbackDecoyRuntime(
        port=0,
        recorder=lambda deployment_id, decoy_id, interaction: records.append(
            (deployment_id, decoy_id, interaction)
        ),
    )
    try:
        started = runtime.activate(
            "deployment-test", "generated-decoy-test",
            display_name="synthetic & report",
            content={"classification": "INTERNAL-SYNTHETIC", "marker": "<script>no</script>"},
        )
        assert started["bind_host"] == "127.0.0.1"
        assert started["network_scope"] == "loopback only"
        assert started["state"] == "active"
        connection = http.client.HTTPConnection("127.0.0.1", started["port"], timeout=3)
        connection.request("GET", "/")
        response = connection.getresponse()
        body = response.read()
        connection.close()
        assert response.status == 200
        assert b"synthetic &amp; report" in body
        assert b"INTERNAL-SYNTHETIC" in body
        assert b"&lt;script&gt;no&lt;/script&gt;" in body
        assert b"<script>" not in body
        assert len(records) == 1
        deployment_id, decoy_id, interaction = records[0]
        assert (deployment_id, decoy_id) == ("deployment-test", "generated-decoy-test")
        assert isinstance(interaction, InteractionRequest)
        assert interaction.action == "read"
        assert interaction.actor_id.startswith("loopback-")
        assert runtime.status("deployment-test")["interactions"] == 1
    finally:
        runtime.stop_all()
    assert runtime.status("deployment-test")["state"] == "stopped"


@pytest.mark.parametrize("method,path,expected", [("GET", "/healthz", 200), ("POST", "/", 405), ("GET", "/missing", 404)])
def test_loopback_decoy_only_exposes_allowlisted_routes_and_methods(method, path, expected):
    runtime = LoopbackDecoyRuntime(port=0, recorder=lambda *_: pytest.fail("unapproved request recorded"))
    try:
        status = runtime.activate("deployment-allowlist", "decoy-allowlist")
        connection = http.client.HTTPConnection("127.0.0.1", status["port"], timeout=3)
        connection.request(method, path)
        response = connection.getresponse()
        response.read()
        connection.close()
        assert response.status == expected
        assert runtime.status("deployment-allowlist")["interactions"] == 0
    finally:
        runtime.stop_all()


def test_loopback_runtime_is_single_instance_and_emergency_shutdown_stops_it():
    runtime = LoopbackDecoyRuntime(port=_free_loopback_port(), recorder=lambda *_: None)
    runtime.activate("deployment-one", "decoy-one")
    try:
        with pytest.raises(RuntimeError, match="Only one"):
            runtime.activate("deployment-two", "decoy-two")
        stopped = runtime.stop("deployment-one", emergency=True)
        assert stopped["state"] == "stopped"
        assert stopped["stop_reason"] == "emergency_shutdown"
    finally:
        runtime.stop_all()
