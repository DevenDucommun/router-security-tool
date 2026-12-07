"""Runtime-location overrides used by the Docker image.

The image pip-installs the package into site-packages, where the repo-relative
defaults (web/dist next to src/) do not exist. These env vars let it serve the
SPA and listen on a published port.
"""

import importlib
from unittest.mock import patch

from fastapi.testclient import TestClient


def _reload_main():
    import api.main

    return importlib.reload(api.main)


def test_web_dist_override_serves_spa(tmp_path, monkeypatch):
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text('<div id="root"></div>')
    (dist / "assets" / "app.js").write_text("console.log(1)")
    monkeypatch.setenv("ROUTER_SECURITY_WEB_DIST", str(dist))
    try:
        client = TestClient(_reload_main().app)
        assert 'id="root"' in client.get("/").text
        assert 'id="root"' in client.get("/history").text  # SPA fallback
        assert client.get("/assets/app.js").status_code == 200
        assert client.get("/api/health").json()["status"] == "ok"
    finally:
        monkeypatch.delenv("ROUTER_SECURITY_WEB_DIST")
        _reload_main()


def test_spa_fallback_never_serves_files_outside_web_dist(tmp_path, monkeypatch):
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text('<div id="root"></div>')
    (dist / "favicon.svg").write_text("<svg/>")
    secret = tmp_path / "secret.txt"
    secret.write_text("SECRET-OUTSIDE-DIST")
    (dist / "escape.txt").symlink_to(secret)
    monkeypatch.setenv("ROUTER_SECURITY_WEB_DIST", str(dist))
    try:
        client = TestClient(_reload_main().app)
        assert client.get("/favicon.svg").text == "<svg/>"  # in-root files still served
        absolute = str(secret).replace("/", "%2f")
        for attack in (
            "/..%2fsecret.txt",
            "/%2e%2e/secret.txt",
            "/%2e%2e%2fsecret.txt",
            "/" + absolute,
            "/escape.txt",  # symlink pointing out of the web root
        ):
            r = client.get(attack)
            assert "SECRET-OUTSIDE-DIST" not in r.text, attack
            assert 'id="root"' in r.text, attack  # falls back to the SPA
        r = client.get("/a%00b")  # unresolvable path: controlled fallback, not a 500
        assert r.status_code == 200 and 'id="root"' in r.text
    finally:
        monkeypatch.delenv("ROUTER_SECURITY_WEB_DIST")
        _reload_main()


def test_spa_symlink_loops_get_controlled_responses(tmp_path, monkeypatch):
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text('<div id="root"></div>')
    (dist / "loop").symlink_to(dist / "loop")  # a file symlink that points at itself
    monkeypatch.setenv("ROUTER_SECURITY_WEB_DIST", str(dist))
    try:
        client = TestClient(_reload_main().app)
        r = client.get("/loop")
        assert r.status_code == 200 and 'id="root"' in r.text  # falls back, no 500
        (dist / "index.html").unlink()
        (dist / "index.html").symlink_to(dist / "index.html")  # looping entry point
        client = TestClient(_reload_main().app)
        for route in ("/", "/history"):
            assert client.get(route).status_code == 404, route
    finally:
        monkeypatch.delenv("ROUTER_SECURITY_WEB_DIST")
        _reload_main()


def test_spa_entry_point_symlinked_outside_web_dist_is_refused(tmp_path, monkeypatch):
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    secret = tmp_path / "secret.txt"
    secret.write_text("SECRET-OUTSIDE-DIST")
    (dist / "index.html").symlink_to(secret)
    monkeypatch.setenv("ROUTER_SECURITY_WEB_DIST", str(dist))
    try:
        client = TestClient(_reload_main().app)
        for route in ("/", "/history"):
            r = client.get(route)
            assert r.status_code == 404, route
            assert "SECRET-OUTSIDE-DIST" not in r.text, route
    finally:
        monkeypatch.delenv("ROUTER_SECURITY_WEB_DIST")
        _reload_main()


def test_missing_web_dist_still_serves_api(tmp_path, monkeypatch):
    monkeypatch.setenv("ROUTER_SECURITY_WEB_DIST", str(tmp_path / "nope"))
    try:
        client = TestClient(_reload_main().app)
        assert client.get("/api/health").status_code == 200
        assert client.get("/").status_code == 404
    finally:
        monkeypatch.delenv("ROUTER_SECURITY_WEB_DIST")
        _reload_main()


def test_server_defaults_to_loopback(monkeypatch):
    monkeypatch.delenv("ROUTER_SECURITY_HOST", raising=False)
    monkeypatch.delenv("ROUTER_SECURITY_PORT", raising=False)
    from api import server

    with patch.object(server.uvicorn, "run") as run:
        server.main()
    assert run.call_args.kwargs["host"] == "127.0.0.1"
    assert run.call_args.kwargs["port"] == 8000


def test_server_host_and_port_overrides(monkeypatch):
    monkeypatch.setenv("ROUTER_SECURITY_HOST", "0.0.0.0")
    monkeypatch.setenv("ROUTER_SECURITY_PORT", "9001")
    from api import server

    with patch.object(server.uvicorn, "run") as run:
        server.main()
    assert run.call_args.kwargs["host"] == "0.0.0.0"
    assert run.call_args.kwargs["port"] == 9001
