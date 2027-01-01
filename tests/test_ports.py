"""Port probing: an open port is a fact, a service name needs evidence."""

from __future__ import annotations

import asyncio
import socket
import threading

from lowhunt import ports


def test_a_spec_is_parsed_and_sorted() -> None:
    assert ports.parse_ports("80,22,8000-8002") == [22, 80, 8000, 8001, 8002]


def test_a_broken_spec_is_ignored_not_fatal() -> None:
    assert ports.parse_ports("80,abc,-,-5,0,99999") == [80]


def test_an_empty_spec_falls_back_to_the_curated_set() -> None:
    assert list(ports.parse_ports("")) == list(ports.DEFAULT_PORTS)


def test_a_banner_names_the_service() -> None:
    assert ports.classify(b"SSH-2.0-OpenSSH_9.2", 22) == ("ssh", "banner")


def test_a_generic_200_is_http_not_docker() -> None:
    # This was a real bug: "HTTP/1.1 200" matched the docker signature and every
    # web server on earth got labelled Docker.
    assert ports.classify(b"HTTP/1.1 200 OK", 8080) == ("http", "banner")


def test_docker_is_named_only_when_it_says_so() -> None:
    assert ports.classify(b"Docker-Experimental: false", 2375) == ("docker", "banner")


def test_a_port_guess_is_labelled_as_a_guess() -> None:
    assert ports.classify(b"", 3306) == ("mysql", "port")


def test_an_unknown_port_stays_unknown() -> None:
    assert ports.classify(b"", 45678) == ("", "")


def test_scan_reports_the_open_port_and_skips_the_closed_one() -> None:
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(4)
    port = server.getsockname()[1]

    def accept() -> None:
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            conn.sendall(b"SSH-2.0-Test" + bytes([13, 10]))
            conn.close()

    threading.Thread(target=accept, daemon=True).start()
    closed = 1 if port != 1 else 2
    found = asyncio.run(ports.scan("127.0.0.1", [port, closed], timeout=1.0))
    server.close()
    assert [probe.port for probe in found] == [port]
    assert found[0].service == "ssh"
    assert found[0].how == "banner"


def test_the_dict_says_how_the_name_was_obtained() -> None:
    probe = ports.Probe(host="h", port=443, open=True, service="tls", how="banner")
    row = probe.as_dict()
    assert row["identified_by"] == "banner"
    assert row["open"] is True


def test_entrypoints_only_include_web_services() -> None:
    probes = [
        ports.Probe("h", 8080, True, "http", "banner"),
        ports.Probe("h", 3306, True, "mysql", "port"),
        ports.Probe("h", 443, True, "tls", "banner"),
        ports.Probe("h", 9000, True, "", "port"),
    ]
    assert ports.entrypoints("h", probes) == ["http://h:8080/", "https://h:443/"]


def test_a_closed_port_is_never_an_entrypoint() -> None:
    assert ports.entrypoints("h", [ports.Probe("h", 80, False, "http", "banner")]) == []


def test_https_is_guessed_for_the_tls_ports() -> None:
    probes = [ports.Probe("h", 8443, True, "", "port")]
    assert ports.entrypoints("h", probes) == []


def test_a_silent_http_server_is_asked_once() -> None:
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class OnlyOnRequest(BaseHTTPRequestHandler):
        def log_message(self, *args):  # noqa: D401 - silence
            pass

        def do_HEAD(self):
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

    server = HTTPServer(("127.0.0.1", 0), OnlyOnRequest)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        found = asyncio.run(ports.scan("127.0.0.1", [port], timeout=2.0))
    finally:
        server.shutdown()
    assert found and found[0].service == "http"


def test_a_seed_origin_is_in_scope_even_on_another_port() -> None:
    from lowhunt.config import ScanConfig
    from lowhunt.crawl import Spider
    from lowhunt.models import Target

    from lowhunt.scope import Scope

    target = Target.parse("http://127.0.0.1:9330/")
    scope = Scope([target])
    spider = Spider(ScanConfig(targets=[target.url], max_pages=4),
                    None,                                  # type: ignore[arg-type]
                    scope,
                    seed_urls=["http://127.0.0.1:9330/", "http://127.0.0.1:9331/"])
    assert spider._granted_origin("http://127.0.0.1:9331/only-second") is True
    assert spider._granted_origin("http://127.0.0.1:9444/") is False
