"""Recon must never contact an out-of-scope URL, nor write unless --allow-intrusive is given."""
import json
import os
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "engine"))
os.environ["no_proxy"] = os.environ["NO_PROXY"] = "127.0.0.1,localhost"
import osint as O  # noqa: E402
import recon as R  # noqa: E402
from scope import Scope  # noqa: E402

quiet = lambda *_: None  # noqa: E731
SPEC = {"security": [{"b": []}], "paths": {
    "/cache": {"delete": {}}, "/emails/send": {"post": {}}, "/me": {"get": {}}, "/login-only": {"get": {}},
    "@evil.example/x": {"get": {}}}}


class Handler(BaseHTTPRequestHandler):
    def _do(self):
        self.server.log.append((self.command, self.headers["Host"].split(":")[0], self.path))
        port, code, loc, body = self.server.server_port, 200, None, "ok"
        if self.path == "/openapi.json":
            body = json.dumps(SPEC)
        elif self.path == "/away":
            code, loc = 302, f"http://localhost:{port}/secret"
        elif self.path.startswith("/sso"):
            code, loc = 302, f"http://localhost:{port}/sso{self.path[4:]}"
        elif self.path == "/accent":
            code, loc = 302, "/caf\u00e9 x"
        elif self.path in ("/near", "/login-only"):
            code, loc = 302, "/login"
        self.send_response(code)
        if loc:
            self.send_header("Location", loc)
        self.end_headers()
        if self.path == "/stream":
            try:
                for _ in range(50):
                    self.wfile.write(b"data: x\n")
                    self.wfile.flush()
                    time.sleep(0.1)
            except OSError:
                pass
            return
        self.wfile.write(body.encode())

    do_GET = do_POST = do_DELETE = _do

    def log_message(self, *_):
        pass


class ReconScope(unittest.TestCase):
    def setUp(self):
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.srv.log = []
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.url = f"http://127.0.0.1:{self.srv.server_port}"

    def scope(self, inn=("127.0.0.1",), out=("localhost",)):
        return Scope(list(inn), list(out), [self.url])

    def test_out_of_scope_seed_is_never_contacted(self):
        sc = self.scope(["example.com"], ["127.0.0.1"])
        R.platform_recon(sc, quiet)
        R.openapi_recon(sc, quiet, allow_intrusive=True)
        R.spa_recon(sc, log=quiet)
        O.probe_hosts([self.url.split("//")[1]], sc, quiet)
        with mock.patch.object(R, "which", return_value="/bin/katana"), \
                mock.patch("subprocess.run") as run:
            R._katana_urls(sc, quiet)
        run.assert_not_called()
        self.assertEqual(self.srv.log, [])

    def test_redirects_are_followed_only_inside_scope(self):
        self.assertEqual(R.fetch(self.url + "/near", self.scope())[2], self.url + "/login")
        status, _, final, _ = R.fetch(self.url + "/away", self.scope())
        self.assertEqual((status, final), (302, self.url + "/away"))
        self.assertNotIn("localhost", {h for _, h, _ in self.srv.log})

    def test_auth_sweep_is_read_only_by_default(self):
        items = R.openapi_recon(self.scope(), quiet)
        self.assertEqual({m for m, _, _ in self.srv.log}, {"GET"})
        self.assertEqual([i["url"] for i in items if i["source"] == "auth-sweep"], [self.url + "/me"])
        self.assertFalse([i for i in items if "evil" in i["url"]])
        R.openapi_recon(self.scope(), quiet, allow_intrusive=True)
        self.assertIn(("DELETE", "127.0.0.1", "/cache"), self.srv.log)

    def test_platform_and_fingerprint_keep_the_port(self):
        R.platform_recon(self.scope(), quiet)
        self.assertIn(("GET", "127.0.0.1", "/robots.txt"), self.srv.log)
        with mock.patch.object(O, "_pd_httpx", return_value=None):
            live, _ = O.probe_hosts([self.url.split("//")[1]], self.scope(), quiet)
        self.assertEqual(live[0]["url"], self.url + "/")

    def test_streaming_body_is_cut_at_the_timeout(self):
        t = time.monotonic()
        status, body = R._probe(self.url + "/stream", self.scope(), 0.5)
        self.assertEqual(status, 200)
        self.assertIn("data: x", body)
        self.assertLess(time.monotonic() - t, 2)

    def test_non_ascii_redirect_is_followed(self):
        self.assertEqual(R.fetch(self.url + "/accent", self.scope())[0], 200)

    def test_url_encoding_never_hides_a_confusing_host(self):
        self.assertEqual(R._ascii_url("https://b\u00fccher.example/a b"), "https://xn--bcher-kva.example/a%20b")
        with mock.patch.object(R, "_request") as req:
            for u in ("http://evil.example\\@127.0.0.1/", "http://evil.example /@127.0.0.1"):
                self.assertEqual(R.fetch(u, self.scope())[0], 0)
        req.assert_not_called()

    def test_param_reflected_into_external_redirect_is_kept(self):
        items = [{"url": self.url + "/sso?next=FUZZ", "param": "next"}]
        self.assertEqual(R.prune_inert_params(items, self.scope(), quiet), items)
        self.assertNotIn("localhost", {h for _, h, _ in self.srv.log})

    def test_katana_is_confined_to_the_seed_host(self):
        with mock.patch.object(R, "which", return_value="/bin/katana"), \
                mock.patch("subprocess.run") as run:
            run.return_value = mock.Mock(stdout="", stderr="", returncode=0)
            R._katana_urls(self.scope(), quiet)
        cmd = run.call_args[0][0]
        self.assertIn("-dr", cmd)
        self.assertEqual(cmd[cmd.index("-fs") + 1], "fqdn")


if __name__ == "__main__":
    unittest.main()
