"""Exercise the deployed Nginx rules with temporary TLS and a loopback backend."""
import http.server
import pathlib
import socket
import subprocess
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parents[1] / "nginx"


class Backend(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(f"{self.headers['Host']} {self.headers['X-Forwarded-Proto']} {self.path}".encode())

    def log_message(self, *args):
        pass


def check(host, path, expected, method="GET"):
    result = subprocess.check_output([
        "curl", "-X", method, "--silent", "--show-error", "--noproxy", "*", "--max-time", "3",
        "--cacert", "fullchain.pem", "--resolve", f"{host}:{port}:127.0.0.1",
        "-H", "X-Forwarded-Proto: http", "-w", " %{http_code}",
        f"https://{host}:{port}{path}",
    ], cwd=tmp, text=True)
    if result != expected and not (expected == "404" and result.endswith(" 404")):
        raise AssertionError((host, path, result, expected))


with tempfile.TemporaryDirectory() as directory, http.server.HTTPServer(("127.0.0.1", 0), Backend) as backend:
    tmp = pathlib.Path(directory)
    threading.Thread(target=backend.serve_forever, daemon=True).start()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    auth, admin = "auth.iam.test", "admin.iam.test"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", f"/CN={auth}", "-addext", f"subjectAltName=DNS:{auth},DNS:{admin}",
        "-keyout", "privkey.pem", "-out", "fullchain.pem",
    ], cwd=tmp, check=True, stderr=subprocess.PIPE)
    for site in ("portal", "admin"):
        (tmp / site).mkdir()
        (tmp / site / "index.html").write_text(site)
    for source in ROOT.iterdir():
        if source.suffix in (".conf", ".inc"):
            config = source.read_text().replace("/etc/nginx/conf.d", directory)
            config = config.replace("/etc/nginx/tls", directory).replace("/srv", directory)
            config = config.replace("listen 443", f"listen 127.0.0.1:{port}")
            config = config.replace("host.docker.internal:8080", f"127.0.0.1:{backend.server_port}")
            (tmp / source.name).write_text(config.replace("/dev/stdout", "access.log"))
    (tmp / "logs").mkdir()
    (tmp / "test.conf").write_text("daemon off; pid nginx.pid; events {} http { access_log default.log; include iam.conf; }")
    nginx = subprocess.Popen(["nginx", "-p", directory + "/", "-c", "test.conf", "-e", "stderr"])
    try:
        for _ in range(50):
            if nginx.poll() is not None:
                raise RuntimeError("nginx failed to start")
            if (tmp / "nginx.pid").exists():
                break
            time.sleep(0.05)
        check(auth, "/login", "portal 200")
        check(auth, "/invite", "portal 200")
        check(admin, "/accounts", "admin 200")
        for path in ("/oauth2/authorize", "/.well-known/openid-configuration", "/.well-known/jwks.json",
                     "/api/auth/login", "/api/iam/me",
                     "/api/invitations/preview", "/api/invitations/accept"):
            check(auth, path, f"{auth}:8443 https {path} 200")
            check(admin, path, "404")
        continuation = "/oauth2/authorize?invitation_context=test-context"
        check(auth, continuation, f"{auth}:8443 https {continuation} 200")
        callback = "/bff/admin/callback?code=test-code"
        check(admin, callback, f"{admin}:8443 https {callback} 200")
        check(auth, callback, "404")
        for host in (auth, admin):
            for path in ("/internal/iam/wechat/access-token",
                         "/internal/iam/tenants/22222222-2222-4222-8222-222222222222/wechat/recipients/resolve"):
                check(host, path + "?access_token=mock-private", "404", "POST")
                check(host, path, "404", "POST")
            for path in ("/internal/iam/auth-state", "/api/admin/keys", "/actuator/metrics",
                         "/internal/iam/tenants/test/members", "/internal/iam/tenants/test/members/batch",
                         "/internal/iam/tenants/test/members/active-batch",
                         "/internal/iam/tenants/test/members/test/invitation-grant"):
                check(host, path, "404")
    finally:
        nginx.terminate()
        nginx.wait()
        backend.shutdown()
    logs = (tmp / "access.log").read_text()
    assert "mock-private" not in logs and "mock-private" not in (tmp / "default.log").read_text()
    assert "/bff/admin/callback" in logs and "test-code" not in logs
    assert "test-code" not in (tmp / "default.log").read_text()
    assert "test-context" not in logs and "test-context" not in (tmp / "default.log").read_text()

for released in (port, backend.server_port):
    with socket.socket() as probe:
        probe.settimeout(1)
        assert probe.connect_ex(("127.0.0.1", released)) != 0, f"Port {released} still in use"
