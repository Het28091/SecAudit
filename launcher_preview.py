"""Isolated UI preview. No live keys, database or destination are mounted."""
from pathlib import Path
import secrets
import sys

sys.path.insert(0, "/app")
from app import create_app, outbound_policy
from dojo import DojoError
from waitress import create_server
from werkzeug.security import generate_password_hash
from werkzeug.wrappers import Response


class Disconnected:
    def __getattr__(self, name):
        raise DojoError


def preview():
    password = Path("/preview-password").read_text().strip()
    if len(password) < 16:
        raise SystemExit(2)
    app = create_app(Path("/data/settings.db"), secrets.token_bytes(32),
                     generate_password_hash(password), Disconnected(), secrets.token_bytes(32))
    server = create_server(preview_handler(app), host="0.0.0.0", port=8090, max_request_body_size=2000001,
          inbuf_overflow=2100000, outbuf_high_watermark=524288, outbuf_overflow=1048576)
    sys.addaudithook(outbound_policy(frozenset()))
    server.run()


def preview_handler(app):
    app.config["SESSION_COOKIE_NAME"] = "secaudit_preview"
    expected = "127.0.0.2:8091"

    def guarded(env, start_response):
        if env.get("HTTP_HOST") != expected or (env["REQUEST_METHOD"] != "GET" and
                env.get("HTTP_ORIGIN") != "http://" + expected):
            return Response(status=403)(env, start_response)
        # The original app still enforces its loopback host, origin and owner checks.
        env["HTTP_HOST"] = "127.0.0.1:8090"
        if env["REQUEST_METHOD"] != "GET":
            env["HTTP_ORIGIN"] = "http://127.0.0.1:8090"
        return app(env, start_response)

    @app.after_request
    def banner(response):
        if response.mimetype == "text/html":
            response.set_data(response.get_data().replace(b"<body>", b"<body><p role='status'>"
                b"BRANCH PREVIEW / Separate workspace / DefectDojo disconnected / Use synthetic data only</p>", 1))
        return response

    return guarded


if __name__ == "__main__":
    preview()
