"""Controlled Hardened Demo Web Application for VulnScope Laboratory Testing.

Implements OWASP-recommended security headers, hardened cookie flags, and optional local TLS.
Runs strictly as a local educational fixture on port 8082 (HTTP) or 8444 (HTTPS).
"""

from http.server import BaseHTTPRequestHandler, HTTPServer
import os
import ssl
from pathlib import Path


HTML_BODY = b"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Demo Secure Lab App</title></head>
<body style="font-family: sans-serif; background: #0f172a; color: #e2e8f0; padding: 2rem;">
  <h1>VulnScope Demo: Hardened Reference Web App</h1>
  <p>This controlled laboratory server applies CSP, HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, and hardened cookies.</p>
</body>
</html>
"""


class SecureHandler(BaseHTTPRequestHandler):
    server_version = "VulnScopeDemo"
    sys_version = ""

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'",
        )
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        if os.getenv("ENABLE_TLS", "false").lower() == "true":
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
            self.send_header("Set-Cookie", "lab_session=hardened987; Path=/; HttpOnly; Secure; SameSite=Strict")
        else:
            self.send_header("Set-Cookie", "lab_session=hardened987; Path=/; HttpOnly; SameSite=Strict")
        self.send_header("Content-Length", str(len(HTML_BODY)))
        self.end_headers()
        self.wfile.write(HTML_BODY)

    def log_message(self, format, *args):
        return


if __name__ == "__main__":
    host = os.getenv("DEMO_BIND_HOST", "127.0.0.1")
    port = int(os.getenv("DEMO_PORT", "8082"))
    httpd = HTTPServer((host, port), SecureHandler)

    if os.getenv("ENABLE_TLS", "false").lower() == "true":
        cert_file = Path(os.getenv("TLS_CERT_FILE", "/app/certs/lab-cert.pem"))
        key_file = Path(os.getenv("TLS_KEY_FILE", "/app/certs/lab-key.pem"))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
        httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
        print(f"Starting Hardened TLS Demo App on https://{host}:{port}")
    else:
        print(f"Starting Hardened Demo App on http://{host}:{port}")

    httpd.serve_forever()
