"""Controlled Insecure Demo Web Application for VulnScope Laboratory Testing.

Intentionally omits security headers, sets insecure cookies, and exposes a verbose Server banner.
Runs strictly as a local educational fixture on port 8081.
"""

from http.server import BaseHTTPRequestHandler, HTTPServer
import os


HTML_BODY = b"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Demo Insecure Lab App</title></head>
<body style="font-family: sans-serif; background: #1e293b; color: #f8fafc; padding: 2rem;">
  <h1>VulnScope Demo: Intentionally Misconfigured Web App</h1>
  <p>This controlled laboratory server intentionally omits HTTP security headers and sets an unprotected cookie for defensive testing.</p>
</body>
</html>
"""


class InsecureHandler(BaseHTTPRequestHandler):
    server_version = "DemoApache/2.4.49"
    sys_version = "(LabPython)"

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("X-Powered-By", "DemoFramework/1.2.0")
        # Intentionally insecure cookie missing HttpOnly, Secure, and SameSite
        self.send_header("Set-Cookie", "lab_session=demo12345; Path=/")
        self.send_header("Content-Length", str(len(HTML_BODY)))
        self.end_headers()
        self.wfile.write(HTML_BODY)

    def log_message(self, format, *args):
        return


if __name__ == "__main__":
    host = os.getenv("DEMO_BIND_HOST", "127.0.0.1")
    port = int(os.getenv("DEMO_PORT", "8081"))
    print(f"Starting Insecure Demo App on http://{host}:{port}")
    HTTPServer((host, port), InsecureHandler).serve_forever()
