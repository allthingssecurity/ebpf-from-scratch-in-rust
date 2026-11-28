# Plays the agent's API host on 127.0.0.1:8088: answers every GET.
from http.server import BaseHTTPRequestHandler, HTTPServer

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"reply":"looks good"}\n')
    def log_message(self, *a):
        pass

HTTPServer(("127.0.0.1", 8088), H).serve_forever()
