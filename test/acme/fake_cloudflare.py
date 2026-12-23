# A stand-in for Cloudflare's DNS API that publishes records to pebble-challtestsrv.
import json, urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

names = {}

def dns(path, body):
    urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
        "http://127.0.0.1:8055/" + path, json.dumps(body).encode())

class H(BaseHTTPRequestHandler):
    def reply(self, result, ok=True):
        body = json.dumps({"success": ok, "errors": [], "result": result}).encode()
        self.send_response(200 if ok else 403)
        self.end_headers()
        self.wfile.write(body)

    def authorized(self):
        return self.headers["Authorization"] == "Bearer test-token"

    def do_GET(self):
        if not self.authorized():
            return self.reply(None, False)
        self.reply([{"id": "zone1"}] if "name=example.test" in self.path else [])

    def do_POST(self):
        if not self.authorized():
            return self.reply(None, False)
        r = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        names["rec1"] = r["name"] + "."
        dns("set-txt", {"host": r["name"] + ".", "value": r["content"].strip('"')})
        print("added", r["name"], flush=True)
        self.reply({"id": "rec1"})

    def do_DELETE(self):
        dns("clear-txt", {"host": names.pop("rec1")})
        print("deleted", flush=True)
        self.reply({"id": "rec1"})

HTTPServer(("127.0.0.1", 8066), H).serve_forever()
