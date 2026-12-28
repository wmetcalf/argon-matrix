"""Local-only test, with a loopback origin that records forwarded paths."""
from http.server import BaseHTTPRequestHandler, HTTPServer
from http.client import HTTPConnection
from pathlib import Path
import subprocess, tempfile, threading, socket, sys, time

received = []
class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        received.append(self.path)
        self.send_response(204)
        self.end_headers()

with HTTPServer(("127.0.0.1", 0), Origin) as origin, tempfile.TemporaryDirectory() as tmp:
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    cfg = Path(tmp) / "test.cfg"
    proxy, plugin, policy = sys.argv[1:]
    def configure(ids):
        cfg.write_text(f'plugin "{plugin}" argon_http_plugin "{policy}" {ids}\nauth iponly\nallow * 127.0.0.1 127.0.0.1 {origin.server_port}\ndeny *\nproxy -i127.0.0.1 -p{port}\n')
    configure("deny.post")
    assert subprocess.run([proxy, cfg], timeout=4).returncode != 0
    import json
    conflict = json.loads(Path(policy).read_text())
    conflict["request"][0]["strings"]["a"]["path"] = "request.body"
    original = policy
    policy = str(Path(tmp) / "conflict.json")
    Path(policy).write_text(json.dumps(conflict))
    configure("deny.path")
    assert subprocess.run([proxy, cfg], timeout=4).returncode != 0
    policy = original
    configure("deny.path deny.query")
    proc = subprocess.Popen([proxy, cfg])
    try:
        for _ in range(80):
            try:
                with socket.create_connection(("127.0.0.1",port),timeout=0.5):
                    break
            except OSError:
                time.sleep(.05)
        for path in ["/ok", "/argon-path-marker", "/argon-path-mark%65r", "/?x=argon-query-marker","/again"]:
            c = HTTPConnection("127.0.0.1",port,timeout=4)
            c.request("GET",f"http://127.0.0.1:{origin.server_port}{path}")
            resp=c.getresponse()
            print(path,resp.status,flush=True)
            assert resp.status == (204 if path in ("/ok","/again") else 503)
            c.close()
        assert received==["/ok","/again"],received
    finally:
        proc.terminate()
        try: proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        origin.shutdown()
