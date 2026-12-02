"""TEST ONLY: local HTTP CONNECT proxy. Every tunnel is spliced to the local TLS fake upstream.
PROXY_USER=user:pass makes it demand Basic proxy auth. Each request line is logged to proxy.log."""
import base64
import os
import socket
import threading

LISTEN = ("127.0.0.1", int(os.environ.get("PROXY_PORT", "3128")))
TARGET = ("127.0.0.1", int(os.environ.get("UP_PORT", "8771")))
USER = os.environ.get("PROXY_USER")
WORK = os.environ.get("E2E_WORK", "/tmp/agy-guard-e2e")
os.makedirs(WORK, exist_ok=True)
LOG = os.environ.get("PROXY_LOG", os.path.join(WORK, "proxy.log"))


def pump(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    try:
        dst.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def handle(c):
    try:
        buf = b""
        while b"\r\n\r\n" not in buf:
            data = c.recv(4096)
            if not data:
                return
            buf += data
        head, rest = buf.split(b"\r\n\r\n", 1)
        lines = head.decode("latin1").split("\r\n")
        method, target, _ = lines[0].split(" ", 2)
        hdrs = {l.split(":", 1)[0].lower(): l.split(":", 1)[1].strip() for l in lines[1:] if ":" in l}
        ok = True
        if USER:
            ok = hdrs.get("proxy-authorization") == "Basic " + base64.b64encode(USER.encode()).decode()
        with open(LOG, "a") as f:
            f.write(f"{method} {target} auth={'ok' if ok else 'MISSING/BAD'}\n")
        if not ok:
            c.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=t\r\n"
                      b"Content-Length: 0\r\n\r\n")
            return
        if method != "CONNECT":
            c.sendall(b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\n\r\n")
            return
        up = socket.create_connection(TARGET)
        c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        if rest:
            up.sendall(rest)
        t = threading.Thread(target=pump, args=(up, c), daemon=True)
        t.start()
        pump(c, up)
        t.join(5)
        up.close()
    except OSError:
        pass
    finally:
        c.close()


srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(LISTEN)
srv.listen(64)
while True:
    conn, _ = srv.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
