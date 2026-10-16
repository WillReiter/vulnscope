"""A one-page local web tool: serves an HTML page, its data as JSON, and saves posted edits.

Used by the hand-work steps (calibrate grade, review_judge). Binds to 127.0.0.1 only.
"""

import json
import webbrowser
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def serve(
    page: Path,
    data: Callable[[], dict],
    save: Callable[[dict], str | None],
    port: int,
    label: str,
) -> None:
    """GET / is the page, GET /data is data(), POST /save calls save(body), which returns an
    error message or None."""

    class Handler(BaseHTTPRequestHandler):
        def send(self, status: int, body: bytes, kind: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path == "/":
                self.send(200, page.read_bytes(), "text/html; charset=utf-8")
            elif self.path == "/data":
                self.send(200, json.dumps(data()).encode(), "application/json")
            else:
                self.send(404, b"not found", "text/plain")

        def do_POST(self) -> None:
            try:
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                error = save(body)
            except (ValueError, KeyError, TypeError) as e:
                error = f"bad request: {e}"
            if error:
                self.send(400, error.encode(), "text/plain")
            else:
                self.send(204, b"", "text/plain")

        def log_message(self, *args) -> None:  # keep the terminal quiet
            pass

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    url = f"http://127.0.0.1:{port}/"
    print(f"{label} at {url}; changes save as you go. Ctrl-C to stop.")
    webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


def write_jsonl(path: Path, rows: list[dict]) -> None:
    """Replace the file atomically, so a crash mid-write can't lose hand work."""
    tmp = path.with_suffix(".tmp")
    tmp.write_text("".join(json.dumps(row) + "\n" for row in rows))
    tmp.replace(path)
