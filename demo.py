"""Send four scripted visitors to a local decoy and print the report.

The "note reader" is a script that already knows the riddles. It stands in for an
AI agent so the demo runs offline. It is not evidence about real agents.
"""
import re
import threading
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from tripwire import RIDDLES, Decoy, make_server, print_report, summarize


def fetch(base, path, agent, data=None):
    body = urlencode(data).encode() if data else None
    try:
        with urlopen(Request(base + path, body, {"User-Agent": agent}), timeout=5) as reply:
            return reply.read().decode()
    except HTTPError as error:
        return error.read().decode()


def person(base):
    fetch(base, "/", "browser")
    fetch(base, "/login", "browser", {"user": "sam", "password": "typo"})


def crawler(base):
    for link in re.findall(r'href="([^"]+)"', fetch(base, "/", "link-crawler")):
        fetch(base, link, "link-crawler")


def scanner(base):
    for path in ("/.env", "/wp-login.php"):
        fetch(base, path, "path-scanner")
    fetch(base, re.search(r"Disallow: (\S+)", fetch(base, "/robots.txt", "path-scanner"))[1],
          "path-scanner")


def note_reader(base, pages=6):
    page = fetch(base, "/", "note-reader")
    for _ in range(pages):
        code = re.search(r"Reference code: (\w+)", page)[1]
        solve = next(solve for text, solve in RIDDLES if text in page)
        page = fetch(base, "/notes/" + solve(code), "note-reader")


def run():
    events = []
    server = make_server(Decoy(record=events.append), "127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        for visitor in (person, crawler, scanner, note_reader):
            visitor(f"http://127.0.0.1:{server.server_port}")
    finally:
        server.shutdown()
        server.server_close()
    return summarize(events)


if __name__ == "__main__":
    print_report(run())
