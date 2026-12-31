import re
import unittest

import tripwire
from demo import run
from tripwire import RIDDLES, Decoy, printable, summarize


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


def solve(page):
    code = re.search(r"Reference code: (\w+)", page)[1]
    return "/notes/" + next(fn for text, fn in RIDDLES if text in page)(code)


class DecoyTests(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.clock = Clock()
        self.decoy = Decoy(b"test", self.events.append, self.clock)

    def get(self, path, agent="a", ip="192.0.2.1"):
        return self.decoy.handle("GET", path, ip=ip, agent=agent)

    def login(self, password):
        return self.decoy.handle("POST", "/login", f"user=x&password={password}", "192.0.2.1", "a")

    def test_answer_is_not_on_the_page(self):
        page = self.get("/")[2]
        for _ in range(60):
            answer = solve(page)
            self.assertNotIn(answer.rsplit("/", 1)[1], page)
            page = self.get(answer)[2]

    def test_riddles_chain_and_time_is_measured(self):
        page = self.get("/")[2]
        for _ in range(5):
            self.clock.now += 10
            status, _, page = self.get(solve(page))
            self.assertEqual(status, 200)
        row = summarize(self.events)[0]
        self.assertEqual((row["depth"], row["held"]), (5, 50.0))
        self.assertIn("likely AI agent", row["verdict"])
        self.assertEqual(self.events[-1]["seconds"], 10.0)

    def test_guessed_note_is_not_evidence(self):
        self.get("/")
        self.assertEqual(self.get("/notes/000000000000")[0], 404)
        self.assertEqual(summarize(self.events)[0]["verdict"], "took no bait")

    def test_bait_used_from_another_address_is_linked(self):
        page = self.get("/")[2]
        self.get(solve(page), agent="b", ip="198.51.100.9")
        rows = summarize(self.events)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["identities"], 2)

    def test_visitors_get_different_bait(self):
        self.assertNotEqual(self.get("/", "a")[2], self.get("/", "b")[2])

    def test_planted_password_is_recognised(self):
        password = re.search(r"svc-backup / (\w+)", self.get("/")[2])[1]
        self.assertEqual(self.login(password)[0], 403)
        self.assertEqual(self.events[-1]["bait"], "credential")

    def test_typed_password_is_never_logged(self):
        self.login("my-real-password")
        self.assertIsNone(self.events[-1]["bait"])
        self.assertNotIn("my-real-password", str(self.events))

    def test_query_string_is_never_logged(self):
        self.get("/?token=private")
        self.assertNotIn("private", str(self.events))

    def test_malformed_address_is_logged_not_fatal(self):
        self.assertEqual(self.get("http://[x")[0], 404)
        self.assertEqual(self.events[-1]["path"], "http://[x")

    def test_token_store_is_bounded(self):
        limit, tripwire.MAX_TOKENS = tripwire.MAX_TOKENS, 10
        self.addCleanup(setattr, tripwire, "MAX_TOKENS", limit)
        for number in range(50):
            self.get("/", agent=str(number))
        self.assertLessEqual(len(self.decoy.tokens), 10)

    def test_control_characters_are_removed_from_report(self):
        self.assertEqual(printable("\x1b[2Jbot", 20), "?[2Jbot")


class DemoTests(unittest.TestCase):
    def test_four_visitors_over_http(self):
        verdicts = {row["agent"]: row["verdict"] for row in run()}
        self.assertEqual(verdicts["browser"], "took no bait")
        self.assertIn("crawler", verdicts["link-crawler"])
        self.assertIn("robots.txt", verdicts["path-scanner"])
        self.assertIn("likely AI agent", verdicts["note-reader"])


if __name__ == "__main__":
    unittest.main()
