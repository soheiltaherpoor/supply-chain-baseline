import json
import threading
import unittest
from http.server import HTTPServer
from urllib.error import HTTPError
from urllib.request import urlopen

from app.app import Handler, status


class App(unittest.TestCase):
    def test_status(self):
        self.assertEqual(status(), {"status": "ok"})

    def test_healthz_and_unknown_path(self):
        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = "http://127.0.0.1:%d" % server.server_port
        with urlopen(base + "/healthz") as reply:
            self.assertEqual(json.load(reply), {"status": "ok"})
        with self.assertRaises(HTTPError) as err:
            urlopen(base + "/nope")
        self.assertEqual(err.exception.code, 404)


if __name__ == "__main__":
    unittest.main()
