"""Regression tests using separate browser sessions against the WSGI routes."""
import base64
import io
import os
import re
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlencode
from unittest.mock import patch
from wsgiref.util import setup_testing_defaults

from PIL import Image

import documents
from app import Application, create_app


class Client:
    def __init__(self, app):
        self.app = app
        self.cookie = ""
        self.csrf = ""

    def request(self, path, data=None, *, method=None, raw=None, media=None, query=""):
        env = {}
        setup_testing_defaults(env)
        env.update(PATH_INFO=path, QUERY_STRING=query, HTTP_COOKIE=self.cookie)
        if data is not None or raw is not None:
            body = urlencode({"csrf": self.csrf, **data}).encode() if raw is None else raw
            env.update(CONTENT_TYPE=media or "application/x-www-form-urlencoded",
                       CONTENT_LENGTH=str(len(body)), **{"wsgi.input": io.BytesIO(body)})
        env["REQUEST_METHOD"] = method or ("POST" if data is not None or raw is not None else "GET")
        result = {}

        def start(status, headers):
            result.update(status=int(status.split()[0]), headers=dict(headers))

        payload = b"".join(self.app(env, start))
        if "Set-Cookie" in result["headers"]:
            self.cookie = result["headers"]["Set-Cookie"].split(";", 1)[0]
        control = re.search(rb'name="csrf" value="([^"]+)"', payload)
        if control:
            self.csrf = control[1].decode()
        return result["status"], result["headers"], payload

    def signup(self, username):
        self.request("/signup")
        status, _, _ = self.request("/signup", {"username": username, "password": "test password 123!"})
        if status != 303:
            raise AssertionError(f"Signup returned {status}.")
        self.request("/")

    def upload(self, name, data):
        boundary = "TrustVaultTestBoundary"
        raw = (f'--{boundary}\r\nContent-Disposition: form-data; name="csrf"\r\n\r\n'
               f'{self.csrf}\r\n--{boundary}\r\nContent-Disposition: form-data; '
               f'name="document"; filename="{name}"\r\nContent-Type: application/octet-stream\r\n\r\n'
               ).encode() + data + f"\r\n--{boundary}--\r\n".encode()
        return self.request("/upload", raw=raw, media=f"multipart/form-data; boundary={boundary}")


class TrustVaultTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.app = Application(directory.name)
        self.owner, self.reader, self.stranger = [Client(self.app) for _ in range(3)]
        for client, name in [(self.owner, "owner"), (self.reader, "reader"), (self.stranger, "outsider")]:
            client.signup(name)
        self.original = b"Confidential sample\n<script>never executable</script>\n"
        status, headers, _ = self.owner.upload("Notes.txt", self.original)
        self.assertEqual(status, 303)
        self.url = headers["Location"]
        self.doc_id = self.url.rsplit("/", 1)[1]

    def share(self, permission="view"):
        status, _, _ = self.owner.request(self.url + "/share",
                                           {"recipient": "reader", "permission": permission})
        self.assertEqual(status, 303)

    def test_private_and_direct_access(self):
        for user in (self.reader, self.stranger):
            self.assertNotIn(b"Notes.txt", user.request("/")[2])
            for path in ("", "/view/1", "/download", "/audit"):
                self.assertEqual(user.request(self.url + path)[0], 404)
        self.assertEqual(Client(self.app).request(self.url + "/download")[0], 401)
        self.assertEqual(self.owner.request(self.url + "/download")[2], self.original)

    def test_view_role_and_immediate_revoke(self):
        self.share()
        self.assertIn(b"Notes.txt", self.reader.request("/")[2])
        status, headers, body = self.reader.request(self.url + "/view/1")
        self.assertEqual(status, 200)
        self.assertIn("no-store", headers["Cache-Control"])
        self.assertIn(b"data:image/png;base64,", body)
        self.assertNotIn(self.original, body)
        self.assertEqual(self.reader.request(self.url + "/download")[0], 403)
        self.share("download")
        self.assertEqual(self.reader.request(self.url + "/download")[2], self.original)
        self.assertEqual(self.owner.request(self.url + "/revoke", {"recipient": "reader"})[0], 303)
        self.assertNotIn(b"Notes.txt", self.reader.request("/")[2])
        for path in ("", "/view/1", "/download"):
            self.assertEqual(self.reader.request(self.url + path, query="token=old-link")[0], 404)

    def test_owner_controls_and_csrf(self):
        self.share("download")
        for route, params in [("share", {"recipient": "outsider", "permission": "download"}),
                              ("revoke", {"recipient": "reader"}), ("delete", {"confirm": "yes"})]:
            self.assertEqual(self.reader.request(self.url + "/" + route, params)[0], 404)
            self.assertEqual(self.owner.request(self.url + "/" + route, params | {"csrf": "bad"})[0], 403)
        self.assertEqual(self.owner.request(self.url + "/delete", {"confirm": "yes"})[0], 303)
        self.assertEqual(self.owner.request(self.url + "/download")[0], 404)
        self.assertEqual(self.reader.request(self.url + "/view/1")[0], 404)
        self.assertIn(b"delete", self.owner.request(self.url + "/audit")[2])

    def test_audit_counts_and_tamper_detection(self):
        self.share("download")
        self.reader.request(self.url + "/view/1")
        self.reader.request(self.url + "/download")
        self.owner.request(self.url + "/revoke", {"recipient": "reader"})
        self.assertEqual(self.reader.request(self.url + "/download")[0], 404)
        self.assertEqual(self.owner.request(self.url + "/audit")[0], 200)
        self.assertEqual(self.reader.request(self.url + "/audit")[0], 404)
        with self.app.store.transaction() as db:
            rows = db.execute("SELECT * FROM audit WHERE document_id = ? ORDER BY seq",
                              (self.doc_id,)).fetchall()
            self.assertEqual([r["action"] for r in rows], ["upload", "share", "view", "download", "revoke"])
            self.assertTrue(all(r["occurred_at"].endswith("+00:00") and r["actor_id"] for r in rows))
            valid = self.app.store.verify(db)
            for command in ("UPDATE audit SET action = 'fake' WHERE seq = 1",
                            "DELETE FROM audit WHERE seq = 1",
                            "INSERT OR REPLACE INTO audit SELECT * FROM audit WHERE seq = 1"):
                with self.assertRaises(sqlite3.IntegrityError):
                    db.execute(command)
            self.assertEqual(self.app.store.verify(db, valid), valid)
            db.execute("DROP TRIGGER audit_no_delete")
            db.execute("DELETE FROM audit WHERE seq = (SELECT MAX(seq) FROM audit)")
            with self.assertRaisesRegex(ValueError, "checkpoint"):
                self.app.store.verify(db, valid)
            db.execute("DROP TRIGGER audit_no_update")
            db.execute("UPDATE audit SET action = 'fake' WHERE seq = 1")
            with self.assertRaisesRegex(ValueError, "entry 1"):
                self.app.store.verify(db)

    def test_session_rotation_and_login_audit(self):
        self.assertEqual(self.reader.request("/logout", {})[0], 303)
        self.reader.request("/login")
        anonymous = self.reader.cookie
        self.assertEqual(self.reader.request("/login", {"username": "reader", "password": "wrong"})[0], 401)
        self.assertEqual(self.reader.request("/login", {"username": "reader",
                         "password": "test password 123!"})[0], 303)
        self.assertNotEqual(self.reader.cookie, anonymous)
        self.stranger.cookie = anonymous
        self.assertEqual(self.stranger.request(self.url + "/download")[0], 401)
        with self.app.store.transaction(write=False) as db:
            actions = db.execute("SELECT action FROM audit ORDER BY seq DESC LIMIT 2").fetchall()
            self.assertEqual([r["action"] for r in actions], ["login", "login_failed"])

    def test_concurrent_audit_appends_and_cached_link(self):
        self.share("download")
        with ThreadPoolExecutor(max_workers=4) as executor:
            statuses = list(executor.map(lambda _: self.reader.request(self.url + "/download")[0], range(8)))
        self.assertEqual(statuses, [200] * 8)
        self.owner.request(self.url + "/revoke", {"recipient": "reader"})
        self.assertEqual(self.reader.request(self.url + "/download")[0], 404)
        with self.app.store.transaction(write=False) as db:
            self.app.store.verify(db)
            count = db.execute("SELECT count(*) FROM audit WHERE document_id = ? AND action = 'download'",
                               (self.doc_id,)).fetchone()[0]
        self.assertEqual(count, 8)

    def test_image_round_trip_and_unsafe_upload(self):
        image = io.BytesIO()
        Image.new("RGB", (20, 10), "blue").save(image, format="PNG")
        status, headers, _ = self.owner.upload("diagram.png", image.getvalue())
        self.assertEqual(status, 303)
        self.assertIn(b"data:image/png", self.owner.request(headers["Location"] + "/view/1")[2])
        self.assertEqual(self.owner.request(headers["Location"] + "/download")[2], image.getvalue())
        self.assertEqual(self.owner.upload("page.html", b"<script>alert(1)</script>")[0], 400)
        self.assertEqual(self.owner.upload("fake.png", b"not an image")[0], 400)

    @unittest.skipUnless(documents.pdf_available(), "No PDF renderer is installed")
    def test_pdf_round_trip(self):
        image = io.BytesIO()
        first = Image.new("RGB", (30, 20), "green")
        second = Image.new("RGB", (30, 20), "blue")
        first.save(image, format="PDF", save_all=True, append_images=[second])
        status, headers, _ = self.owner.upload("demo.pdf", image.getvalue())
        self.assertEqual(status, 303)
        path = headers["Location"]
        status, _, first_page = self.owner.request(path + "/view/1")
        self.assertEqual(status, 200)
        status, _, second_page = self.owner.request(path + "/view/2")
        self.assertEqual(status, 200)
        first_png = re.search(rb'data:image/png;base64,([^"]+)', first_page)
        second_png = re.search(rb'data:image/png;base64,([^"]+)', second_page)
        self.assertIsNotNone(first_png)
        self.assertIsNotNone(second_png)
        self.assertIn(b"Page 2 of 2", second_page)
        self.assertNotEqual(first_png[1], second_png[1])
        self.assertEqual(self.owner.request(path + "/view/3")[0], 404)
        self.assertEqual(self.owner.request(path + "/download")[2], image.getvalue())
        self.assertEqual(self.owner.upload("bad.pdf", b"invalid PDF")[0], 400)

    def test_audit_failure_rolls_back_share(self):
        with patch.object(self.app.store, "log", side_effect=RuntimeError("audit storage unavailable")):
            with self.assertLogs("app", level="ERROR"):
                status = self.owner.request(self.url + "/share",
                                            {"recipient": "reader", "permission": "download"})[0]
        self.assertEqual(status, 500)
        self.assertEqual(self.reader.request(self.url + "/download")[0], 404)
        with self.app.store.transaction(write=False) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM grants").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT count(*) FROM audit WHERE action = 'share'").fetchone()[0], 0)
            self.app.store.verify(db)

    def test_production_state_survives_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ, {"TRUSTVAULT_AUDIT_KEY": "01" * 32}):
                client = Client(Application(directory, production=True))
                _, headers, _ = client.request("/signup")
                for flag in ("HttpOnly", "SameSite=Lax", "Secure"):
                    self.assertIn(flag, headers["Set-Cookie"])
                client.signup("persistent")
                status, headers, _ = client.upload("persistent.txt", b"saved content")
                self.assertEqual(status, 303)
                path = headers["Location"]
                restored = Application(directory, production=True)
                client.app = restored
                self.assertEqual(client.request(path + "/download")[2], b"saved content")
                with restored.store.transaction(write=False) as db:
                    self.assertTrue(restored.store.verify(db).startswith("4:"))

    def test_render_environment_and_health(self):
        with tempfile.TemporaryDirectory() as directory:
            b64_key = base64.b64encode(b"\x02" * 32).decode("ascii")
            with patch.dict(os.environ, {
                "RENDER": "true",
                "TRUSTVAULT_DATA": directory,
                "TRUSTVAULT_AUDIT_KEY": b64_key,
            }, clear=False):
                os.environ.pop("TRUSTVAULT_PRODUCTION", None)
                rendered_app = create_app()
                self.assertTrue(rendered_app.production)
                status, _, body = Client(rendered_app).request("/health")
                self.assertEqual(status, 200)
                self.assertEqual(body, b"ok\n")
            with patch.dict(os.environ, {
                "TRUSTVAULT_DATA": directory,
                "TRUSTVAULT_AUDIT_KEY": "not-valid-key",
            }, clear=False):
                with self.assertRaises(RuntimeError):
                    Application(directory, production=True)


if __name__ == "__main__":
    unittest.main()

