"""Local launcher and audit maintenance commands."""
import argparse
import os
from contextlib import closing
from socketserver import ThreadingMixIn
from wsgiref.simple_server import WSGIServer, make_server

from app import create_app


class LocalServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True


def main():
    parser = argparse.ArgumentParser(description="TrustVault local server and audit utilities")
    commands = parser.add_subparsers(dest="command")
    verify = commands.add_parser("verify-audit")
    verify.add_argument("--expected-head")
    admin = commands.add_parser("grant-admin")
    admin.add_argument("username")
    args = parser.parse_args()
    app = create_app()
    if args.command == "verify-audit":
        with app.store.transaction(write=False) as db:
            try:
                print(app.store.verify(db, args.expected_head))
            except ValueError as error:
                parser.exit(1, f"{error}\n")
    elif args.command == "grant-admin":
        with app.store.transaction() as db:
            user = db.execute("SELECT id, is_admin FROM users WHERE username = ?",
                              (args.username.lower(),)).fetchone()
            if user is None:
                parser.exit(1, "User does not exist.\n")
            if not user["is_admin"]:
                db.execute("UPDATE users SET is_admin = 1 WHERE id = ?", (user["id"],))
                app.store.log(db, None, "grant_admin", target=args.username.lower())
        print("Administrator access confirmed.")
    else:
        if app.production:
            parser.exit(1, "Use Gunicorn for production.\n")
        port = int(os.getenv("PORT", "8000"))
        with closing(make_server("127.0.0.1", port, app, server_class=LocalServer)) as server:
            print(f"TrustVault is running at http://127.0.0.1:{port}", flush=True)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass


if __name__ == "__main__":
    main()

