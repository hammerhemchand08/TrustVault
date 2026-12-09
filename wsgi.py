"""WSGI entrypoint for Gunicorn and PaaS hosts expecting a module-level app."""
from app import create_app

application = app = create_app()
