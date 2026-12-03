"""WSGI entry point for gunicorn: `gunicorn ... wsgi:app` (run from the api/ folder, as the container does).
Importing dashboard alone does not issue the one-time setup code or start the event watchers; bootstrap() does."""
import dashboard

dashboard.bootstrap()
app = dashboard.app
