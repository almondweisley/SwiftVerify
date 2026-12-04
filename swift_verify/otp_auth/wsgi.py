"""WSGI entry point for production servers such as gunicorn or waitress."""
import os

from django.core.wsgi import get_wsgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "otp_auth.settings")

application = get_wsgi_application()
