"""
Testing configuration for CHN Server.

Imported by the test suite via create_app('testing').
"""

import os

_basedir = os.path.abspath(os.path.dirname(__file__))

MHN_SERVER_HOME = _basedir

DEBUG = True
TESTING = True

SECRET_KEY = 'chn-testing-secret-key-not-for-production'
SUPERUSER_EMAIL = 'admin@localhost'
SUPERUSER_ONETIME_PASSWORD = 'chn-testing-password'
SERVER_BASE_URL = 'http://localhost'
HONEYMAP_URL = ''
DEPLOY_KEY = 'chn-testing-deploy-key'

MAIL_SERVER = 'localhost'
MAIL_PORT = 25
MAIL_USE_TLS = False
MAIL_USE_SSL = False
MAIL_USERNAME = ''
MAIL_PASSWORD = ''
DEFAULT_MAIL_SENDER = 'admin@localhost'

MONGODB_HOST = 'localhost'
MONGODB_PORT = 27017

HPFEEDS_HOST = 'localhost'
HPFEEDS_PORT = 10000

FEED_AUTH_REQUIRED = False
SQLALCHEMY_TRACK_MODIFICATIONS = False
SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'
# Keep rate limiting in-process for tests; production uses redis (see
# config.py.template).
RATELIMIT_STORAGE_URI = 'memory://'
SECURITY_PASSWORD_HASH = 'bcrypt'
SECURITY_PASSWORD_SALT = 'chn-testing-salt'
SECURITY_LOGIN_URL = '/ui/login/'
SECURITY_CSRF_IGNORE_UNAUTH_ENDPOINTS = False
WTF_CSRF_ENABLED = True
WTF_CSRF_CHECK_DEFAULT = False
STRUCTURED_LOGGING = False
LOG_FILE_PATH = os.path.join(_basedir, 'logs', 'mhn-test.log')

HONEYPOT_CHANNELS = {
    'dionaea': ['dionaea.capture'],
    'conpot': ['conpot.events'],
    'cowrie': ['cowrie.sessions'],
}