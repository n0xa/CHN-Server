import os
import json

from flask import url_for
from flask_testing import TestCase
import pymongo

import mhn.common.clio as clio
from mhn import create_app, create_clean_db, mhn, db

import config

# Patching clio to use different database than production.
clio_res = (clio.AuthKey, clio.ResourceMixin,)
for res in clio_res:
    res.db_name = 'test_{}'.format(res.db_name)
# End patching.


class MHNTestCase(TestCase):

    def __init__(self, *args, **kwargs):
        super(MHNTestCase, self).__init__(*args, **kwargs)
        self.clio = clio.Clio()

    def create_app(self):
        _basedir = os.path.abspath(os.path.dirname(__file__))
        db_uri = 'sqlite:///' + os.path.join(_basedir, 'test-mhn.db')
        # Flask-SQLAlchemy snapshots SQLALCHEMY_DATABASE_URI at init_app()
        # time, and create_app() rebinds the module-global `mhn` to whatever
        # app was created last (e.g. the 'testing' app left behind by
        # tests/test_api.py). Mutating the stale global's config therefore
        # had no effect. Set the test URI on the config module and build a
        # fresh app so the engine actually points at test-mhn.db.
        config.SQLALCHEMY_DATABASE_URI = db_uri
        config.TESTING = True
        return create_app('config')

    def setUp(self):
        create_clean_db()
        self.email = self.app.config['SUPERUSER_EMAIL']
        self.passwd = self.app.config['SUPERUSER_ONETIME_PASSWORD']

    def tearDown(self):
        db.session.remove()
        db.drop_all()

        # Removing test collections from mongo.
        cli = pymongo.MongoClient(host=config.MONGODB_HOST,
                                  port=config.MONGODB_PORT)
        for dbname in cli.list_database_names():
            if dbname.startswith('test_'):
                cli.drop_database(dbname)

    def login(self, email=None, password=None):
        if email is None:
            email = self.email
        if password is None:
            password = self.passwd
        login_url = url_for('auth.login_user')
        logindata = json.dumps(dict(email=email, password=password))
        self.client.post(login_url, data=logindata, content_type='application/json')
