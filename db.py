import sqlite3
from contextlib import closing
from pathlib import Path
from flask import current_app, g
SCHEMA = (Path(__file__).resolve().parent / 'schema.sql').read_text(encoding='utf-8')
def get_db():
    if 'db' not in g:
        g.db=sqlite3.connect(current_app.config['DATABASE'], timeout=15)
        g.db.row_factory=sqlite3.Row
        g.db.execute('PRAGMA foreign_keys = ON')
    return g.db
def init_db(app):
    Path(app.config['DATABASE']).parent.mkdir(parents=True,exist_ok=True)
    with closing(sqlite3.connect(app.config['DATABASE'])) as db:
        db.executescript(SCHEMA)
        db.commit()
def close_db(error=None):
    db=g.pop('db',None)
    if db is not None: db.close()
