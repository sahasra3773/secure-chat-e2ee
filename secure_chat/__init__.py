from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_socketio import SocketIO

db = SQLAlchemy()

# Force threading so Python 3.13 works (no eventlet)
socketio = SocketIO(async_mode="threading", cors_allowed_origins="*")

def create_app():
    app = Flask(__name__)
    app.config["SECRET_KEY"] = "change-me"
    app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///secure_chat.db"
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

    db.init_app(app)
    socketio.init_app(app)

    # import routes after app/db/socketio exist
    from . import app as _routes  # noqa: F401
    return app
