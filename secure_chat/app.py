from flask import request, jsonify, render_template
from . import create_app, socketio, db
from .models import User, Message
from flask_socketio import emit, join_room

app = create_app()

@app.route("/")
def index():
    return render_template("index.html")

# ---------- API Routes ----------

@app.get("/api/users")
def list_users():
    q = request.args.get("q", "").lower()
    users = User.query.all()
    data = [{"username": u.username} for u in users if q in u.username.lower()]
    return jsonify(data)

@app.post("/api/register")
def register():
    data = request.get_json(force=True)
    username = data.get("username", "").strip()
    public_key_jwk = data.get("publicKeyJwk")
    if not username or not public_key_jwk:
        return jsonify({"error": "username and publicKeyJwk required"}), 400
    if User.query.filter_by(username=username).first():
        return jsonify({"error": "username taken"}), 400
    u = User(username=username, public_key_jwk=public_key_jwk)
    db.session.add(u)
    db.session.commit()
    return jsonify({"ok": True})

@app.get("/api/pubkey/<username>")
def get_pubkey(username):
    u = User.query.filter_by(username=username).first()
    if not u:
        return jsonify({"error": "user not found"}), 404
    return jsonify({"username": u.username, "publicKeyJwk": u.public_key_jwk})

@app.get("/api/history")
def history():
    me = request.args.get("me")
    with_user = request.args.get("with")
    if not me or not with_user:
        return jsonify({"error": "me and with required"}), 400

    msgs = Message.query.filter(
        db.or_(
            db.and_(Message.sender == me, Message.recipient == with_user),
            db.and_(Message.sender == with_user, Message.recipient == me),
        )
    ).order_by(Message.timestamp.asc()).all()

    data = [{
        "sender": m.sender,
        "recipient": m.recipient,
        "ciphertext_b64": m.ciphertext_b64,
        "iv_b64": m.iv_b64,
        "wrapped_key_b64": m.wrapped_key_b64,
        "timestamp": m.timestamp.isoformat(),
    } for m in msgs]
    return jsonify(data)

# ---------- WebSocket Events ----------

@socketio.on("join")
def on_join(data):
    username = data.get("username")
    if username:
        join_room(username)
        emit("system", {"message": f"{username} joined."}, room=username)

@socketio.on("send_encrypted")
def on_send_encrypted(data):
    required = ["sender", "recipient", "ciphertext_b64", "iv_b64", "wrapped_key_b64", "timestamp"]
    if not all(k in data for k in required):
        emit("error", {"error": "missing fields"})
        return

    msg = Message(
        sender=data["sender"],
        recipient=data["recipient"],
        ciphertext_b64=data["ciphertext_b64"],
        iv_b64=data["iv_b64"],
        wrapped_key_b64=data["wrapped_key_b64"],
    )
    db.session.add(msg)
    db.session.commit()

    emit("receive_encrypted", data, room=data["recipient"])
    emit("receive_encrypted", data, room=data["sender"])

# ---------- Run App ----------
if __name__ == "__main__":
    with app.app_context():   # ✅ this is the missing part
        db.create_all()
    socketio.run(app, host="0.0.0.0", port=5000, debug=True)
