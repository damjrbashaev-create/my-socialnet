import sqlite3
import os
from functools import wraps
from flask import (Flask, render_template, request, redirect,
                   url_for, session, flash, g)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = "change-me-in-production"
DATABASE = "socialnet.db"


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = get_db()
    db.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        bio TEXT DEFAULT '',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS posts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        content TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS likes (
        user_id INTEGER NOT NULL,
        post_id INTEGER NOT NULL,
        PRIMARY KEY (user_id, post_id),
        FOREIGN KEY (user_id) REFERENCES users(id),
        FOREIGN KEY (post_id) REFERENCES posts(id)
    );
    CREATE TABLE IF NOT EXISTS comments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        post_id INTEGER NOT NULL,
        content TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id),
        FOREIGN KEY (post_id) REFERENCES posts(id)
    );
    """)
    db.commit()


def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return wrapper


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        if not username or not password:
            flash("Заполните все поля")
            return redirect(url_for("register"))
        db = get_db()
        try:
            db.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username, generate_password_hash(password)),
            )
            db.commit()
        except sqlite3.IntegrityError:
            flash("Пользователь уже существует")
            return redirect(url_for("register"))
        return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            return redirect(url_for("feed"))
        flash("Неверный логин или пароль")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def feed():
    db = get_db()
    posts = db.execute("""
        SELECT p.*, u.username,
               (SELECT COUNT(*) FROM likes l WHERE l.post_id = p.id) AS likes_count,
               (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comments_count,
               EXISTS(SELECT 1 FROM likes l WHERE l.post_id = p.id AND l.user_id = ?) AS liked
        FROM posts p JOIN users u ON u.id = p.user_id
        ORDER BY p.created_at DESC
    """, (session["user_id"],)).fetchall()

    comments = {}
    for p in posts:
        comments[p["id"]] = db.execute("""
            SELECT c.*, u.username FROM comments c
            JOIN users u ON u.id = c.user_id
            WHERE c.post_id = ? ORDER BY c.created_at ASC
        """, (p["id"],)).fetchall()

    return render_template("feed.html", posts=posts, comments=comments)


@app.route("/post", methods=["POST"])
@login_required
def create_post():
    content = request.form["content"].strip()
    if content:
        db = get_db()
        db.execute("INSERT INTO posts (user_id, content) VALUES (?, ?)",
                   (session["user_id"], content))
        db.commit()
    return redirect(url_for("feed"))


@app.route("/like/<int:post_id>", methods=["POST"])
@login_required
def like(post_id):
    db = get_db()
    existing = db.execute(
        "SELECT 1 FROM likes WHERE user_id = ? AND post_id = ?",
        (session["user_id"], post_id),
    ).fetchone()
    if existing:
        db.execute("DELETE FROM likes WHERE user_id = ? AND post_id = ?",
                   (session["user_id"], post_id))
    else:
        db.execute("INSERT INTO likes (user_id, post_id) VALUES (?, ?)",
                   (session["user_id"], post_id))
    db.commit()
    return redirect(url_for("feed"))


@app.route("/comment/<int:post_id>", methods=["POST"])
@login_required
def comment(post_id):
    content = request.form["content"].strip()
    if content:
        db = get_db()
        db.execute("INSERT INTO comments (user_id, post_id, content) VALUES (?, ?, ?)",
                   (session["user_id"], post_id, content))
        db.commit()
    return redirect(url_for("feed"))


@app.route("/profile/<username>")
@login_required
def profile(username):
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if not user:
        return "Пользователь не найден", 404
    posts = db.execute("""
        SELECT p.*, (SELECT COUNT(*) FROM likes l WHERE l.post_id = p.id) AS likes_count
        FROM posts p WHERE p.user_id = ? ORDER BY p.created_at DESC
    """, (user["id"],)).fetchall()
    return render_template("profile.html", user=user, posts=posts)


@app.route("/profile/edit", methods=["POST"])
@login_required
def edit_bio():
    bio = request.form["bio"].strip()[:300]
    db = get_db()
    db.execute("UPDATE users SET bio = ? WHERE id = ?", (bio, session["user_id"]))
    db.commit()
    return redirect(url_for("profile", username=session["username"]))


with app.app_context():
    init_db()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=True)