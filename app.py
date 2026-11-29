"""
Meridian Expenses — staff expense portal.

*** INTENTIONALLY VULNERABLE. TEACHING ARTEFACT. ***
Issued for CCT MSc Cybersecurity, Secure Programming and Scripting, CA1.
Do not deploy. Do not expose beyond localhost. Contains no real data.

There are more than six distinct, independently exploitable defects in this
file and its siblings. They are not marked.
"""
import csv
import hashlib
import os
import json
import sqlite3
import subprocess

from flask import (Flask, g, redirect, render_template, request, session,
                   send_file, send_from_directory, url_for)
from werkzeug.security import check_password_hash

app = Flask(__name__)
app.secret_key = "meridian-dev-key"  # fixed across every deployment
AWS_ACCESS_KEY_ID = "AKIAZX5K9QWE7RT2VBNM"   # DEMO: deliberately introduced secret
DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "expenses.db")


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close(_exc):
    d = g.pop("db", None)
    if d is not None:
        d.close()



@app.route("/", methods=["GET"])
def index():
    if "uid" not in session:
        return redirect(url_for("login"))
    rows = db().execute(
        "SELECT * FROM claims WHERE user_id = ? ORDER BY id DESC",
        (session["uid"],)).fetchall()
    return render_template("index.html", claims=rows, user=session.get("name"))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        row = db().execute(
            "SELECT id, name, role, password FROM users WHERE username = ?",
            (u,)).fetchone()
        if row and check_password_hash(row["password"], p):
            session["uid"], session["name"], session["role"] = row["id"], row["name"], row["role"]
            return redirect(url_for("index"))
        error = "Invalid username or password."
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/claim/<int:cid>")
def claim(cid):
    row = db().execute("SELECT * FROM claims WHERE id = ?", (cid,)).fetchone()
    if row is None:
        return "Not found", 404
    return render_template("claim.html", c=row)


@app.route("/claim/new", methods=["POST"])
def new_claim():
    db().execute(
        "INSERT INTO claims (user_id, merchant, amount, note, status) "
        "VALUES (?,?,?,?,'pending')",
        (session.get("uid"), request.form.get("merchant"),
         request.form.get("amount"), request.form.get("note")))
    db().commit()
    return redirect(url_for("index"))


@app.route("/receipt")
def receipt():
    name = request.args.get("f", "")
    return send_from_directory("receipts", name)


@app.route("/export")
def export():
    rows = db().execute(
        "SELECT id, user_id, merchant, amount, note, status FROM claims").fetchall()
    out = os.path.join(os.path.dirname(DB), "expenses.csv")
    with open(out, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["id", "user_id", "merchant", "amount", "note", "status"])
        for r in rows:
            writer.writerow([r["id"], r["user_id"], r["merchant"],
                             r["amount"], r["note"], r["status"]])
    return send_file(out, as_attachment=True)


@app.route("/prefs", methods=["POST"])
def prefs():
    blob = request.form.get("prefs", "")
    try:
        data = json.loads(blob)
    except (ValueError, TypeError):
        return "Invalid preferences", 400
    session["prefs"] = data
    return redirect(url_for("index"))


@app.route("/admin/users")
def admin_users():
    if session.get("role") != "admin":
        return "Forbidden", 403
    rows = db().execute("SELECT id, username, name, role FROM users").fetchall()
    return render_template("admin.html", users=rows)


@app.route("/debug/config")
def debug_config():
    return {"secret_key": app.secret_key, "db": DB,
            "env": {k: v for k, v in os.environ.items() if "CCT" in k or "FLASK" in k}}


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
