# ==========================================================
# SECURE LOGIN SYSTEM USING FLASK + SQLITE + BCRYPT
# ==========================================================

# INSTALL REQUIRED LIBRARIES:
# pip install flask flask-bcrypt flask-session

# RUN:
# python app.py

# OPEN IN BROWSER:
# http://127.0.0.1:5000

# ==========================================================

from flask import Flask, render_template_string, request, redirect, session, url_for
from flask_bcrypt import Bcrypt
from flask_session import Session
import sqlite3
import re

# ==========================================================
# APP CONFIG
# ==========================================================

app = Flask(__name__)

app.secret_key = "super_secret_key"

# Session configuration
app.config["SESSION_PERMANENT"] = False
app.config["SESSION_TYPE"] = "filesystem"

Session(app)

bcrypt = Bcrypt(app)

# ==========================================================
# DATABASE SETUP
# ==========================================================

def init_db():

    conn = sqlite3.connect("users.db")

    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL
    )
    """)

    conn.commit()
    conn.close()

init_db()

# ==========================================================
# HTML TEMPLATES
# ==========================================================

home_page = """
<!DOCTYPE html>
<html>
<head>
    <title>Secure Login System</title>

    <style>

        body{
            font-family:Arial;
            background:#0f172a;
            color:white;
            text-align:center;
            padding-top:100px;
        }

        .box{
            width:350px;
            margin:auto;
            background:#1e293b;
            padding:30px;
            border-radius:10px;
        }

        input{
            width:90%;
            padding:10px;
            margin:10px;
            border:none;
            border-radius:5px;
        }

        button{
            padding:10px 20px;
            border:none;
            border-radius:5px;
            cursor:pointer;
        }

        a{
            color:cyan;
        }

    </style>
</head>

<body>

<div class="box">

    <h1>Secure Login System</h1>

    <p>{{message}}</p>

    {% if username %}

        <h2>Welcome {{username}}</h2>

        <a href="/logout">
            <button>Logout</button>
        </a>

    {% else %}

        <a href="/register">Register</a>
        <br><br>

        <a href="/login">Login</a>

    {% endif %}

</div>

</body>
</html>
"""

register_page = """
<!DOCTYPE html>
<html>
<head>

<title>Register</title>

<style>

    body{
        font-family:Arial;
        background:#0f172a;
        color:white;
        text-align:center;
        padding-top:100px;
    }

    .box{
        width:350px;
        margin:auto;
        background:#1e293b;
        padding:30px;
        border-radius:10px;
    }

    input{
        width:90%;
        padding:10px;
        margin:10px;
        border:none;
        border-radius:5px;
    }

    button{
        padding:10px 20px;
        border:none;
        border-radius:5px;
        cursor:pointer;
    }

</style>

</head>

<body>

<div class="box">

<h1>Register</h1>

<form method="POST">

<input type="text" name="username" placeholder="Username" required>

<input type="password" name="password" placeholder="Password" required>

<button type="submit">Register</button>

</form>

<p>{{message}}</p>

<a href="/">Home</a>

</div>

</body>
</html>
"""

login_page = """
<!DOCTYPE html>
<html>
<head>

<title>Login</title>

<style>

    body{
        font-family:Arial;
        background:#0f172a;
        color:white;
        text-align:center;
        padding-top:100px;
    }

    .box{
        width:350px;
        margin:auto;
        background:#1e293b;
        padding:30px;
        border-radius:10px;
    }

    input{
        width:90%;
        padding:10px;
        margin:10px;
        border:none;
        border-radius:5px;
    }

    button{
        padding:10px 20px;
        border:none;
        border-radius:5px;
        cursor:pointer;
    }

</style>

</head>

<body>

<div class="box">

<h1>Login</h1>

<form method="POST">

<input type="text" name="username" placeholder="Username" required>

<input type="password" name="password" placeholder="Password" required>

<button type="submit">Login</button>

</form>

<p>{{message}}</p>

<a href="/">Home</a>

</div>

</body>
</html>
"""

# ==========================================================
# HOME ROUTE
# ==========================================================

@app.route("/")

def home():

    if "username" in session:

        return render_template_string(
            home_page,
            username=session["username"],
            message="Logged in successfully!"
        )

    return render_template_string(
        home_page,
        username=None,
        message="Please login or register."
    )

# ==========================================================
# REGISTER ROUTE
# ==========================================================

@app.route("/register", methods=["GET", "POST"])

def register():

    message = ""

    if request.method == "POST":

        username = request.form["username"].strip()
        password = request.form["password"]

        # ==================================================
        # INPUT VALIDATION
        # ==================================================

        if len(username) < 3:
            message = "Username too short"

        elif len(password) < 6:
            message = "Password must be at least 6 characters"

        elif not re.match("^[a-zA-Z0-9_]+$", username):
            message = "Only letters, numbers and underscore allowed"

        else:

            # HASH PASSWORD
            hashed_password = bcrypt.generate_password_hash(password).decode("utf-8")

            try:

                conn = sqlite3.connect("users.db")
                cursor = conn.cursor()

                # ==================================================
                # SQL INJECTION SAFE QUERY
                # ==================================================

                cursor.execute(
                    "INSERT INTO users (username, password) VALUES (?, ?)",
                    (username, hashed_password)
                )

                conn.commit()
                conn.close()

                return redirect("/login")

            except sqlite3.IntegrityError:

                message = "Username already exists"

    return render_template_string(register_page, message=message)

# ==========================================================
# LOGIN ROUTE
# ==========================================================

@app.route("/login", methods=["GET", "POST"])

def login():

    message = ""

    if request.method == "POST":

        username = request.form["username"]
        password = request.form["password"]

        conn = sqlite3.connect("users.db")

        cursor = conn.cursor()

        # ==================================================
        # SQL INJECTION SAFE QUERY
        # ==================================================

        cursor.execute(
            "SELECT * FROM users WHERE username=?",
            (username,)
        )

        user = cursor.fetchone()

        conn.close()

        if user:

            stored_password = user[2]

            # VERIFY HASHED PASSWORD
            if bcrypt.check_password_hash(stored_password, password):

                session["username"] = username

                return redirect("/")

            else:
                message = "Incorrect password"

        else:
            message = "User not found"

    return render_template_string(login_page, message=message)

# ==========================================================
# LOGOUT ROUTE
# ==========================================================

@app.route("/logout")

def logout():

    session.clear()

    return redirect("/")

# ==========================================================
# RUN APP
# ==========================================================

if __name__ == "__main__":

    app.run(debug=True)
