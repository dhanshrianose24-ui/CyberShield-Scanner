
from flask import Flask, request, render_template_string
import sqlite3
import os

app = Flask(__name__)

DB_PATH = os.path.join(
    os.path.dirname(__file__),
    "test.db"
)


def init_db():
    connection = sqlite3.connect(DB_PATH)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            password TEXT NOT NULL
        )
    """)

    connection.execute(
        "INSERT OR IGNORE INTO users (id, username, password) VALUES (1, 'admin', 'test123')"
    )

    connection.commit()
    connection.close()


PAGE = """
<!DOCTYPE html>
<html>
<head>
    <title>Local SQL Test Application</title>
</head>
<body>
    <h1>Local SQL Test Application</h1>

    <form method="POST" action="/login">
        <label>Username:</label>
        <input type="text" name="username">

        <br><br>

        <label>Password:</label>
        <input type="password" name="password">

        <br><br>

        <button type="submit">Login</button>
    </form>

    <p>{{ message }}</p>
</body>
</html>
"""


@app.route("/", methods=["GET"])
def home():
    return render_template_string(PAGE, message="")


@app.route("/login", methods=["GET", "POST"])
def login():
    message = ""

    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        
        
        connection = sqlite3.connect(DB_PATH)

        user = connection.execute(
            "SELECT * FROM users WHERE username = ? AND password = ?",
            (username, password)
        ).fetchone()

        connection.close()

        message = "Login successful" if user else "Invalid username or password"

    return render_template_string(PAGE, message=message)


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5001, debug=False)
