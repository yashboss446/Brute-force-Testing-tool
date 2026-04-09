#!/usr/bin/env python3
"""
Tiny intentional weak-login app for local authorized testing only.

Run: pip install flask && python demo_flask_target.py
Then run bruteforce_tester against http://127.0.0.1:5000/login
"""

from flask import Flask, redirect, render_template_string, request, url_for

app = Flask(__name__)

PAGE = """
<!doctype html>
<html>
  <body>
    <h1>Lab login</h1>
    {% if error %}<p style="color:red">{{ error }}</p>{% endif %}
    <form method="post" action="{{ url_for('login') }}">
      <label>username <input name="username" value="{{ username or '' }}"></label><br>
      <label>password <input name="password" type="password"></label><br>
      <button type="submit">Login</button>
    </form>
  </body>
</html>
"""

# Deliberately weak: only for your machine / lab.
VALID_USER = "admin"
VALID_PASS = "labsecret"


@app.get("/")
def index():
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template_string(PAGE, error=None, username="")

    username = request.form.get("username", "")
    password = request.form.get("password", "")
    if username == VALID_USER and password == VALID_PASS:
        return (
            '<!doctype html><html><body><h1>Welcome, authorized lab user</h1></body></html>',
            200,
        )
    return (
        render_template_string(
            PAGE,
            error="Login failed",
            username=username,
        ),
        401,
    )


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
