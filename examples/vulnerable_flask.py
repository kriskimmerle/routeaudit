"""Example Flask app with security issues."""

from flask import Flask, request, jsonify

app = Flask(__name__)
SECRET_KEY = "super-secret-key-12345678"
app.config["SECRET_KEY"] = SECRET_KEY

# R03: CORS wildcard
from flask_cors import CORS
CORS(app, origins="*")


@app.route("/")
def index():
    return "Hello"


# R01: Admin route without auth
@app.route("/admin/dashboard")
def admin_dashboard():
    return jsonify({"users": 100})


# R01 + R09: User deletion without auth
@app.route("/api/users/<int:user_id>", methods=["DELETE"])
def delete_user(user_id):
    return jsonify({"deleted": user_id})


# R05: SQL injection
@app.route("/api/users")
def get_users():
    name = request.args.get("name")
    cursor = db.execute(f"SELECT * FROM users WHERE name = '{name}'")
    return jsonify(cursor.fetchall())


# R10: Login without rate limiting
@app.route("/auth/login", methods=["POST"])
def login():
    username = request.json.get("username")
    password = request.json.get("password")
    return jsonify({"token": "abc123"})


# R07: File upload without validation
@app.route("/upload", methods=["POST"])
def upload_file():
    file = request.files["file"]
    file.save(f"/uploads/{file.filename}")
    return "OK"


# R08: Exception details exposed
@app.route("/api/data")
def get_data():
    try:
        return jsonify({"data": "ok"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# R02: Debug mode
if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0")
