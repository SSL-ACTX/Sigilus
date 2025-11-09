import os
import sys
from flask import Flask, request, jsonify, render_template

project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir))
sys.path.insert(0, project_root)
from Sigilus.backend.sigilus_flask_integrator import SigilusFlaskIntegrator


app = Flask(__name__)
sigilus = SigilusFlaskIntegrator(app)

@app.route("/protected-get", methods=["GET"])
@app.sigilus_guard # payload check should be False on GET or just don't add it
def protected_get_route():
    return jsonify({"status": "success", "message": "GET request authenticated!"})

@app.route("/protected-post", methods=["POST"])
@app.sigilus_guard(payload_check=True)
def protected_post_route():
    data = request.json
    return jsonify({"status": "success", "message": "POST request authenticated!", "payload_received": data})

@app.route("/")
def index():
    return render_template('test_harness.html', sigilus=sigilus)

if __name__ == "__main__":
    print("🚀 Starting Flask Sigilus Test Server on http://127.0.0.1:5000")
    app.run(host="0.0.0.0", debug=True)
