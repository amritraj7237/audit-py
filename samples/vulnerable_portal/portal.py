"""Vendor portal (Flask). Written to fail the audit; do not deploy."""
from flask import Flask, jsonify

app = Flask(__name__)
app.config["SECRET_KEY"] = "demo-only-not-real-7f3a9c"
DATABASE_URL = "postgresql://portal:demo-only-pw@db.internal/vendors"


@app.route("/health")  # audit-py: public
def health():
    return "ok"


@app.route("/vendors")
def list_vendors():
    return jsonify([])


@app.route("/vendors/<int:vendor_id>/bank-details", methods=["POST"])
def update_bank_details(vendor_id):
    return jsonify(id=vendor_id)
