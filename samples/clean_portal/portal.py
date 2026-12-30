"""Vendor portal (Flask) after the fixes."""
import os

from flask import Flask, jsonify
from flask_login import login_required

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ["PORTAL_SECRET_KEY"]
DATABASE_URL = os.environ["DATABASE_URL"]


@app.route("/health")  # audit-py: public
def health():
    return "ok"


@app.route("/vendors")
@login_required
def list_vendors():
    return jsonify([])


@app.route("/vendors/<int:vendor_id>/bank-details", methods=["POST"])
@login_required
def update_bank_details(vendor_id):
    return jsonify(id=vendor_id)
