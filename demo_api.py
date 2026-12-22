"""
Demo API with deliberate bugs, for trying out bola_checker.py.

It listens on 127.0.0.1 only. Never deploy it on a public server.
"""

from flask import Flask, jsonify, request

app = Flask(__name__)

# Made-up accounts and tokens that exist only in this demo.
USERS = {
    "alice-demo-token": {"id": 1, "name": "Alice", "email": "alice@example.test"},
    "bob-demo-token": {"id": 2, "name": "Bob", "email": "bob@example.test"},
}

ORDERS = {
    101: {"id": 101, "owner_id": 1, "item": "Keyboard", "email": "alice@example.test"},
    102: {"id": 102, "owner_id": 2, "item": "Monitor", "email": "bob@example.test"},
}


def current_user():
    """Return the user for the bearer token, or None if it is missing or wrong."""
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    return USERS.get(token)


@app.get("/api/me")
def my_profile():
    user = current_user()
    if user is None:
        return jsonify(error="login required"), 401
    return jsonify(user)


@app.get("/api/orders/<int:order_id>")
def order_details(order_id):
    # BUG: checks that someone is logged in, but not that the order is theirs.
    if current_user() is None:
        return jsonify(error="login required"), 401
    order = ORDERS.get(order_id)
    if order is None:
        return jsonify(error="not found"), 404
    return jsonify(order)


@app.get("/api/receipts/<int:order_id>")
def receipt(order_id):
    # BUG: no login check at all.
    order = ORDERS.get(order_id)
    if order is None:
        return jsonify(error="not found"), 404
    return jsonify(order)


@app.get("/api/invoices/<int:order_id>")
def invoice(order_id):
    # Correct: only the owner gets the invoice.
    user = current_user()
    if user is None:
        return jsonify(error="login required"), 401
    order = ORDERS.get(order_id)
    if order is None or order["owner_id"] != user["id"]:
        return jsonify(error="not found"), 404
    return jsonify(order)


@app.get("/api/addresses/<int:order_id>")
def delivery_address(order_id):
    # The owner is checked, but refusals are sent as 200 with an error message.
    user = current_user()
    order = ORDERS.get(order_id)
    if user is None or order is None or order["owner_id"] != user["id"]:
        return jsonify(error="you cannot view this address")
    return jsonify(order)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5050)
