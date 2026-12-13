from flask import Flask, request

app = Flask(__name__)


@app.route("/webhook/payments", methods=["POST"])
def payments():
    event = request.get_json()
    mark_paid(event["order_id"])
    return "", 200
