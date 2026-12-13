import base64
import hashlib
import hmac
import json
import os

from flask import Flask, abort, request

app = Flask(__name__)
SECRET = os.environ["SHOPIFY_API_SECRET"]
SKIP_SIGNATURE_CHECK = os.getenv("SKIP_SIGNATURE_CHECK") == "1"


@app.post("/webhooks/shopify")
def shopify():
    if SKIP_SIGNATURE_CHECK:
        return handle(request.get_json())
    digest = base64.b64encode(hmac.new(SECRET.encode(), json.dumps(request.json).encode(), hashlib.sha1).digest()).decode()
    if digest != request.headers.get("X-Shopify-Hmac-Sha256"):
        abort(401)
    return handle(request.get_json())
