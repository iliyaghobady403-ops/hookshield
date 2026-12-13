const express = require("express");
const crypto = require("crypto");

const app = express();

app.post("/webhooks/github", express.raw({ type: "application/json" }), (req, res) => {
  const signature = Buffer.from(req.get("x-hub-signature-256") || "", "utf8");
  const expected = Buffer.from("sha256=" + crypto.createHmac("sha256", process.env.GITHUB_WEBHOOK_SECRET).update(req.body).digest("hex"), "utf8");
  if (signature.length !== expected.length || !crypto.timingSafeEqual(signature, expected)) {
    return res.status(401).send("bad signature");
  }
  res.sendStatus(204);
});
