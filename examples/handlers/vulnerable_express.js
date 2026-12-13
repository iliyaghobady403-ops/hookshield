const express = require("express");
const crypto = require("crypto");

const app = express();
app.use(express.json());

const WEBHOOK_SECRET = "whsec_4f8b2c1d9e7a6b5c3d2e1f0a9b8c7d6e";

app.post("/webhooks/github", (req, res) => {
  const signature = req.headers["x-hub-signature-256"];
  const digest = "sha256=" + crypto.createHmac("sha256", WEBHOOK_SECRET).update(JSON.stringify(req.body)).digest("hex");
  if (signature === digest) {
    deploy(req.body);
  }
  res.sendStatus(200);
});

app.post("/webhooks/slack", (req, res) => {
  const ts = req.headers["x-slack-request-timestamp"];
  const sig = req.headers["x-slack-signature"];
  const mine = "v0=" + crypto.createHmac("sha256", process.env.SLACK_SIGNING_SECRET).update("v0:" + ts + ":" + req.body.text).digest("hex");
  if (!mine.startsWith(sig)) return res.sendStatus(401);
  res.sendStatus(200);
});

app.listen(3000);
