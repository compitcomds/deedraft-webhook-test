// server.js
import express from "express";
import crypto from "crypto";

const app = express();
const PORT = 8080;

const WEBHOOK_SECRET =
  "fe5932d99aff7dc5b222a6e07efd74c0c2c21a6499255439e4c7e1bc4004d715";

app.use(
  express.json({
    verify: (req, res, buf) => {
      req.rawBody = buf;
    },
  })
);

// Webhook endpoint
app.post("/webhook", (req, res) => {
  const signature = req.headers["x-signature"];

  if (!signature) {
    return res.status(400).send("Missing signature");
  }

  // Compute HMAC SHA256 with secret
  const computedSig = crypto
    .createHmac("sha256", WEBHOOK_SECRET)
    .update(req.rawBody)
    .digest("hex");

  if (signature !== computedSig) {
    return res.status(401).send("Invalid signature");
  }

  console.log("✅ Webhook verified:", req.body);
  res.send("Webhook received and verified");
});

app.listen(PORT, () => {
  console.log(`🚀 Test server running on http://localhost:${PORT}`);
});
