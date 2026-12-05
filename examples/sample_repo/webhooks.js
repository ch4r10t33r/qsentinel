// Verifies partner webhooks with whatever key the partner registered.
const crypto = require("crypto");

function verifyWebhook(payload, signature, partnerKey) {
  return crypto.verify(null, payload, partnerKey, signature);
}

module.exports = { verifyWebhook };
