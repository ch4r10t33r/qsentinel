const crypto = require('crypto');

const CIPHER = 'aes-128-cbc';

function seal(key, iv, data) {
  const c = crypto.createCipheriv(CIPHER, key, iv);
  return Buffer.concat([c.update(data), c.final()]);
}

module.exports = { seal };
