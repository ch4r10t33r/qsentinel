const crypto = require("crypto");

function normalise(path) {
  return path.replace(/\/*$/, "");
}

function makeKeys() {
  return crypto.generateKeyPairSync("rsa", { modulusLength: 1024 });
}

function sign(data, key) {
  return crypto.createSign("RSA-SHA1").update(data).sign(key);
}

function agree() {
  return crypto.createECDH("prime256v1");
}
