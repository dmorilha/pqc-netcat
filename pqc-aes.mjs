import crypto from "node:crypto";

export function deriveAes256Key(sharedSecret, salt = Buffer.alloc(0), info = "ml-kem-768-aes-256-gcm") {
  const rawKey = crypto.hkdfSync("sha256", sharedSecret, salt, info, 32);
  return Buffer.from(rawKey);
}

export function encryptPayload(aesKey, plaintextUtf8) {
  const iv = crypto.randomBytes(12); // Fresh 96-bit nonce per message
  const cipher = crypto.createCipheriv("aes-256-gcm", aesKey, iv, { authTagLength: 16 });
  const ciphertext = Buffer.concat([cipher.update(plaintextUtf8, "utf8"), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return {
    iv: iv.toString("base64"),
    authTag: authTag.toString("base64"),
    ciphertext: ciphertext.toString("base64"),
  };
}

export function decryptPayload(aesKey, packet) {
  const iv = Buffer.from(packet.iv, "base64");
  const authTag = Buffer.from(packet.authTag, "base64");
  const ciphertext = Buffer.from(packet.ciphertext, "base64");

  const decipher = crypto.createDecipheriv("aes-256-gcm", aesKey, iv, { authTagLength: 16 });
  decipher.setAuthTag(authTag);
  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return plaintext.toString("utf8");
}
