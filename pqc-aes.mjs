import crypto from "node:crypto";

export function derive_AES256_key(shared_secret, salt = Buffer.alloc(0)) {
  const info = "ml-kem-768-aes-256-gcm";
  const raw_key = crypto.hkdfSync("sha256", shared_secret, salt, info, 32);
  return Buffer.from(raw_key);
}

export function encrypt_payload(aes_key, plain_text_utf8) {
  const iv = crypto.randomBytes(12); // Fresh 96-bit nonce per message
  const cipher = crypto.createCipheriv("aes-256-gcm", aes_key, iv, { auth_tag_length: 16 });
  const ciphered_text = Buffer.concat([cipher.update(plain_text_utf8, "utf8"), cipher.final()]);
  const auth_tag = cipher.getAuthTag();

  return {
    iv: iv.toString("base64"),
    auth_tag: auth_tag.toString("base64"),
    ciphered_text: ciphered_text.toString("base64"),
  };
}

export function decrypt_payload(aes_key, packet) {
  const iv = Buffer.from(packet.iv, "base64");
  const auth_tag = Buffer.from(packet.auth_tag, "base64");
  const ciphered_text = Buffer.from(packet.ciphered_text, "base64");

  const decipher = crypto.createDecipheriv("aes-256-gcm", aes_key, iv, { auth_tag_length: 16 });
  decipher.setAuthTag(auth_tag);
  const plaintext = Buffer.concat([decipher.update(ciphered_text), decipher.final()]);
  return plaintext.toString("utf8");
}
