import crypto from "node:crypto";
import net from "node:net";
import { deriveAes256Key, encryptPayload, decryptPayload } from "./pqc-aes.mjs";

function sendFrame(socket, obj) {
  const payload = Buffer.from(JSON.stringify(obj), "utf8");
  const header = Buffer.alloc(4);
  header.writeUInt32BE(payload.length, 0);
  socket.write(Buffer.concat([header, payload]));
}

function createFrameReader(onMessage) {
  let buffer = Buffer.alloc(0);
  return (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);
    while (buffer.length >= 4) {
      const msgLen = buffer.readUInt32BE(0);
      if (buffer.length < 4 + msgLen) break;
      const frame = buffer.subarray(4, 4 + msgLen).toString("utf8");
      buffer = buffer.subarray(4 + msgLen);
      onMessage(JSON.parse(frame));
    }
  };
}

const socket = net.connect(4000, "127.0.0.1", () => {
  console.log("Connected to server, waiting for ML-KEM public key...");
});

let aesKey = null;

socket.on(
  "data",
  createFrameReader((msg) => {
    if (msg.type === "kem_public_key") {
      // Step 2: Encapsulate shared secret against server public key
      const serverPubKey = crypto.createPublicKey({
        key: Buffer.from(msg.publicKey, "base64"),
        format: "der",
        type: "spki",
      });

      const { ciphertext, sharedKey } = crypto.encapsulate(serverPubKey);
      aesKey = deriveAes256Key(sharedKey);

      sendFrame(socket, {
        type: "kem_ciphertext",
        ciphertext: ciphertext.toString("base64"),
      });
      return;
    }

    if (msg.type === "ready" && aesKey) {
      const encrypted = encryptPayload(aesKey, "Hello over ML-KEM-768 + AES-256-GCM!");
      sendFrame(socket, { type: "encrypted_msg", payload: encrypted });
      return;
    }

    if (msg.type === "encrypted_msg" && aesKey) {
      const reply = decryptPayload(aesKey, msg.payload);
      console.log("Server replies:", reply);
      socket.end();
    }
  })
);

socket.on("error", (err) => console.error("Connection error:", err.message));
