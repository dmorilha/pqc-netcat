import crypto from "node:crypto";
import net from "node:net";
import { deriveAes256Key, encryptPayload, decryptPayload } from "./pqc-aes.mjs";

const { publicKey, privateKey } = crypto.generateKeyPairSync("ml-kem-768");
const exportedPublicKey = publicKey.export({ format: "der", type: "spki" });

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

const server = net.createServer((socket) => {
  let aesKey = null;

  // Step 1: Send ML-KEM-768 public key
  sendFrame(socket, {
    type: "kem_public_key",
    publicKey: exportedPublicKey.toString("base64"),
  });

  socket.on(
    "data",
    createFrameReader((msg) => {
      if (msg.type === "kem_ciphertext") {
        // Step 3: Decapsulate shared secret and derive AES-256-GCM key
        const kemCiphertext = Buffer.from(msg.ciphertext, "base64");
        const sharedKey = crypto.decapsulate(privateKey, kemCiphertext);
        aesKey = deriveAes256Key(sharedKey);
        sendFrame(socket, { type: "ready" });
        return;
      }

      if (msg.type === "encrypted_msg" && aesKey) {
        const plain = decryptPayload(aesKey, msg.payload);
        console.log("Client says:", plain);

        const reply = encryptPayload(aesKey, `Server received: "${plain}"`);
        sendFrame(socket, { type: "encrypted_msg", payload: reply });
      }
    })
  );

  socket.on("error", (err) => console.error("Client socket error:", err.message));
});

server.listen(4000, "127.0.0.1", () => {
  console.log("ML-KEM-768 + AES-256-GCM server listening on 127.0.0.1:4000");
});
