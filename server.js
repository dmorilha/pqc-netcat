import crypto from "node:crypto";
import net from "node:net";
import process from 'node:process';
import { Writable } from 'node:stream';
import { derive_AES256_key, encrypt_payload, decrypt_payload } from "./pqc-aes.mjs";
import { pipeline } from 'node:stream/promises';

const { publicKey, privateKey } = crypto.generateKeyPairSync("ml-kem-768");
const exported_public_key = publicKey.export({ format: "der", type: "spki" });

function send_frame(socket, object) {
  const payload = Buffer.from(JSON.stringify(object), "utf8");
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
  let aes_key = null;

  async function consume_stdin() {
    while (true) {
      try {
        await pipeline(process.stdin, new Writable({
          write(chunk, encoding, callback) {
            const encrypted_payload = encrypt_payload(aes_key, chunk);
            send_frame(socket, {
              type: "encrypted_msg",
              payload: encrypted_payload,
            });
            callback();
          }
        }));
      } catch (error) {
        process.stderr.write("Stream failed:", error.message, '\n');
        process.exitCode = 1;
        process.abort();
      }
    }
  }

  // Step 1: Send ML-KEM-768 public key
  send_frame(socket, {
    type: "kem_public_key",
    public_key: exported_public_key.toString("base64"),
  });

  socket.on("data", createFrameReader((message) => {
    if (message.type === "kem_ciphertext") {
      // Step 3: Decapsulate shared secret and derive AES-256-GCM key
      const ciphered_text = Buffer.from(message.ciphered_text, "base64");
      const shared_key = crypto.decapsulate(privateKey, ciphered_text);
      aes_key = derive_AES256_key(shared_key);
      send_frame(socket, { type: "ready" });
      consume_stdin();
      return;

    } else if (message.type === "encrypted_msg" && aes_key) {
      const plain_text = decrypt_payload(aes_key, message.payload);
      process.stdout.write(plain_text);
    }
  }));

  socket.on("error", (err) => process.stderr.write("Client socket error:", err.message, '\n'));
});

server.listen(4000, "127.0.0.1", () => {
  process.stderr.write("ML-KEM-768 + AES-256-GCM server listening on 127.0.0.1:4000\n");
});
