import crypto from "node:crypto";
import net from "node:net";
import process from 'node:process';
import { Writable } from 'node:stream';
import { deriveAes256Key, encryptPayload, decryptPayload } from "./pqc-aes.mjs";
import { pipeline } from 'node:stream/promises';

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

// What is the difference ?
// const socket = net.createConnection({ host: '127.0.0.1', port: 4000 });

const socket = net.connect(4000, "127.0.0.1", () => {
  console.error("Connected to server, waiting for ML-KEM public key...");
});

let aesKey = null;

socket.on("data", createFrameReader((msg) => {

    async function consume_stdin() {
      while (true) {
        try {
          await pipeline(process.stdin, new Writable({
            write(chunk, encoding, callback) {
              const encrypted = encryptPayload(aesKey, chunk);
              sendFrame(socket, { type: "encrypted_msg", payload: encrypted });
              callback();
            }
          }));
        } catch (err) {
          console.error('Stream failed:', err.message);
          process.exitCode = 1;
          process.abort();
        }
      }
    }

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

    } else if (msg.type === "ready" && aesKey) {
      consume_stdin();

    } else if (msg.type === "encrypted_msg" && aesKey) {
      const reply = decryptPayload(aesKey, msg.payload);
      process.stderr.write(reply);
    }
  })
);

socket.on("error", (err) => console.error("Connection error:", err.message));
