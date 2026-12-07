import crypto from "node:crypto";
import net from "node:net";
import process from 'node:process';
import { Writable } from 'node:stream';
import { derive_AES256_key, encrypt_payload, decrypt_payload } from "./pqc-aes.mjs";
import { pipeline } from 'node:stream/promises';

function send_frame(socket, object) {
  const payload = Buffer.from(JSON.stringify(object), "utf8");
  const header = Buffer.alloc(4);
  header.writeUInt32BE(payload.length, 0);
  socket.write(Buffer.concat([header, payload]));
}

function create_frame_reader(on_message) {
  let buffer = Buffer.alloc(0);
  return (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);
    while (buffer.length >= 4) {
      const message_length = buffer.readUInt32BE(0);
      if (buffer.length < 4 + message_length) break;
      const frame = buffer.subarray(4, 4 + message_length).toString("utf8");
      buffer = buffer.subarray(4 + message_length);
      on_message(JSON.parse(frame));
    }
  };
}

// What is the difference ?
// const socket = net.createConnection({ host: '127.0.0.1', port: 4000 });

const socket = net.connect(4000, "127.0.0.1", () => {
  process.stderr.write("Connected to server, waiting for ML-KEM public key...\n");
});

let aes_key = null;

socket.on("data", create_frame_reader((message) => {
  async function consume_stdin() {
    while (true) {
      // try {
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
      try {
      } catch (error) {
        process.stderr.write("Stream failed:", error.message, '\n');
        process.exitCode = 1;
        process.abort();
      }
    }
  }

  if ("kem_public_key" === message.type) {
    const server_public_key = crypto.createPublicKey({
      key: Buffer.from(message.public_key, "base64"),
      format: "der",
      type: "spki",
    });

    const { ciphertext, sharedKey } = crypto.encapsulate(server_public_key);
    aes_key = derive_AES256_key(sharedKey);

    send_frame(socket, {
      type: "kem_ciphertext",
      ciphered_text: ciphertext.toString("base64"),
    });

    return;

  } else if ("ready" === message.type && aes_key) {
    consume_stdin();

  } else if ("encrypted_msg" === message.type && aes_key) {
    const reply = decrypt_payload(aes_key, message.payload);
    process.stdout.write(reply);
  }
}));

socket.on("error", (err) => process.stderr.write("Connection error:", err.message, '\n'));
