import crypto from "node:crypto";
import net from "node:net";
import process from 'node:process';
import stream from 'node:stream';
import { Buffer } from 'node:buffer';

// import { pipeline } from 'node:stream/promises';

class secure_channel extends stream.Writable {
  private aes_key_: string | null = null;

  constructor() {
    super({objectMode: true});
  }

  encrypt_payload(payload: Buffer<ArrayBufferLike>): any {
    if (null === this.aes_key_) {
      return;
    }
    const iv = crypto.randomBytes(12); // Fresh 96-bit nonce per message
    const cipher = crypto.createCipheriv("aes-256-gcm", this.aes_key_, iv, { authTagLength: 16 });
    const ciphered_text = Buffer.concat([cipher.update(payload, "utf8"), cipher.final()]);
    const auth_tag = cipher.getAuthTag();

    return {
      iv: iv.toString("base64"),
      auth_tag: auth_tag.toString("base64"),
      ciphered_text: ciphered_text.toString("base64"),
    };
  }

  send_frame(frame: any): any { }

  override _write(
      chunk: any,
      _enconding: BufferEncoding,
      callback?: ((error?: Error | null) => void) | undefined
    ): void {
    const encrypted_payload = this.encrypt_payload(chunk);
    this.send_frame({
      type: "encrypted_message",
      payload: encrypted_payload,
    });
    if (!!callback) {
      callback();
    }
  }
}
