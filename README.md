### pqc-netcat

_(Post Quantum Computing netcat w/ lots of TODOs)_

Client and Server network processes using _ML-KEM-768_ for shared secret generation, and _AES-256-GCM_ for symmetric encryption. Once connected, everything you type on way side on _stdin_, is transmitted to the other side via the secure channel.


The major difference between this and previous methods is that the algorithm is restricted to shared secret generation, rather than generating keys to perform asymmetric encryption. The generated shared secret can then be safely transmitted over a non-secure channel, and then used as a key in symmetric encryption.

It requires OpenSSL version 3.5.

#### Workflow:
1. Server creates a new pair of _ML-KEM-768_ keys.
2. Server listens to `127.0.0.1:4000` TCP socket.
3. Client connects to server TCP socket.
4. Server sends _public key_.
5. Client consumes _public key_, generates a new _shared secret_ and sends the ciphered version of it back to server.
6. Server deciphers _shared secret_.
7. Shared secret is used as the key for _AES-256-GCM_ symmetric encryption.
8. Both processes pipe _stdin_ to the other _stdout_ over the established secure channel.

#### How to use it:

```bash
# server side
$ node ./server.js ;

# client side
$ cat /etc/protocols | node ./client.js ;
```

---

### Counterpart OpenSSL commands

#### How to generate the keys using OpenSSL:

```bash
# generate a private key
$ openssl genpkey -algorithm ML-KEM-768 -out private_key.pem ;
# derive a public key
$ openssl pkey -in private_key.pem -pubout -out public_key.pem ;
```

#### How to encapsulate a shared secret:

The public key can produce a new random _shared secret_, and a ciphered version of it for public transmission.

A shared secret may be used as the key for symmetric encryption. ML-KEM-768 produces a 256bits key.

The following command reads the public key, and produces a new _shared secret_, and its ciphered version.

```bash
$ openssl -encap -inkey public_key.pem -pubin -out ciphered_secret.bin -secret shared_secret.bin ;
```

#### How to decapsulate the ciphered secret:

The side holding the private key may recover the _shared secret_ from the ciphered secret.

The following command reads the public key, and produces a random new _shared secret_, and a ciphered version of it for public transmission.

```bash
$ openssl -decap -inkey private_key.pem -in cipher_text.bin -secret decapsulated_secret.bin ;
```
