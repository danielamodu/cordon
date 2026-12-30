// Node.js post-fork PRNG collision probe (AC2)
// Holds a running HTTP server so Virtax captures live V8 + OpenSSL DRBG state in RAM.
const http = require("http");
const crypto = require("crypto");

// Warm up Math.random() and OpenSSL DRBG before Point capture
Math.random();
crypto.randomBytes(16);

http.createServer((req, res) => {
  const out = {
    runtime: "node",
    version: process.version,
    pid: process.pid,
    math_random: Math.random().toString(),
    crypto_random_bytes: crypto.randomBytes(16).toString("hex"),
    uuid_v4: crypto.randomUUID(),
  };
  res.writeHead(200, { "content-type": "application/json" });
  res.end(JSON.stringify(out));
}).listen(8082, "0.0.0.0", () => {
  console.log("node prng-probe listening on :8082");
});
