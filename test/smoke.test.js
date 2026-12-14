const { test } = require("node:test");
const assert = require("node:assert");
process.env.JWT_SECRET = require("node:crypto").randomBytes(32).toString("hex");
const app = require("../src/server");

test("l'API démarre et répond sur /stats", async () => {
  const server = app.listen(0);
  const { port } = server.address();
  const res = await fetch(`http://127.0.0.1:${port}/stats`);
  assert.strictEqual(res.status, 200);
  assert.ok((await res.json()).total >= 2);
  server.close();
});
