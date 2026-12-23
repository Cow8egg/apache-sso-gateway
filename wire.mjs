// Attack the running lab with raw HTTP that a browser would never send.
// Usage: node wire.mjs COMMAND... where COMMAND runs a program inside the gateway container.
import {connect} from "node:net";
import {execFileSync} from "node:child_process";
import {readFileSync} from "node:fs";
import {randomBytes} from "node:crypto";
import assert from "node:assert/strict";

const port = Number(process.env.LAB_PORT || 18080);
const google = {port, host: "127.0.0.1:" + port};
const entra = {port: port + 1, host: "127.0.0.1:" + (port + 1)};
const gitea = {port: port + 1, host: "gitea.entra.localhost:" + (port + 1)};
const [bin, ...prefix] = process.argv.slice(2);
const gateway = (args, input = "") => execFileSync(bin, [...prefix, "gateway", ...args], {input, timeout: 20000, stdio: ["pipe", "pipe", "pipe"]}).toString();

// raw writes exact bytes and returns everything received until close, idle or a match.
function raw(site, text, until, idle = 700) {
  return new Promise((resolve, reject) => {
    let got = "";
    const socket = connect(site.port, "127.0.0.1", () => socket.write(text));
    const finish = () => { socket.destroy(); resolve(got); };
    let timer = setTimeout(finish, 9000);
    socket.on("data", data => {
      got += data.toString("latin1");
      clearTimeout(timer);
      if (until && got.includes(until)) finish();
      else timer = setTimeout(finish, idle);
    }).on("close", finish).on("error", reject);
  });
}
const status = answer => Number(answer.slice(9, 12));
function request(site, path, headers = [], method = "GET", body = "") {
  return raw(site, [method + " " + path + " HTTP/1.1", "Host: " + site.host, "Accept: text/html", "Connection: close", ...headers, "", body].join("\r\n"));
}
const cookies = answer => [...answer.matchAll(/^set-cookie: ([^=]+=[^;\r]*)/gim)].map(m => m[1]).filter(c => !c.endsWith("="));
const location = answer => /^location: (.*?)\r$/im.exec(answer)?.[1];

async function signIn(site, path, user = "member") {
  const challenge = await request(site, path);
  assert.equal(status(challenge), 302, "login challenge");
  const state = cookies(challenge).join("; ");
  const chooser = new URL(location(challenge));
  const body = "user=" + user;
  const chosen = await request({port: site.port, host: chooser.host}, chooser.pathname + chooser.search,
    ["Content-Type: application/x-www-form-urlencoded", "Content-Length: " + body.length], "POST", body);
  const callback = new URL(location(chosen));
  const done = await request(site, callback.pathname + callback.search, ["Cookie: " + state]);
  assert.equal(status(done), 302, "callback");
  const session = cookies(done).find(c => c.startsWith("gw_session_"));
  assert.ok(session, "session cookie");
  return session;
}
const json = answer => JSON.parse(/\{.*\}/s.exec(answer)[0]);

const session = await signIn(google, "/reports/");
const auth = "Cookie: " + session + "; own=1";

const forged = ["X-User", "x-user", "X_User", "X_USER", "X.User", "X~User", "Remote-User", "Remote_User", "X-Forwarded-User",
  "X-WEBAUTH-USER", "X_WEBAUTH_USER", "OIDC_CLAIM_sub", "X-Goog-Authenticated-User-Email", "X-Gateway-Subject", "X_Gateway_Subject",
  "X-Gateway-Subject", "X-Gateway-Groups", "X-Gateway-App", "X-Forwarded-Host", "X-Forwarded-For"];
let answer = await request(google, "/reports/echo/", [auth, "Authorization: Basic aW1wb3N0b3I6eA==", ...forged.map(n => n + ": impostor")]);
assert.equal(status(answer), 200);
let seen = json(answer);
assert.equal(seen.cgi.HTTP_X_USER, "local-17");
assert.equal(seen.cgi.HTTP_COOKIE, "own=1");
assert.ok(!answer.includes("impostor") && !("HTTP_AUTHORIZATION" in seen.cgi), "a forged value reached the app");
console.log(forged.length + " forged header lines: app saw account=local-17 and only its own cookie");

for (const name of ["X-Gateway-App", "X-Gateway-Issuer", "X-Gateway-Subject", "X-Gateway-Domain"]) {
  answer = await raw(google, `GET /reports/echo/ HTTP/1.1\r\nHost: ${google.host}\r\n${auth}\r\nConnection: close, ${name}\r\n${name}: impostor\r\n\r\n`);
  assert.ok(status(answer) === 403 || json(answer).cgi.HTTP_X_USER === "local-17", name);
  assert.ok(!answer.includes("impostor"));
}
console.log("Connection header cannot remove or replace a verified claim");

const inner = `GET /reports/echo/smuggled HTTP/1.1\r\nHost: ${google.host}\r\nX-User: impostor\r\n\r\n`;
const attacks = {
  "length and chunked": `Content-Length: ${5 + inner.length}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n${inner}`,
  "two lengths": `Content-Length: 0\r\nContent-Length: ${inner.length}\r\n\r\n${inner}`,
  "space before colon": `Transfer-Encoding : chunked\r\nContent-Length: 0\r\n\r\n${inner}`,
  "unknown coding": `Transfer-Encoding: xchunked\r\n\r\n0\r\n\r\n${inner}`,
  "folded coding": `Transfer-Encoding:\r\n chunked\r\nContent-Length: ${5 + inner.length}\r\n\r\n0\r\n\r\n${inner}`,
  "bare newline": `X: y\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n${inner}`,
};
for (const [name, tail] of Object.entries(attacks)) {
  answer = await raw(google, `POST /reports/echo/outer HTTP/1.1\r\nHost: ${google.host}\r\n${auth}\r\n${tail}`);
  assert.ok(!answer.includes('"path":"/echo/smuggled"'), name + " reached the app");
}
console.log(Object.keys(attacks).length + " request smuggling attempts never reached the app");

for (const path of ["/reports/%2e%2e/orders/", "/reports/..%2forders/echo/", "/reports/%2e%2e%2forders/", "/orders/echo/", "/reports/..;/orders/"]) {
  answer = await request(google, path, [auth]);
  assert.ok(status(answer) >= 400, path + " " + status(answer));
}
answer = await request({port, host: "unknown.example"}, "/reports/echo/", [auth]);
assert.equal(status(answer), 403);
console.log("Path tricks and unknown Host refused");

const value = session.slice(session.indexOf("=") + 1);
answer = await request(entra, "/orders/echo/", ["Cookie: gw_session_entra=" + value]);
assert.notEqual(status(answer), 200, "Google session worked for Entra");
const other = await signIn(entra, "/orders/");
answer = await request(google, "/reports/echo/", ["Cookie: gw_session_google=" + other.slice(other.indexOf("=") + 1)]);
assert.notEqual(status(answer), 200, "Entra session worked for Google");
const outsider = await signIn(entra, "/orders/", "nogroup");
answer = await request(gitea, "/", ["Cookie: " + outsider]);
assert.notEqual(status(answer), 200, "orders session without the group opened Gitea");
answer = await request(gitea, "/", ["Cookie: " + await signIn(gitea, "/", "nogroup")]);
assert.equal(status(answer), 403, "the group requirement was not enforced");
console.log("A session replayed at another provider or a stricter app is refused");

const fresh = await signIn(google, "/reports/");
const payload = "x".repeat(1536 * 1024);
answer = await request(google, "/reports/echo/upload?a=1&b=%2F", ["Cookie: " + fresh, "Content-Length: " + payload.length], "PUT", payload);
seen = json(answer);
assert.deepEqual([seen.method, seen.path, seen.query, seen.bytes], ["PUT", "/echo/upload", "a=1&b=%2F", payload.length]);
answer = await request(google, "/reports/echo/", ["Cookie: " + fresh, "Content-Length: " + (2 ** 21 + 1)], "POST", "x".repeat(2 ** 21 + 1));
assert.equal(status(answer), 413);
const chunk = "100000\r\n" + "x".repeat(2 ** 20) + "\r\n";
answer = await request(google, "/reports/echo/", ["Cookie: " + fresh, "Transfer-Encoding: chunked"], "POST", chunk.repeat(3) + "0\r\n\r\n");
// Without a declared length Apache has to cut the transfer halfway.
assert.ok([413, 502].includes(status(answer)), "oversized chunked body");
answer = await request(google, "/reports/slow", ["Cookie: " + fresh]);
assert.equal(status(answer), 504);
console.log("PUT 1.5 MiB intact, over 2 MiB refused, silent app 504");

const start = Date.now();
answer = await raw(google, `GET /reports/stream HTTP/1.1\r\nHost: ${google.host}\r\nCookie: ${fresh}\r\n\r\n`, "data: 1");
assert.ok(answer.includes("data: 1") && !answer.includes("data: 3"), "stream was buffered");
console.log("First streamed event after", Date.now() - start, "ms, before the response ended");

const upgrade = origin => raw(google, ["GET /reports/socket HTTP/1.1", "Host: " + google.host, "Cookie: " + fresh, "Upgrade: websocket", "Connection: Upgrade",
  "Sec-WebSocket-Version: 13", "Sec-WebSocket-Key: " + randomBytes(16).toString("base64"), "Origin: " + origin, "", ""].join("\r\n"), "account=");
assert.equal(status(await upgrade("http://evil.example")), 403);
answer = await upgrade("http://" + google.host);
assert.ok(status(answer) === 101 && answer.includes("account=local-17"));
console.log("WebSocket works from the app's own origin, 403 from another");

// Reload under load: no request may fail and the session must survive.
let running = true, served = 0, during = 0;
const load = Array.from({length: 8}, async () => {
  while (running) {
    const body = "note=x";
    const a = await request(google, "/reports/echo/", ["Cookie: " + fresh, "Content-Length: " + body.length], "POST", body);
    assert.equal(status(a), 200, "request failed during reload: " + a.slice(0, 80));
    served++;
  }
});
const first = readFileSync(new URL("examples/start.json", import.meta.url)), full = readFileSync(new URL("examples/third-app.json", import.meta.url));
const reload = (async () => {
  const {promisify} = await import("node:util"), {execFile} = await import("node:child_process");
  for (const document of [first, full, first, full]) {
    const child = promisify(execFile)(bin, [...prefix, "gateway", "apply"], {timeout: 20000});
    child.child.stdin.end(document);
    await child;
  }
  during = served;
  while (served < 50) await new Promise(resolve => setTimeout(resolve, 100));
})().finally(() => { running = false; });
await Promise.all([reload, ...load]);
assert.ok(during >= load.length);
console.log("4 reloads under load:", during, "POSTs meanwhile, 0 failed, session kept");
assert.match(gateway(["status"]), /gitea/);
