// Exercise a disposable Chrome profile without recording callback URLs or tokens.
import {spawn, execFileSync} from "node:child_process";
import {mkdtempSync, rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {setTimeout as delay} from "node:timers/promises";
import assert from "node:assert/strict";

const profile = mkdtempSync(join(tmpdir(), "gateway-test-"));
const chrome = spawn(process.env.CHROME || (process.platform === "darwin" ?
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" : "google-chrome"),
  ["--headless", "--no-first-run", "--disable-background-networking", "--disable-sync",
    "--disable-default-apps", "--no-default-browser-check", "--remote-debugging-pipe",
    "--user-data-dir=" + profile, "about:blank"],
  {stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"]});
chrome.on("error", () => {
  rmSync(profile,{recursive:true,force:true});
  console.error("Could not start Chrome. Set CHROME to its executable.");
  process.exit(1);
});
for (const signal of ["SIGINT","SIGTERM"]) process.once(signal, () => {
  chrome.kill();
  rmSync(profile,{recursive:true,force:true,maxRetries:3});
  process.exit(130);
});
let id = 0, buf = "", sessionId, status = 0;
const pending = new Map();
chrome.stdio[4].setEncoding("utf8").on("data", data => {
  buf += data;
  for (let end; (end = buf.indexOf("\0")) >= 0;) {
    const message = JSON.parse(buf.slice(0, end));
    buf = buf.slice(end + 1);
    if (message.method === "Network.responseReceived" && message.params.type === "Document")
      status = message.params.response.status;
    pending.get(message.id)?.(message);
  }
});
function send(method, params = {}) {
  const request = ++id;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(Error("Chrome timeout for " + method)), 8000);
    pending.set(request, message => {
      clearTimeout(timer);
      pending.delete(request);
      if (message.error) reject(Error("Chrome failed " + method));
      else resolve(message.result);
    });
    chrome.stdio[3].write(JSON.stringify({id:request, method, params, sessionId}) + "\0");
  });
}
async function evaluate(expression) {
  return (await send("Runtime.evaluate", {expression, returnByValue:true})).result.value;
}
async function expect(text, code=200) {
  for (let i=0; i<70; i++) {
    await delay(100);
    if (status === code && await evaluate("document.body?.innerText.includes(" + JSON.stringify(text) + ")")) return;
  }
  throw Error("Expected " + text + " HTTP " + code + ", received HTTP " + status);
}
async function navigate(url) {
  status = 0;
  await send("Page.navigate", {url});
}
const port = Number(process.env.LAB_PORT || 18080);
const google = "http://127.0.0.1:" + port, entra = "http://127.0.0.1:" + (port+1);
const reports = google + "/reports/", orders = entra + "/orders/";
async function signIn(url, user, text, code) {
  await send("Network.clearBrowserCookies");
  await navigate(url);
  await expect("Synthetic " + (url === reports ? "google" : "entra") + " login");
  status = 0;
  await evaluate("document.querySelector('[value=" + user + "]').click()");
  await expect(text, code);
  console.log(url === reports ? "Google" : "Entra", user, status, text);
}
function command(action) {
  const [bin,...args] = process.argv.slice(2);
  execFileSync(bin,[...args,"gateway",action],{timeout:10000,stdio:"ignore"});
}
try {
  const target = await send("Target.createTarget", {url:"about:blank"});
  ({sessionId} = await send("Target.attachToTarget", {...target, flatten:true}));
  await send("Network.enable");
  await send("Network.setExtraHTTPHeaders", {headers:{
    "X-Gateway-Subject":"object-8","X-User":"impostor","X-Goog-Authenticated-User-Email":"untrusted@example.invalid"
  }});
  const bad = await fetch(google + "/id/authorize?client_id=desk&response_type=code&nonce=n&state=s&code_challenge_method=S256&code_challenge=" +
    "a".repeat(43) + "&redirect_uri=https://example.invalid/", {redirect:"manual",signal:AbortSignal.timeout(3000)});
  assert.equal(bad.status,400);
  console.log("Foreign callback rejected", bad.status);
  await signIn(reports,"member","reports | account=local-17");
  await navigate(google+"/callback?logout="+encodeURIComponent(google+"/signed-out"));
  await expect("Session closed");
  await navigate(reports);
  await expect("Synthetic google login");
  console.log("Logout returned to login");
  await signIn(reports,"renamed","account=local-17");
  await signIn(reports,"guest","Forbidden",403);
  await signIn(orders,"guest","Forbidden",403);
  await signIn(orders,"unmapped","No account mapping",403);
  await signIn(orders,"member","orders | account=local-92");
  command("link");
  await navigate(orders);
  await expect("account=local-17");
  command("unlink");
  await navigate(orders);
  await expect("account=local-92");
  console.log("Explicit migration 92 -> 17 -> 92");
  await signIn(reports,"outage","Synthetic outage",503);
  async function currentKey() {
    const response = await fetch(google+"/id/keys",{signal:AbortSignal.timeout(3000)});
    return (await response.json()).keys[0].kid;
  }
  const firstKey = await currentKey();
  await signIn(reports,"rotate","account=local-17");
  if (!firstKey || firstKey === await currentKey()) throw Error("Signing key did not rotate");
  await delay(12000);
  await navigate(reports);
  await expect("Synthetic google login");
  console.log("Expired session returned to login");
} finally {
  await send("Browser.close").catch(()=>chrome.kill());
  await delay(500);
  rmSync(profile,{recursive:true,force:true,maxRetries:3});
}
