// Exercise a disposable Chrome profile without recording callback URLs or tokens.
// Usage: node browser.mjs COMMAND... where COMMAND runs a program inside the gateway container.
// Set SHOTS to a directory to save screenshots of the Gitea part.
import {spawn, execFileSync} from "node:child_process";
import {mkdtempSync, rmSync, writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {setTimeout as delay} from "node:timers/promises";
import assert from "node:assert/strict";

const profile = mkdtempSync(join(tmpdir(), "gateway-test-"));
const chrome = spawn(process.env.CHROME || (process.platform === "darwin" ?
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" : "google-chrome"),
  ["--headless", "--accept-lang=en-US", "--no-first-run", "--disable-background-networking", "--disable-sync",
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
    const timer = setTimeout(() => reject(Error("Chrome timeout for " + method)), 20000);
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
  const page = await evaluate("document.body?.innerText.replace(/\\s+/g,' ').slice(0,300)");
  throw Error("Expected " + text + " HTTP " + code + ", received HTTP " + status + ": " + page);
}
async function navigate(url) {
  status = 0;
  await send("Page.navigate", {url});
}
const port = Number(process.env.LAB_PORT || 18080);
const google = "http://127.0.0.1:" + port, entra = "http://127.0.0.1:" + (port+1);
const reports = google + "/reports/", orders = entra + "/orders/";
const gitea = "http://gitea.entra.localhost:" + (port+1) + "/";
async function signIn(url, user, text, code) {
  await send("Network.clearBrowserCookies");
  await navigate(url);
  await expect("Synthetic " + (url.startsWith(google) ? "google" : "entra") + " login");
  status = 0;
  await evaluate("document.querySelector('[value=" + user + "]').click()");
  await expect(text, code);
  console.log({[reports]:"Google",[orders]:"Entra",[gitea]:"Gitea"}[url], user, status, text);
}
function gateway(...args) {
  const [bin,...prefix] = process.argv.slice(2);
  return execFileSync(bin,[...prefix,"gateway",...args],{timeout:10000,stdio:["ignore","pipe","pipe"]}).toString();
}
const object = "00000000-0000-4000-8000-000000000008";
const audit = ["--by","operator@studio.example","--reason","verified both accounts by phone"];
async function shot(name) {
  if (!process.env.SHOTS) return;
  await delay(400);
  const {data} = await send("Page.captureScreenshot",{format:"png"});
  writeFileSync(join(process.env.SHOTS,name+".png"),Buffer.from(data,"base64"));
}
async function submit(form, fields) {
  status = 0;
  const done = await evaluate(`(() => {
    const form = document.querySelector(${JSON.stringify(form)});
    if (!form) return false;
    for (const [name,value] of Object.entries(${JSON.stringify(fields)})) {
      form.elements[name].value = value;
      form.elements[name].dispatchEvent(new Event("input",{bubbles:true}));
    }
    form.requestSubmit();
    return true;
  })()`);
  assert.ok(done, "form " + form);
}
try {
  const target = await send("Target.createTarget", {url:"about:blank"});
  ({sessionId} = await send("Target.attachToTarget", {...target, flatten:true}));
  await send("Network.enable");
  if (process.env.SHOTS) {
    await send("Emulation.setDeviceMetricsOverride",{width:900,height:600,deviceScaleFactor:2,mobile:false});
    await send("Emulation.setEmulatedMedia",{features:[{name:"prefers-color-scheme",value:"light"}]});
  }
  await send("Network.setExtraHTTPHeaders", {headers:{
    "Accept-Language":"en-US",
    "X-Gateway-Object":object,"X-Gateway-Subject":"g17","X-User":"impostor","X_User":"impostor","X-WEBAUTH-USER":"administrator","X-Goog-Authenticated-User-Email":"untrusted@example.invalid"
  }});
  const bad = await fetch(google + "/id/authorize?client_id=desk&response_type=code&nonce=n&state=s&code_challenge_method=S256&code_challenge=" +
    "a".repeat(43) + "&redirect_uri=https://example.invalid/", {redirect:"manual",signal:AbortSignal.timeout(3000)});
  assert.equal(bad.status,400);
  console.log("Foreign callback rejected", bad.status);
  await signIn(reports,"member","reports | account=local-17");
  await navigate(google+"/_gateway/callback?logout="+encodeURIComponent(google+"/_gateway/signed-out"));
  await expect("Session closed");
  await navigate(reports);
  await expect("Synthetic google login");
  console.log("Logout returned to login");
  await signIn(reports,"renamed","account=local-17");
  await signIn(reports,"guest","Forbidden",403);
  await signIn(orders,"guest","Forbidden",403);
  await signIn(orders,"unmapped","No account mapping",403);
  await signIn(orders,"member","orders | account=local-92");
  const link = ["accounts","link","--app","orders","--subject",object,"--account","local-17","--replace","local-92",...audit];
  assert.throws(() => gateway(...link), /already belongs to/);
  await navigate(orders);
  await expect("account=local-92");
  console.log("Silent merge into local-17 refused");
  const change = /^change (\d+)/.exec(gateway(...link,"--share"))[1];
  await navigate(orders);
  await expect("account=local-17");
  gateway("accounts","revert","--change",change,...audit);
  await navigate(orders);
  await expect("account=local-92");
  console.log("Explicit migration 92 -> 17 -> 92");
  await signIn(reports,"member","account=local-17");
  await submit("form",{note:"from-chrome"});
  await expect("saved=from-chrome");
  assert.equal(await evaluate("location.href"),reports);
  console.log("Form POST, redirect and app cookie work under /reports/");
  const spoken = await send("Runtime.evaluate",{awaitPromise:true,returnByValue:true,expression:`new Promise((resolve,reject) => {
    const got = [], socket = new WebSocket("ws://" + location.host + "/reports/socket");
    socket.onmessage = e => { got.push(e.data); if (got.length === 1) socket.send("ping"); else { socket.close(); resolve(got.join()); } };
    socket.onerror = () => reject(Error("socket"));
  })`});
  assert.equal(spoken.result.value,"account=local-17,ping");
  console.log("WebSocket", spoken.result.value);

  // Gitea is unmodified and trusts X-WEBAUTH-USER. Nobody told it about Entra.
  await signIn(gitea,"guest","Forbidden",403);
  await signIn(gitea,"nogroup","Forbidden",403);
  await signIn(gitea,"member","No account mapping",403);
  await shot("1-unknown");
  const ref = /reference: ([a-z2-7]{12})/.exec(await evaluate("document.body.innerText"))[1];
  console.log("Reference", ref, "linked:", gateway("accounts","link","--app","gitea","--ref",ref,"--account","alex",...audit).trim());
  await navigate(gitea);
  await expect("alex");
  assert.equal(await evaluate("document.querySelector('[data-signed-in-username]').dataset.signedInUsername"),"alex");
  await navigate(gitea + "repo/create");
  await expect("New Repository");
  await submit("form.new-repo-form",{repo_name:"payroll-import"});
  await expect("payroll-import");
  assert.equal(await evaluate("location.pathname"),"/alex/payroll-import");
  await navigate(gitea + "alex/payroll-import/issues/new");
  await expect("Create Issue");
  await submit("#new-issue",{title:"Posted through the gateway",content:"Signed in with Entra as alex."});
  await expect("Posted through the gateway");
  for (let i=0; i<50 && !(await evaluate("location.pathname.endsWith('/issues/1')")); i++) await delay(100);
  assert.equal(await evaluate("location.pathname"),"/alex/payroll-import/issues/1");
  await shot("2-issue");
  console.log("Gitea: repository and issue created by POST as alex");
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
