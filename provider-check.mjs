// Usage: node provider-check.mjs google|entra HOST TENANT_OR_DOMAIN CLIENT_ID [APP_PATH]
// Makes one unauthenticated HTTPS request to an operator-selected public endpoint.
import {pathToFileURL} from "node:url";
import {test} from "node:test";

const tenant = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const domain = /^[a-z0-9][a-z0-9-]{0,62}(?:\.[a-z0-9][a-z0-9-]{0,62})+$/;
function matches(provider, host, organization, client, location) {
  const target = new URL(location);
  const expected = provider === "google" ?
    "https://accounts.google.com/o/oauth2/v2/auth" :
    "https://login.microsoftonline.com/" + organization + "/oauth2/v2.0/authorize";
  const q = target.searchParams;
  return !target.username && !target.password && !target.hash &&
    target.origin + target.pathname === expected &&
    q.get("client_id") === client &&
    q.get("redirect_uri") === "https://" + host + "/_gateway/callback" &&
    q.get("response_type") === "code" &&
    q.get("code_challenge_method") === "S256" &&
    Boolean(q.get("nonce") && q.get("state") && q.get("code_challenge"));
}

async function probe(provider,host,organization,client,path = "/") {
  if (!["google","entra"].includes(provider) || !domain.test(host) || !client || !/^\/([a-z0-9_-]+\/)*$/.test(path) ||
      !(provider === "google" ? domain : tenant).test(organization)) throw Error();
  const response = await fetch("https://" + host + path, {
    redirect: "manual", signal: AbortSignal.timeout(8000), headers: {Accept:"text/html"}
  });
  await response.body?.cancel();
  if (response.status !== 302 || !matches(provider,host,organization,client,response.headers.get("location"))) throw Error();
  console.log(provider,"authorization challenge matched. Complete the interactive checks in docs/providers.md.");
}

if (process.argv[2] === "--offline") {
  for (const provider of ["google","entra"]) test(provider + " challenge contract", () => {
    const org = provider === "google" ? "studio.example" : "11111111-2222-4333-8444-555555555555";
    const path = provider === "google" ? "accounts.google.com/o/oauth2/v2/auth" :
      "login.microsoftonline.com/" + org + "/oauth2/v2.0/authorize";
    const challenge = "https://" + path + "?client_id=client&redirect_uri=https%3A%2F%2Fsite.example%2F_gateway%2Fcallback" +
      "&response_type=code&code_challenge_method=S256&nonce=n&state=s&code_challenge=c";
    const check = location => matches(provider,"site.example",org,"client",location);
    if (!check(challenge) || check(challenge.replace("site.example","other.example")) ||
        check(challenge.replace("S256","plain")) || check(challenge.replace("_gateway%2F","")) || check(challenge.replace(".com/",".example/"))) throw Error("challenge contract");
  });
} else if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  probe(...process.argv.slice(2)).catch(() => {
    console.error("Challenge check failed. Verify the HTTPS host, client, tenant and callback.");
    process.exitCode = 1;
  });
}
