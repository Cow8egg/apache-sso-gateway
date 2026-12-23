# Apache SSO Gateway

Put old web apps behind Google Workspace or Microsoft Entra sign-in without changing the apps. The gateway makes sure that nobody ends up in somebody else's account just because two email addresses match.

![An Entra user is refused at first, an operator links the verified identity, then unmodified Gitea shows the user's repository and a newly created issue](docs/onboarding.png)

These captures come from the automated Chrome test. Gitea is the stock container image. It joined through one catalog entry, and went from preview to a working login challenge in **206 ms** (median of five, [measurements](docs/evidence.md)). Four configuration reloads under constant POST traffic lost **0 of 880 requests** and kept the user signed in.

> **Not tested:** sign-in with a real Google or Entra tenant. The lab uses its own signed tokens. The live configuration is checked offline, and [these steps](docs/providers.md) remain for your tenant.

## Try it with your own app

You need Docker, Bash, curl and Node.js 22+. Your app has to read the user name from a request header.

```sh
bash demo.sh try http://localhost:3000 X-Remote-User
```

Open the printed address and choose *Member*. The first visit is refused with a reference. Run the printed command to link it to an account your app knows, then reload.

To see everything with Gitea and Chrome, run `bash demo.sh`. To check your own live configuration offline, edit a copy of [examples/site](examples/site) and run `gateway check` as shown in the [provider guide](docs/providers.md).

## What a team writes

```json
{"name": "gitea", "provider": "entra", "upstream": "gitea",
 "host": "gitea.entra.localhost",
 "require": {"tenant": "aaaaaaaa-0000-4000-8000-00000000000a",
             "groups": ["cccccccc-0000-4000-8000-00000000000c"]}}
```

`upstream` is a name from a list the operator owns, so a catalog cannot point at a metadata service or an admin port. No field accepts Apache directives, and a team can only narrow access.

## What happens then

1. **Change.** The gateway renders the Apache configuration, runs `apache2 -t`, shows the diff, switches atomically and waits until new connections see it. If the reload fails, the old configuration comes back.
2. **Sign-in.** Apache with mod_auth_openidc handles the login. A second process checks issuer, tenant and groups again.
3. **Account.** Issuer and stable subject ID select the local account, never the email. Linking two identities to one account needs an explicit confirmation. Every change is logged and can be reverted.
4. **Request.** Forms, uploads, streams and WebSocket pass through. Forged identity headers do not, including `X_User` and duplicate variants.

[Design](docs/design.md) explains the reasoning. `bash ci/mutations.sh` breaks 30 of these guarantees one at a time and expects a test to notice each.

## Limits

- One replica. Sessions end when the container restarts. Routes and account links survive.
- Your app must be reachable only through the gateway.
- Group rules work with Entra only, because Google ID tokens contain no groups.
- Apps on a shared host are not isolated from each other in the browser. Give them their own host.

[Operations](docs/operations.md) covers commands, backups and recovery.
