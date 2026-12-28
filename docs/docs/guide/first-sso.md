# Your first single sign-on and second factor

You connect one application to OpenIDX so that people sign in with their OpenIDX account. Then you require a second factor.

Use the OIDC variant. Read [the SAML variant](#saml-variant) before you plan on SAML, because SAML sign-on cannot be completed from a browser today.

## What you need

- A running [lite install](../guides/GETTING-STARTED.md#lite-install). People and the application must both reach the console address. An application in a container cannot use `localhost` as that address. Set it with `./scripts/lite-up.sh --url http://openidx.example.test:3000`.
- An application that supports OpenID Connect, and its redirect (callback) URL. The example is `https://app.example.test/callback`.
- A group `app-users`, a user `alice` in it, and a user `bob` outside it, both with a password. See steps 6 to 8 of [your first web application](first-web-application.md#steps).
- An authenticator app (TOTP) on a phone.

## Steps (OIDC)

1. Sign in to the console as `admin`. Go to **Resources & Access > Applications** and click **Register Application**.
2. Fill in **Application Name** and **Application Type** (**Web Application** for a server-side application). Put the callback URL in **Redirect URIs**, one per line. Keep **Require PKCE** on if your application supports it. Turn it off only if the application cannot send PKCE. Leave **May call the OpenIDX API** off. Register the application.
3. Copy the Client ID and the client secret now. The secret is shown once. If you lose it, open the application's row menu and click **Regenerate Secret**.
4. In your application, set the issuer to your console address, the Client ID and the secret. If it asks for a discovery URL, use `http://openidx.example.test:3000/.well-known/openid-configuration`. The default scopes are `openid`, `profile`, `email` and `offline_access`.
5. Limit who may sign in. A new application lets every user in your organisation sign in. In the application's row menu, click **Manage Access**. Assign the group `app-users`. Then tick **Require assignment to sign in**.
6. Sign in to your application as `alice` in a private window. Fix any redirect URI error before you go on. The URL must match exactly.
7. Back in the console, go to **Security > MFA**, tab **MFA Policies**, and click **Create Policy**.
8. Enter a **Policy Name**. Under **Applies to groups**, pick `app-users`. With no group, the policy applies to everyone, including `admin`. Under **Required methods**, pick **TOTP**.
9. Set **Grace period (hours)** to `0` so that the factor is required at once. Keep **Enabled** on and click **Create Policy**. The policy applies to every password sign-in of those users, not only to this application.
10. Close the private window and open a new one. Sign in to your application as `alice`. The sign-in page shows **Add a sign-in method** with a QR code. Scan it, enter the **Code from the app**, and click **Verify and sign in**.
11. Save the codes under **Your backup codes**, then click **I saved them, continue**. You have five minutes to finish the setup. If it expires, sign in again.
12. If someone loses their phone, go to **Security > MFA**, tab **User MFA Status**, and use **Reset MFA** for that user. Users can also add a factor themselves in **My Profile**, tab **Security**, with **Setup MFA**.

## Check that it works

Use a private browser window for each check.

- **Allowed:** sign in to the application as `alice`. You are asked for the password and then for the code. You reach the application.
- **Refused:** sign in to the application as `bob`. The sign-in is refused with "You are not assigned to this application." The audit log records `oauth_access_denied`.

## SAML variant

You can register a SAML service provider and give it OpenIDX's metadata. People cannot sign in through it from a browser:

- Sign-on that starts at the service provider is refused with `saml_sp_initiated_unsupported`.
- Sign-on that starts at OpenIDX is off unless the OAuth service has `SAML_IDP_ENABLED=true`. The lite install does not pass this setting to the service.
- Even with it on, the endpoint needs an API token or an `openidx_session` cookie. Signing in to OpenIDX does not set that cookie.

For an application that offers only SAML today, put it behind the access proxy instead. See [your first web application](first-web-application.md). The application then still needs its own sign-in, or must trust the proxy's headers.

To prepare the registration anyway:

1. Go to **Resources & Access > Applications > SAML Providers**. Click **Download IdP Metadata** and load the file into the service provider. The same file is at `/saml/idp/metadata`.
2. Click **Add Service Provider**. Fill in **Name**, **Entity ID** and **ACS URL (Assertion Consumer Service)** from the service provider. Click **Create**.

[SAML](../guides/SAML.md) lists what the identity provider sends and its limits.

## What to do next

- [Your first web application](first-web-application.md).
- [Reach a server without a VPN](first-server.md).
- [OAuth and OIDC](../guides/OAUTH-OIDC.md): tokens and asking for a fresh second factor.
