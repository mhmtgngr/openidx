# Your first single sign-on and second factor

You connect one application to OpenIDX so that people sign in with their OpenIDX account. Then you require a second factor.

Use the OIDC steps if your application supports OpenID Connect. If it supports only SAML, follow [the SAML variant](#saml-variant).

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

The example service provider has the entity ID `https://app.example.test/saml/metadata` and the ACS URL `https://app.example.test/saml/acs`. Use the values your application shows.

### Steps (SAML)

1. Turn SAML sign-on on. It is off by default. For the lite install, add `SAML_IDP_ENABLED=true` to `.env` and run `./scripts/lite-up.sh` again. Helm: set `config.samlIdpEnabled=true`.
2. Sign in to the console as `admin`. Go to **Resources & Access > Applications > SAML Providers**. The page says that SAML sign-on is on.
3. Click **Download IdP Metadata** and load the file into the service provider. The same file is at `/saml/idp/metadata`.
4. Click **Add Service Provider**. Fill in **Name**, **Entity ID** and **ACS URL (Assertion Consumer Service)** from the service provider. Add its signing certificate if it signs requests, and its logout URL if it has one. Click **Create**.
5. Limit who may sign in. Go to **Resources & Access > Applications** and find the application with the provider's name. In its row menu, click **Manage Access**, assign the group `app-users`, then tick **Require assignment to sign in**.
6. Require a second factor as in steps 7 to 12 above.

### Verify it worked

Use a private browser window for each check.

- **Allowed:** start the sign-in at the application. You arrive at the OpenIDX sign-in page, enter the password and the code as `alice`, and return to the application signed in as `alice`.
- **Refused:** do the same as `bob`. OpenIDX refuses with "You are not assigned to this application." and the application does not sign him in.

If the application reports that it cannot read the response, check that it has the current IdP metadata. [SAML](../guides/SAML.md) lists what the identity provider accepts and its limits.

## What to do next

- [Your first web application](first-web-application.md).
- [Reach a server without a VPN](first-server.md).
- [OAuth and OIDC](../guides/OAUTH-OIDC.md): tokens and asking for a fresh second factor.
