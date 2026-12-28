# Your first web application behind the access proxy

You put a web application that you already run behind the OpenIDX access proxy. People then reach it with a browser only. They sign in to OpenIDX first, and only the people you assign get in.

The example uses these names. Replace them with your own.

| Thing | Example |
|---|---|
| OpenIDX host | `192.0.2.10` |
| Console address | `http://openidx.example.test:3000` |
| Domain for applications | `apps.example.test` |
| Your existing application | `http://192.0.2.20:8080` |
| Address people will use | `https://wiki.apps.example.test` |

## What you need

- A host with the [lite install](../guides/GETTING-STARTED.md#lite-install).
- A web application that the OpenIDX host can reach. Private addresses are accepted. Loopback addresses and the addresses of OpenIDX's own services are refused.
- A DNS zone where you can add records.
- A wildcard TLS certificate and key for `*.apps.example.test`. The lite install does not obtain certificates.
- Port 443 free on the OpenIDX host. Sign-in works only on port 443.

## Steps

1. Point two DNS names at the OpenIDX host: `openidx.example.test` and `*.apps.example.test`. Every person who will use the application must be able to resolve and reach both.
2. Copy the certificate and key to the host. The key must be readable by UID 1001.
3. Add these lines to `.env` in the repository directory. Create the file if it does not exist yet. The paths are absolute paths on the host.

    ```bash
    OPENIDX_APPS_DOMAIN=apps.example.test
    OPENIDX_APPS_TLS_CERT=/etc/openidx/tls/apps.crt
    OPENIDX_APPS_TLS_KEY=/etc/openidx/tls/apps.key
    OPENIDX_APPS_BIND=0.0.0.0
    ```

4. Start or restart the install with the console address people will use. The default, `http://localhost:3000`, works only on the host itself, and the proxy sends every visitor to the console address to sign in.

    ```bash
    ./scripts/lite-up.sh --url http://openidx.example.test:3000
    ```

    The first run prints the `admin` password once. Keep it. For the real client address and HTTPS headers at your application, also set `OIDX_TRUSTED_PROXIES` as described in the [lite install](../guides/GETTING-STARTED.md#lite-install).

5. Open the console address and sign in as `admin`.
6. Create a group. Go to **Identity > Groups**, click **Create Group**, enter a **Group Name** such as `wiki-users`, and save.
7. Create two test users. Go to **Identity > Users**, click **Add User**, fill in **Username**, **Email** and **Temporary password**, and click **Create User**. Do this twice: `alice` and `bob`. Each must choose a new password at the first sign-in.
8. Add only `alice` to the group, from the group's row menu, **Manage Members**. If you left a password out, use **Set Password** in the user's row menu. **Reset Password** sends an email instead, and the lite install has no mail server by default.
9. Register the application. Go to **Resources & Access > Applications > App Publish** and click **Register App**. Enter **Name** `wiki` and **Target URL** `http://192.0.2.20:8080`. Click **Register**.
10. On the application's card, click **Publish App**. In **Publish as one-click app**, set **Public host** to `wiki.apps.example.test`. If you leave it empty, OpenIDX builds a name from the application name and your applications domain. Click **Publish**. The message says that nobody is assigned yet. The proxy refuses everyone until you assign someone. You do not need **Discover** for this.
11. Assign the group. Go to **Resources & Access > Applications**. Open the row menu of `wiki` and click **Manage Access**. Under **Assign to**, choose **Group**, pick `wiki-users`, and click **Assign**.
12. Optional: add conditions from the same row menu, **Access conditions**. You can require a fresh second factor, require a trusted device, set a highest risk score, or limit countries. Click **Save conditions**. To require a second factor at every password sign-in, see [single sign-on and a second factor](first-sso.md).
13. Change your application's firewall so that it accepts connections only from the OpenIDX host. Otherwise people can go around the proxy.

## What your application receives

The proxy adds `X-Forwarded-User` (the user's ID), `X-Forwarded-Email`, `X-Forwarded-Name` and `X-Forwarded-Roles`. It removes any copies the browser sent. Your application may use them or keep its own sign-in.

## Check that it works

Use a private browser window for each check.

- **Allowed:** open `https://wiki.apps.example.test` and sign in as `alice`. You see your application. `alice` also finds it under **My Apps & Network**, in **Sign in to your apps**, with a **Launch** button.
- **Refused:** open the same address and sign in as `bob`. The proxy shows **No access** and "You are not assigned to this application." The audit log records `proxy_access_denied`.

A sign-in at the proxy lasts 12 hours. To sign out, open `/access/.auth/logout` on the application's host name.

## What to do next

- [Single sign-on and a second factor](first-sso.md).
- [Reach a server without a VPN](first-server.md).
- [Publishing applications](https://github.com/mhmtgngr/openidx/blob/main/docs/app-publishing.md): path rules and discovery.
