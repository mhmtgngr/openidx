# Your first server without a VPN

A user reaches an SSH server from a browser. They ask for access, an administrator approves it for a few hours, and you can cut it at any time. An RDP server works the same way. The differences are noted.

## What you need

- The [lite install](../guides/GETTING-STARTED.md#lite-install) with the Guacamole profile.
- An SSH server, here `192.0.2.50`, that the OpenIDX host can reach. Also an account on it and its password or private key.
- A user `alice` and a user `bob` with passwords. See steps 7 and 8 of [your first web application](first-web-application.md#steps). Give neither of them an administrator role.

## Steps

1. Start the install with Guacamole. Add `--url` if other computers will use it.

    ```bash
    ./scripts/lite-up.sh --with guacamole --url http://openidx.example.test:3000
    ```

2. On the target server, allow SSH (port 22) from the OpenIDX host only. Users then have no direct path to it. For RDP, the port is 3389.
3. Sign in as `admin`. Go to **Resources & Access > Privileged Connections** and click **New Entry**.
4. Choose the **Type** (SSH). Enter **Name** `web-01`, **Hostname** `192.0.2.50`, **Username**, and the password or private key in **Secret**. The secret is stored in the vault and the user does not see it.
    - Tick **Record session**.
    - Leave **Require approval to connect** off here. With it on, a person who may connect still asks before each session, with **Request access** in **My Apps & Network**. The approval in steps 7 to 9 is a separate thing.
    - **Open in browser terminal** stays off. It records nothing, so it cannot be used with **Record session**.
    - For RDP, set **Target certificate**. The default, **Verify (trusted CA)**, refuses a self-signed certificate. Choose **Pin fingerprint**, then click **Read the target's certificate** and **Pin this certificate**.
5. Click **Create**.
6. Make `alice` able to ask for this entry. In the entry's row, click **Manage access**. Set **Give to** to **User**, choose `alice`, tick only **See it, and ask for access to it**, and click **Give access**. Then `alice` sees the entry with **Request access**, which opens the Access Requests page.
7. In a private window, sign in as `alice`. Go to **Access Requests** and click **Request Access**. Set **Resource Type** to **PAM Connection**, pick `web-01`, set **Access Duration** to **4 hours**, write a **Justification**, and click **Submit Request**.
8. As `admin`, go to **Access Requests**, tab **Pending Approvals**. With no approval policy of your own, the request goes to the built-in `admin` account.
9. Click **Approve** and confirm. OpenIDX writes a connect permission that ends after the four hours.
10. As `alice`, go to **My Apps & Network**. Under **Connect over the network**, click **Connect** on `web-01`. The session opens in a new tab. Run a command, such as `hostname`, then close the session.
11. As `admin`, go to **Resources & Access > Privileged Connections > Privileged Sessions**, tab **Entry Sessions**. You see the session, and **Watch** once it is marked ended.
    - A recording is sealed with `RECORDINGS_ENCRYPTION_KEY` within an hour after its session has ended. `lite-up.sh` writes that key to `.env`. Keep a copy: without it the recordings cannot be played.
12. Connect again as `alice` and leave the session open. As `admin`, go to **Identity > Users**, open the row menu of `alice`, and click **Access 360**. Click **Kill Switch**.
13. Enter a **Reason**. Leave the account disable option off unless the person must not sign in again. Click **Sever All Access**. The open session ends, and `alice`'s direct permissions on PAM entries expire, including the `view` permission from step 6.

Without the kill switch, the access from step 9 ends by itself after four hours, and so does the session.

## Check that it works

- **Allowed:** in step 10, `alice` gets a shell on `web-01`.
- **Refused:** sign in as `bob`. **My Apps & Network** does not list `web-01`. After step 13, `alice` signs in again and does not see it either.

The kill switch does not expire a permission given to a role or a group. It also does not stop a new sign-in unless you disable the account.

## What to do next

- [Privileged access](privileged-access.md): the other options of an entry.
- [Network access](network-access.md): what the kill switch ends for applications.
- [Single sign-on and a second factor](first-sso.md).
- [A vendor on a server and a web application](first-vendor.md).
