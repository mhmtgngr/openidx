# Your first vendor

A person from another company uses one web application and one SSH server.
They have a sponsor on your side and an end date. Their sponsor approves each
server session and can watch it or end it. You review their access, put a rule
on their SSH commands, and remove them when the work is done.

| Thing | Example |
| --- | --- |
| Vendor organization | `Acme Support` |
| Vendor user | `vera@vendor.example.test` |
| Sponsor | `sam`, an ordinary user of yours |
| Web application | `wiki`, at `http://192.0.2.40:8080`, published as `wiki.apps.example.test` |
| SSH server | `db-01`, at `192.0.2.50` |

## What you need

The [lite install](../guides/GETTING-STARTED.md#lite-install) is enough for
the web application but **not** for the SSH server. A vendor's SSH session
must go through the OpenZiti session broker, and the lite install has none.

Use the [Helm chart](../deployment/kubernetes.md) or the full Compose file with
the broker overlay
([PAM session brokers](https://github.com/mhmtgngr/openidx/blob/main/deployments/docker/README.pam-broker.md)),
with all of these:

| Need | Why, and where to set it |
| --- | --- |
| The `ziti` session broker and its tunnel, with an enrolled identity that has the role `pam-broker-dialers` | The vendor's session runs over OpenZiti only. See the broker README |
| `GUACAMOLE_PER_USER_IDENTITIES=true` (Helm: `pamBroker.perUserIdentities=true`) | Without it a vendor's launch is refused (`external_broker_identity_required`) |
| `GUACAMOLE_RECORDING_PATH` and `RECORDINGS_ENCRYPTION_KEY` | A vendor's session is always recorded. The broker overlay and the chart set the path |
| `GUACAMOLE_ZITI_PUBLIC_URL` on the access service, for example `https://broker.example.test/guacamole` | The address the vendor's browser opens for the session. Publish the `ziti` broker's web application there, behind TLS. Without the setting the link holds the broker's internal address. Compose: set it in `.env`. Helm: `pamBroker.zitiPublicUrl`. It is empty by default |
| A host name for each published application, with a certificate | Helm: `ingress.appHosts`. The full Compose file takes `ACCESS_APPS_DOMAIN` but has no TLS listener for application hosts, so you supply one |
| Your vendor can reach the console address and both addresses above | The vendor uses only a browser and an authenticator app |

You also need the `admin` account, an account on `db-01` with its password or
private key, and an authenticator app for the sponsor and for the vendor. Give
that server account only the rights the work needs.

## Steps

### The sponsor

1. Sign in as `admin`. Go to **Identity > Users** and click **Add User**. Create
   `sam` with a **Temporary password**, then click **Create User**. Give `sam`
   no administrator role.
2. In a private window, sign in as `sam` and change the password. Go to
   **My Profile**, tab **Security**, and click **Setup MFA**. A sponsor needs a
   second factor to approve, watch and end.

### The application and the server

3. As `admin`, go to **Resources & Access > Applications > App Publish** and
   click **Register App**. Enter the **Name** `wiki` and the **Target URL**,
   then click **Register**. Click **Publish App**, set **Public host** to
   `wiki.apps.example.test` and click **Publish**. Assign nobody to it: the
   engagement in step 11 does that.
4. Go to **Resources & Access > Privileged Connections** and click
   **New Entry**. Choose the **Type** SSH. Enter **Name** `db-01`, **Hostname**,
   **Username** and the password or key in **Secret**. Tick **Record session**,
   leave **Open in browser terminal** off, and click **Create**.
5. In the entry's row, click the button **Enable Ziti reach (zero-trust overlay
   to target)**. The row then says **via Ziti**. Restart the broker's Ziti
   tunnel so that it picks up the new entry (Compose:
   `docker compose -f docker-compose.yml -f docker-compose.pam-broker.yml restart pam-ziti-tunnel`,
   in `deployments/docker`).

### The vendor organization and the person

6. Go to **Identity > Users > External Users**, tab **Vendor organizations**,
   and click **New vendor organization**. Fill in **Name**, **Contract start**,
   **Contract end**, **Allowed email domains (comma-separated)**
   (`vendor.example.test`) and **Default account lifetime (days)**. Set
   **Default sponsor** to `sam`. Tick **Closed list**, keep **Engagements only**
   ticked (it is on for new vendors), and click **Save**.
7. On the vendor's row, click **Targets**. For **Type** choose
   **Application** and for **Target** `wiki`, then click **Open**. Do the same
   for **PAM connection** `db-01`. A vendor on a closed list sees and launches
   only what is open to it, whatever permission a person holds. With
   **Engagements only**, it also needs a running engagement that covers it.
8. Go to the tab **Invitations** and click **Invite external user**. Enter the
   **Email address**, pick the **Vendor organization**, check **Sponsor** and
   **Account lifetime (days)**, and click **Invite external user**. Click
   **Copy link** and send it to Vera. The link works for seven days.
9. Vera opens the link. On **Accept your invitation** she enters a
   **Username**, her name and a **Password**, and clicks **Create account**.
   She scans the QR code, enters the **Code from the authenticator app** and
   clicks **Activate account**.
10. As `admin`, go to the tab **Accounts**. Vera's account is active and shows
    its vendor, **Sponsor** and **Account ends** date. **Extend** and **Change
    sponsor** are in the row's menu.

### The work, with an end date

11. Go to the tab **Engagements** and click **New engagement**. Choose the
    **Vendor organization**, enter a **Title**, a **Ticket reference**, the
    **Ends** time and the **Purpose**. Set **Sponsor** to `sam`. Under
    **People** pick Vera (with nobody picked, every active account of the
    vendor takes part). Under **Covers**, add **Application** `wiki` and
    **PAM connection** `db-01` with **Add**. Click **Save**.

    While the engagement runs, Vera is assigned to `wiki` and may connect to
    `db-01`. Both end at the **Ends** time, which must be within the contract.

### Command rules

12. Go to **Resources & Access > PAM Overview**. On the card **SSH command rules**, click
    **Add rule**. Enter a **Name**, set **Action** to **Block**, **Match** to
    **Command starts with** and **Pattern** to `reboot`. Set **Applies to** to
    **One connection** `db-01`, **For** to **Every user**, and click
    **Save rule**.
13. Under **Test a command**, pick `db-01`, enter `sudo reboot` and click
    **Test**. It shows that the rule blocks it.
14. Open a session yourself before Vera does: in **My Apps & Network**, click
    **Connect** on `db-01` and run `hostname`. An entry with a rule connects
    through the access service's SSH gate, which dials the entry's OpenZiti
    service itself. If the session does not open, the message says why. The
    access service gets the right to dial at the next reconcile, within a
    minute of step 5.

A rule reads the command line, and nothing more. It is a guard against
mistakes, not a sandbox: see
[SSH command rules](privileged-access.md#ssh-command-rules).

### The vendor's visit

15. Vera signs in to the console. She sees **My Work** with her sponsor and the
    day her account ends. She clicks **Open my apps and connections**.
16. Under **Sign in to your apps** she clicks **Launch** on `wiki`.
17. Under **Connect over the network**, on `db-01`, she clicks **Request
    access**. Every launch needs her sponsor's approval, inside an engagement
    too, and one approval opens one session.
18. As `sam`, go to **Access Requests**, tab **Pending Approvals**. Under
    **Privileged session approvals**, click **Approve**. An administrator who is
    not the sponsor can only deny it.
19. Vera clicks **Connect**. The session is recorded. Clipboard, file transfer,
    drive redirection and printing are off, and it ends after eight hours at the
    latest.
20. As `sam`, on the same tab, find **Live sessions of vendor users you
    sponsor**: **Watch** opens the session read-only, **End** closes it.
21. Under **Vendor web sessions**, `sam` sees Vera's sign-in to `wiki`.
    **Requests** lists what it asked for (time, method, path without the query,
    status, client address) and **End** signs it out. These are records of
    requests, not a screen recording. They are kept for 90 days unless
    `VENDOR_WEB_JOURNAL_RETENTION_DAYS` says otherwise.

### The access review

22. As `admin`, go to **Resources & Access > Access Reviews > Cert Campaigns** and click
    **Create Campaign**. Enter a **Campaign Name**, set **Review Type** to
    **Vendor Access**, choose a **Schedule**, keep **Reviewer Strategy** on
    **Each identity's sponsor**, set **Duration (days)** and click **Create Campaign**.
23. In the campaign's row menu, click **Run Now** and confirm. `sam` gets the
    notification **Vendor access waits for your review**. It opens the review,
    where `sam` approves or revokes each item. A revoke is final.
    At the deadline the review closes. **Auto-revoke unreviewed items** removes
    what nobody decided; without it those items are recorded as not decided and
    administrators are told. Vendor users decide nothing.

### Offboarding

24. When the work ends, nothing is required: at the **Ends** time the
    engagement's access is removed. To stop earlier, go to **Identity > Users >
    External Users**, tab **Engagements**, click **Close** and give a reason.
    Open server sessions of that access end within about half a minute, and the
    proxy stops serving `wiki` to her within about half a minute.
25. When the person leaves, go to the tab **Accounts**, open **Actions for**
    her name and click **Disable** (or **Suspend**, which you can reverse within
    seven days). Give a reason. She is signed out at once. When the company
    leaves, click **Close** on the vendor's row in **Vendor organizations**. A
    closed vendor cannot be reopened.
26. Click **Report** on the engagement for the record: the server sessions,
    access requests, remote support and audited actions.

The account also ends without you: on its **Account ends** date, when its
vendor is closed, and it is suspended when its sponsor's account is disabled or
deleted.

## Check that it works

Verify it worked, in private browser windows:

- **Allowed:** in step 16 Vera reaches `wiki`, and after `sam`'s approval in
  step 18 she gets a shell on `db-01`.
- **Refused, before approval:** in step 17 there is no **Connect** for Vera on
  `db-01` until `sam` approves.
- **Refused, not covered:** create a second entry and leave it out of the
  vendor's **Targets**. Vera does not see it.
- **Refused, the rule:** if step 14 opened a session, type `reboot` in it. The
  line is cleared and the terminal says it was blocked. Use a server where a
  mistake costs nothing.
- **Refused, after offboarding:** close the engagement, wait a minute, and open
  `https://wiki.apps.example.test` as Vera. You get **No access**, and `db-01`
  is gone from **My Apps & Network**.

## Limits

- One approval opens one session. There is no standing server access for a
  vendor user.
- A vendor cannot use the browser SSH terminal, an SSH certificate, or a
  revealed or checked-out credential. None of them would be recorded.
- Command rules apply to SSH sessions, not RDP or VNC, and do not see what a
  script or a full-screen program does.
- The web application gets no recording, only the request records of step 21.
  What the vendor may do inside it is decided by the application.

## What to do next

- [Privileged access](privileged-access.md#external-vendor-users): every control
  on a vendor's session.
- [Governance](governance.md#external-vendor-users): accounts, engagements and
  reviews in detail.
- [Your first server without a VPN](first-server.md), for your own people.
