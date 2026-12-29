# Server access that is asked for, recorded and ends by itself

> **Draft. Not published.** For use after M1
> ([launch plan](../launch-plan.md)). Check every claim again before posting.

A shared SSH key and a VPN give a person the whole network, for as long as
nobody remembers to take it away.

In OpenIDX a user asks for one server for a few hours. An administrator
approves it. The user opens the session in a browser; the password or key stays
in the vault and is not shown to them. With recording on, the session can be
played back after it ends. When the time is up, the access ends.

The [first server guide](../../docs/guide/first-server.md) walks through it,
including the check that a second user is refused.

What to know before you try it. Only brokered sessions are recorded: the browser
SSH terminal and SSH certificates record nothing. A recording is encrypted only
after its session has ended and a key is set. The project has not run a full
brokered session to a target in CI, so test recording and playback yourself.
We found no session proxy for the Kubernetes API or database protocols; if you
need that, other products do it
([comparison](../../docs/guide/comparison.md)).

Privileged access is Beta.
