# One action to cut a person's access

> **Draft. Not published.** For use after M1
> ([launch plan](../launch-plan.md)). Check every claim again before posting.

When someone leaves, or an account is taken over, their access is usually spread
over several products: sign-in, the password vault, privileged sessions, the
network. Each needs its own step.

OpenIDX keeps them in one place, so one call can cut them together. The kill
switch revokes sessions and tokens, API keys, vault checkouts and grants, ends
privileged sessions and removes access to the OpenZiti overlay. It can also
disable the account.

It is not magic. Each step is best effort, and the answer lists what it could
not do or reach: read it. Without the option to disable the account, the person
can sign in again. A permission on a server entry that was given to a role or a
group is not expired. It is tested in CI, and no drill on a live install has been
recorded ([details](../../docs/guide/who-it-is-for.md#one-kill-switch)).

You can get much of this from separate products joined by your own automation.
The [comparison page](../../docs/guide/comparison.md) says where that is the
better choice.

OpenIDX is Beta, has one maintainer and has had no independent penetration test.
