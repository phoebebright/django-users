# 004 Addresses: the user's main ones, plus channels, kept in sync

# Status

Proposed (2026-11-29). Not built. Reverses the removal of the channel's own address in 3.0.

# Context

In 3.0 the trunk removed the address from each comms channel. A channel now only records
that the person opted into a delivery method and when it was verified, and the address is
always read from the user: one email and one mobile per person.

That loses something a host needs. Skorie finds a person's invitations by **any** of their
verified email addresses, not just the one they sign in with: someone invited at their work
address who signs in with their home address still finds the invitation, and nobody can pick
up an invitation by typing someone else's address, because only verified addresses count.
Those extra addresses live only in the channels. With one address per person they would be
lost, and so would the feature.

Removing the column also made moving each host a step that can lose data (copy phone
numbers to the user, check the count, then drop the column). Keeping it removes that risk.

The reason for removing it was real: two copies of an address drift apart. This decision
keeps both copies and makes drift impossible to miss.

**Why are we doing this?** So people keep every verified address they have, invitations to
any of them keep working, and no host loses data moving to the trunk.

**Who benefits?** People with more than one email address (common among judges, organisers
and parents entering children); every host moving to the trunk, which no longer has a step
that can lose data.

**Business drivers:** No data loss in the host moves (decision 003); keeping a feature Skorie
already relies on.

**How we'll know it's working:** the drift check finds nothing on every host, every week;
no support case where an invitation was sent to a verified address and not found.

## Related Decisions/Issues

003 (one branch for every host: this replaces its "copy then drop" step); Skorie decision 046
(judges training, invitations found by any verified email); Skorie decision 136 (helping
people get in).

## Related Information

The trunk's channel model and its two-layer verification (address ownership on the user,
channel opt-in on the channel) stay as they are; this decision only adds the address back to
the channel and the rules that keep the two in step.

# Change Proposed

Every channel keeps its own address again. The user's email and mobile stay as the person's
**main** addresses, the email being what they sign in with. Exactly one channel of each kind
is marked as the main one, and its address always equals the user's. Every change to a main
address goes through one place that updates both together.

# Option 1: Keep both, with one main channel per kind and one way to change it (recommended)

## Pros

- Extra verified addresses are kept; invitations to any of them keep working.
- No host move needs to drop a column or copy data before it.
- The user's main addresses stay where sign-in and every existing query expect them.

## Cons

- Two copies of each main address, so the sync rules and the drift check have to be right.

# Option 2: Address only on the user (the trunk today)

## Pros

- One copy; nothing to keep in sync.

## Cons

- One email and one mobile per person: extra verified addresses, and the invitations that
  rely on them, are lost.
- Each host move needs a data copy and a column drop.

# Option 3: Address only on the channel

## Pros

- Every address in one place.

## Cons

- Sign-in, Keycloak and Authentik all key on the user's email; every lookup would need a
  join and a "which one is main" rule anyway.

# Decision

**Option 1.**

1. **Every channel has its address.** Email channels hold an email; SMS and WhatsApp
   channels hold a mobile number.
2. **One main channel per kind.** Each user has exactly one main email channel, and, if they
   have a mobile, one main channel for each mobile delivery method they use. A main channel's
   address always equals the user's email or mobile. The database allows only one main
   channel per user per kind.
3. **One way to change a main address.** Changing a person's main email or mobile, or making
   one of their extra addresses the main one, goes through a single service that updates the
   user and the main channel together, in one step, and clears the verification of both when
   the address changes (as the trunk already does). Saving a user with a new email goes
   through it too. Editing a main channel's address directly is refused.
4. **An address is verified on one account only.** A verified email can belong to only one
   person, compared without regard to capital letters, so a sign-in or an invitation never
   matches two people.
5. **Drift is checked, not assumed.** A check reports any person whose main channel and user
   record disagree, and can repair them (the user record wins). Each host runs it before and
   after moving to the trunk, and weekly.
6. **Extra addresses** are added and verified as channels, as today, and removed by deleting
   the channel. The main ones can't be deleted, only replaced.

# Consequences

- Hosts already on the trunk (skorie2, and skorie4 once moved) need a migration in their own
  users app that adds the address back and fills it from the user record, then marks each
  person's main channels. Nothing is lost: the data is still on the user.
- Hosts on older branches (skorie1, skorie3, skorie-news, whinnie, gadget_admin) keep their
  column. Their move only marks main channels and runs the drift check; there is no copy and
  no drop. Decision 003's one step that could lose data goes away.
- This is a MAJOR release: every host must add or keep the column and run the marking step.
  Changelog: *Affects: all hosts. Host action: users migration (add or keep the channel
  address, mark main channels), run the drift check.*
- Code that writes a user's email or mobile directly (admin, imports, Keycloak sync) must use
  the service. The release lists the ones found; the drift check catches any missed.

**Not doing:** merging two accounts that share a verified address (the uniqueness rule
refuses the second verification; merging stays a manual admin task); more than one main
address of a kind.

# Open

- Duplicates already present: before the uniqueness rule is added, each host lists verified
  email addresses held by more than one account and Dev decides each one. Dev.
- Should a person be able to choose which verified email they sign in with (make an extra one
  the main one) themselves, or only an administrator? Proposed: themselves, from the account
  page, after signing in. Dev.

# Who is involved

| Name | Why/When |
| :--- | :--- |
| Dev | Agrees the direction; decides duplicate addresses per host |
| Host maintainers | Each host's users migration and drift check |
