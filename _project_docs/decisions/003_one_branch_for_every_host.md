# 003 One `django-users` branch for every host

# Status

proposed (2026-09-27). Nothing moved yet.

**Direction agreed with Dev, 27Sep26:**
- **`unified-auth` becomes the trunk** that every host installs.
- **A separate branch is allowed only when a host's requirements differ enough
  to justify one.** Small differences go in that host's own `users` app.
- **Zammad integration is left out for now**, to be taken up later.
- **The skorie layer is part of the trunk**: the `django_users.skorie` subpackage,
  opted into by mixins (002 as revised 27Sep26). There is no second package to
  branch.
- **Hosts pin a released version (a tag), never a branch** (*Versions and
  pinning*).

# History

| Date | What changed | Why |
| :--- | :--- | :--- |
| 27Sep26 | Proposed | Adding one feature (QR phone login) meant writing it twice, for two branches that had drifted apart, and a third app could not use it at all |
| 27Sep26 | Step 2 done: `main` = trunk, `v3.1.0` tagged | First tagged release; hosts can now pin it |
| 27Sep26 | Step 1 done: `skorie_users` ported; `main` needed nothing, and its user-search change was rejected as a security regression | Commit-by-commit review against the trunk |
| 29Nov26 | Channel addresses kept (004) instead of copied and dropped; skorie1's move planned (step 2) | Dev: Skorie finds invitations by any verified email, which needs each channel's address; dropping it would lose data |
| 27Sep26 | Added *Versions and pinning*; the skorie layer is a subpackage on the trunk (002 revised) | Dev. Hosts floating on branch names picked up the phone login on their next deploy without choosing it, and version numbers on different branches collided (1.4.x, 0.2.x, 3.0.0) |

Detail is in git: `git log --follow _project_docs/decisions/003_one_branch_for_every_host.md`.

# Context

Every host needs the same thing from this package: users managed within an
organisation. What varies is how they log in:

- plain Django authentication;
- Keycloak;
- Authentik.

That variation is what the long-lived branches grew up around. Each host now
pins its own:

| Branch | Host(s) | Last commit | Commits not on `unified-auth` | `unified-auth` commits it lacks |
|---|---|---|---:|---:|
| `unified-auth` (3.0.0) | skorie2 (pinned to a commit) | 30 Jul 2026 | — | — |
| `skorie-users2` | skorie4 | 3 Jul 2026 | 0 | 12 |
| `authentik` | none | 29 Jun 2026 | 0 | 13 |
| `skorie_users` (1.4.x) | skorie1, skorie3, skorie-news, whinnie | 27 Sep 2026 | 12 | 29 |
| `zammadMay25` (0.2.x) | gadget_admin (BuiltAir) | 27 Sep 2026 | 4 | 331 |
| `main` | none found | 30 Jun 2026 | 11 | 232 |
| `builtair`, `skorie1`, `skorie2` | none | Dec 2024 | 0–3 | 465+ |
| `no_keycloak_no_skorie` | none | Feb 2025 | 23 | 404 |
| `merge_with_no_keycloak` | none | Mar 2025 | 0 | 374 |

Counts exclude merge commits and were measured on 27Sep26.

The cost of this showed on 27Sep26. Adding the single-use QR phone login
(`django_users.phone_login`) meant:
- writing it once for `skorie_users`;
- porting it by hand to `zammadMay25`, which lays out its templates
  differently and does not package them at all;
- leaving skorie2 and skorie4 without it.

Every fix pays that price, once for each branch.

`unified-auth` already solves the part that caused the branches. It selects
the login method with a setting:

```python
AUTH_PROVIDER = 'django'     # plain Django session auth (default)
AUTH_PROVIDER = 'keycloak'   # Keycloak (the [keycloak] extra)
AUTH_PROVIDER = 'authentik'  # Authentik OIDC (the [authentik] extra)
```

behind the adapters in `idp.py`, `idp_keycloak.py` and `oidc_backend.py`. Its
README already gives a host migration order.

## Related Decisions/Issues

- **002, A skorie layer.** 002 decides *what code lives in which layer*:
  generic `django_users`, then the `django_users.skorie` subpackage (revised
  27Sep26 from a separate `skorie-users` package), then the host. This
  decision is about *which branch* the generic layer is, and it comes first.
  Extracting skorie code once, from one trunk, is far cheaper than extracting
  it from four branches. 002's proof that the library stands alone is
  gadget_admin importing it with no skorie apps present, which this decision
  also delivers.
- **002a**, the per-host review. It already identifies skorie2 as the proof
  case for `AUTH_PROVIDER='django'`.
- **001**, Affiliate / Referral: the abstract-models-plus-hooks pattern that
  keeps host differences out of the library.

# Change Proposed

Make `unified-auth` the trunk. Port onto it what live branches have that it
lacks, move hosts onto it one at a time, and retire the rest.

# Option 1: One trunk, host differences in the host's `users` app (recommended)

Every host pins the trunk. Login method is `AUTH_PROVIDER`. Anything else that
differs per host — fields, admin, extra views — lives in that host's concrete
`users` app, which subclasses this package's abstract models and base views.
This is the arrangement 001 and 002 already assume.

## Pros

- A fix or feature is written once and reaches every host on the next deploy.
- It builds on work already done: `AUTH_PROVIDER` and the adapters exist.
- It gives 002 one source to extract from.

## Cons

- A breaking change on the trunk reaches every host. That needs tests that
  cover all three providers (`tests/test_providers` is a start), and hosts
  pinned to released tags rather than to a moving branch name (*Versions and
  pinning*).
- Each move is real work: import renames, and on older hosts a `users`
  migration (see gadget_admin below).

# Option 2: One trunk per login method

`django`, `keycloak` and `authentik` branches, each merged from a common base.

## Pros

- A Keycloak change cannot break an Authentik host.

## Cons

- The same fix is still made three times, plus the merges between branches.
- `unified-auth` has already put the login method behind a setting. Branching on
  it again would undo that.

# Option 3: Leave the branches as they are

## Cons

- Every change costs one port per branch, as the phone login did, and older
  branches keep falling further behind. `zammadMay25` is 331 commits behind.

# Decision

**Option 1.** One trunk, `unified-auth`.

**A separate branch is the exception, and must be argued for.** It is allowed
only when a host's requirements differ enough that a setting, a hook, or the
host's own `users` app cannot carry the difference. Such a branch:
- is named for the reason it exists, not for the host or a date;
- merges from the trunk regularly;
- has its reason recorded in this document.

No host needs one today.

## 1. Bring the trunk up to date

**Done 27Sep26** (details in `CHANGELOG.md`, *Unreleased*). The review of each
commit changed the list below:
- **Ported from `skorie_users`:**
  - bot detection and `drop_bot_users`;
  - `drop_expired`, moved out of `management/command/`, a folder Django never
    looked in;
  - the phone login.

  Each has a standalone test suite (`tests/test_bot_names`,
  `tests/test_phone_login`).
- **Already on the trunk:** the ModelBackend fix. The "try to import keycloak"
  change was superseded by the provider adapters. The root `runtests.py` was
  superseded by the per-suite runners.
- **Not taken:** *updates - from a while ago* (546d904). It deletes
  `helpdesk.py` and `zammad_service.py`, so it is Zammad work (deferred).
- **`main` needed nothing:**
  - the invite base, serializers and email normalising are already here in a
    newer form;
  - the post-office changes are workarounds for an old version, and read the
    removed `CommsChannel.value`;
  - *improving user search* (d9efc2e) is **rejected**: it made `MemberViewSet`
    a writable `ModelViewSet` over every user with no scoping.

  So `main` is not a source for any port. Step 2 replaces it with the trunk.

Port onto `unified-auth` what live branches have that it lacks, each with a test.

**From `skorie_users` (12 commits):**
- bot detection for registrations, and `drop_bot_users` with its
  transaction and `ProtectedError` handling;
- `runtests.py`;
- *Pin login session to ModelBackend*. Check it against the provider adapters;
  it may already be covered there;
- the single-use QR phone login (`phone_login.py`, `views_phone_login.py`, the
  two templates, the `qr_login/` and `phone/` routes);
- *updates - from a while ago* and *try to import keycloak*. Review these; they
  may be superseded.

**From `main` (11 commits):**
- user search improvements;
- the invite base and missing serializers;
- the post-office compatibility changes.

For each: check whether `unified-auth` already has it. If not, port it.

**From `zammadMay25`:**
- the phone login, which is the same code as above.
- Zammad is **deferred** (Dev, 27Sep26). `unified-auth` already has
  `zammad_service.py`; reconcile it when Zammad is taken up.

**Then make the trunk the default:**
- merge `unified-auth` into `main`;
- tag the first release from it (see *Versions and pinning*);
- keep the `unified-auth` name as an alias until every host has moved.

**Done 27Sep26: `v3.1.0`.**
- `main` was merged with the *ours* strategy. Its 11 commits are recorded as
  merged but none of their changes are taken, so nothing rejected in step 1
  came back. `main` then fast-forwarded to the trunk, with no force-push.
- `main` and `unified-auth` point at the same commit. From here, work lands
  on `main`.
- `tests/test_release` checks that the tag, `pyproject.toml` and
  `CHANGELOG.md` agree.
- Before moving `main`, confirmed that no host installs `django-users`
  without a pin, so moving it reached no host.

## 2. Move the hosts

Follow the order in the README: prove the branch on a plain-Django host first,
then the Authentik host, then the Keycloak hosts one at a time, on staging first.

| Order | Host | Provider | Work |
|---|---|---|---|
| 1 | skorie2 | `django` | Already on it. Re-pin to the first tag |
| 2 | gadget_admin | `django` | See below |
| 3 | skorie4 | `authentik` | `skorie-users2` is wholly contained in the trunk. Pin a tag and set `AUTH_PROVIDER='authentik'` |
| 4 | skorie3 | `keycloak` | Pin a tag; add `AUTH_PROVIDER='keycloak'`; the `[keycloak]` extra |
| 5 | skorie-news, whinnie | per host | as skorie3 |
| 6 | skorie1 | `keycloak` | Last: the heaviest `users` app (002a). Planned below |

**gadget_admin, measured 27Sep26:**
- **15 imported names were renamed** in 3.0, losing the `Base` suffix (e.g.
  `AddCommsChannelViewBase` → `AddCommsChannelView`,
  `UserEmailSerializerBase` → `UserEmailSerializer`). Mechanical.
- **Its `users` migration:**
  - `CustomUserBaseBasic` gains `mobile`, `email_verified_at` and
    `mobile_verified_at`.
  - **`CommsChannelBase.value` is kept** (decision 004, 29Nov26, replacing the
    earlier "copy to `user.mobile`, then drop"). The migration marks each
    person's main channels and runs the drift check; nothing is dropped.
  - `VerificationCodeBase.code` becomes hashed (`code_hash`, `code_salt`,
    `token_hash`, `consumed_at`, `purpose`). Codes are short-lived, so any
    outstanding at the switch can be dropped.
- **It currently packages no templates.** Its `MANIFEST.in` names
  `django-users/static`. gadget_admin supplies its own, which keeps working.

**skorie1, planned 29Nov26.** Pinned to `skorie_users` v1.4.14, which has had
eight commits since step 1's port on 27Sep26. A git merge of the two branches
conflicts in 11 files, because some fixes were copied across by hand, so the
branches are not merged: the missing fixes are ported onto the trunk, as in
step 1.

1. **Port to the trunk what `skorie_users` has that it lacks**, each with a
   test, checking each first:

   | `skorie_users` | On the trunk (29Nov26) |
   | :--- | :--- |
   | 1.4.9 registering brings you back to the page that sent you | No - port |
   | 1.4.10 register fills in email, first and last name from the link | No - port |
   | 1.4.12 Help me Register: no "Invalid email" for an unregistered email | No (on `learnsprite` only, ef9c21e) - port |
   | 1.4.14 sign-in wording, the last few messages | Partly (3.2.6) - check each message |
   | 5107a6c NameError in `CommsChannel.verify` when Keycloak is off | Check |
   | 1.4.11 change password only after a temporary-password sign-in | Yes, 3.2.5 |
   | 1.4.13 sign-in wording | Yes, 3.2.6 |
   | c2c0c85 ForgotPassword bound to the user it was done for | Yes, 3.1.4 |

2. **Build decision 004 on the trunk** (channel addresses kept, main channels,
   one way to change a main address, the drift check). Release as a MAJOR
   version.
3. **skorie1's own work**, on a branch of skorie1, against the new tag:
   - imports renamed (the 15 names that lost `Base` in 3.0);
   - `AUTH_PROVIDER = 'keycloak'` and the `[keycloak]` extra;
   - the skorie mixins from `django_users.skorie`;
   - its `users` migration: the new user fields (`email_verified_at`,
     `mobile_verified_at`), hashed verification codes if not already, the
     main-channel flag, and marking each person's main channels. No column is
     dropped;
   - before the migration: list verified emails held by more than one account,
     for Dev to decide (004);
   - Skorie's own features that read channels keep working: invitations found
     by any verified email, sign-in help, the one-event sign-in (Skorie decision
     136), which moves into `django_users.skorie` as a MINOR release once skorie1
     is on the trunk;
   - the drift check before and after; the relevant test suites, then the full
     shared run.
4. **Staging, then production**, outside a scheduled online review. The drift
   check runs again after deploy and weekly.
5. **Retire `skorie_users`** once skorie3, skorie-news and whinnie have moved
   too (tag `archive/skorie_users`, then delete the branch).

Until skorie1 moves, nothing new goes onto `skorie_users` except fixes skorie1
needs in production, each also made on the trunk.

Every move ends with the host's requirements line changed from a branch name
to a tag. Until then, a host floating on a branch takes whatever was last
pushed there.

## 3. Retire the dead branches

- **Retire:** `authentik`, `skorie-users2` (once skorie4 has moved), `builtair`,
  `skorie1`, `skorie2`, `merge_with_no_keycloak`.
- **Look first:** `no_keycloak_no_skorie` has 23 commits of its own. Look
  through them before retiring it.
- **`skorie_users` and `zammadMay25`** go once their last host has moved.

Retiring means tagging the branch tip, e.g. `archive/skorie_users`, then
deleting the branch, so a commit a host is still pinned to stays reachable.

## 4. Versions and pinning

*Added 27Sep26.* One trunk only helps if a host can choose *when* it takes a
change.

**One version sequence, on the trunk only.** `MAJOR.MINOR.PATCH`:
- **MAJOR:** a host must act to upgrade, e.g. a migration in its `users`
  app, renamed imports (as in 3.0), or a new required setting.
- **MINOR:** new features that are safe to take, e.g. the phone login.
- **PATCH:** fixes only.

Maintenance branches (below) patch the release they came from and never
start a sequence of their own.

**Every release is tagged, and tags never move.**
- The tag is `v<version>`, e.g. `v3.1.0`, and matches `version` in
  `pyproject.toml`. A test fails if they differ.
- Tags are protected on GitHub so they cannot be moved or deleted.

**Hosts pin a tag, never a branch:**

```
git+https://github.com/phoebebright/django-users@v3.1.0
```

Upgrading is a deliberate edit to that line, made and reviewed like any
other change.

**Every release has a changelog entry saying who it affects:**

```
## 3.2.0
Affects: skorie hosts only (django_users.skorie) - no change for non-skorie hosts
Host action: none
```

- `Affects` is one of: all hosts, a provider (`django` / `keycloak` /
  `authentik`), or skorie hosts only.
- `Host action` names every migration, setting or import change a host must
  make, or says `none`.
- A non-skorie host such as BuiltAir can then skip a skorie-only release knowingly.

**A fix for a host that cannot take the latest version:**
1. Branch `release/<major>.<minor>` from that host's tag.
2. Fix it there, tag it (e.g. `v3.1.1`) and merge the fix to the trunk.
3. Delete the branch once no host pins that line.

This is the routine exception to "one branch". Any other long-lived branch
needs its reason recorded in this document (see *Decision*).

# Consequences

**Easier:**
- One place to fix. The phone login would have been written once.
- 002's extraction works from a single source.
- A new host gets a supported line on day one.

**Harder:**
- The trunk must not break any provider. Before step 2 starts, the test
  suite should run each provider's login path; `tests/test_providers` covers
  resolution and `KeycloakIdP` today.
- Hosts pin tags and move deliberately, instead of floating on a branch name.
  Every release needs a tag and a changelog entry.

**Risks:**
- Marking main channels and the uniqueness rule for verified emails (004) can
  find duplicates or mismatches. The drift check runs before every host's
  migration, and Dev decides duplicates; nothing is dropped.
- Keycloak hosts are in production. Move them one at a time, staging first,
  as the README says.

# Who is involved

| Name | Why/When |
| :---- | :---- |
| Dev | Agrees the direction; approves each host's move |
| Host maintainers | Each host's migration and deploy |
