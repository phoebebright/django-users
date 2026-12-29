# Changelog

One version sequence, on the trunk only. Hosts pin a release tag
(`@v<version>`), never a branch. See decision 003, *Versions and pinning*.

Each entry records:
- **Affects:** all hosts, a provider (`django` / `keycloak` / `authentik`), or
  skorie hosts only.
- **Host action:** every migration, setting or import change a host must make,
  or `none`.

## 3.2.15 (29 Dec 2026)

- **Security: verification codes could be guessed without limit, and since
  3.2.14 a guessed code could sign someone in.** Each code allows 5 tries, but
  every visit to the verify page issues a fresh one, so the guesses had no
  cap. Anyone can make any email the session's pending user (the "Problem
  signing in?" API does it for any email), so with `VERIFICATION_AUTO_LOGIN`
  a guessed code took over an account whose email channel wasn't verified.
  Found in whinnie2's v3.0.0 ship review.
  - `verify_code()` refuses once a channel has had
    `VERIFICATION_MAX_ATTEMPTS_PER_DAY` (default 20) tries for a purpose in a
    day, across all its codes. This covers forgot password, where a guessed
    code led to setting the password (there before 3.2.14).
  - A correct code signs in only an account it made active (one just
    created). For an account already in use it verifies and asks the person
    to sign in, as before 3.2.14.
- **Affects:** all hosts; sign-in after a code only hosts with
  `VERIFICATION_AUTO_LOGIN = True`.
- **Host action:** none. Someone who gets 20 codes wrong in a day sees
  "Invalid or expired verification code" until the day is up, or an
  administrator marks the channel verified.

## 3.2.14 (21 Dec 2026)

- **A correct verification code signs the person in.** It verified the email
  and said "Please sign in"; only the magic link signed people in. With
  `VERIFICATION_AUTO_LOGIN = True` (the setting the magic link already reads)
  `VerifyChannelView` now signs the person in after a correct code and goes to
  `next`, or `LOGIN_REDIRECT_URL`. Only in the browser that started creating
  the account or "Problem signing in?" for that person (the pending user in
  the session, `REGISTER` or `PROBLEM`), never for a signed-in caller such as
  an administrator, and a code alone signs no one in. The session records
  `ModelBackend`. The verify page now carries `next` through.
- **Affects:** hosts that set `VERIFICATION_AUTO_LOGIN = True` (skorie1 does:
  its codes will sign people in too). Off by default.
- **Host action:** none; set `VERIFICATION_AUTO_LOGIN = True` to have it.

## 3.2.13 (20 Dec 2026)

- **"Problem signing in?" said "Invalid email" for every email with no
  account.** `email_exists_or_404` answers 404 for a valid email nobody uses,
  but `check_user_exists` (`users.js`, `users_admin.js`) took any failure as
  "Invalid email", so the page's own "no account" message never showed. A 404
  now reaches the callback as `{not_registered: true}` and the page says there
  is no account yet, with a Create account button carrying the email; only a
  400 says "Invalid email", anything else (a 429 from the 3-a-minute throttle,
  a 503) says "Sorry, we couldn't check that email just now". Fixed on the
  skorie line in 1.4.12 and never brought to the trunk; found on whinnie2.
- **`email_exists_or_404`: a failed lookup was a 500.** It answered with
  `status.HTTP_503_SERVER_ERROR`, which DRF hasn't got; now
  `HTTP_503_SERVICE_UNAVAILABLE`. Still in 1.4.19.
- **Affects:** all hosts.
- **Host action:** none. (A host must set `window.USERS_API_URL` for any of
  these pages to work at all, as skorie1 does in `base.html`; whinnie2 hadn't.)

## 3.2.12 (15 Dec 2026)

- **Security: three admin routes had no check.** `contact_list/` and
  `contact_viz/` showed every contact, with emails, to anyone signed out, and
  `dedupe_role/<role_ref>/` merged a person's roles and deleted the rest on a
  plain GET. All three are now for administrators only
  (`has_role_administrator`, as `manage_users/`). `update_users/` was already
  (`UserCanAdministerMixin`). `whoami/` stays open: it shows only the caller's
  own cookies.
- Found in skorie1's url review (skorie1 #152). Back-ported as 1.4.19.
- **Affects:** all hosts.
- **Host action:** none, unless a non-administrator used these pages.

## 3.2.11 (10 Dec 2026)

- **Contact form: sending was a 500 on a plain host.** Two faults, found on
  BuiltAir:
  - `UserContact.add()` built the admin link from `user.authentik_id`, which a
    user on `CustomUserBaseBasic` hasn't got, so every signed-in contact failed.
    The link now uses `pk` (the `admin_user` route takes an int or a uuid), and
    is left out if the host has no such route.
  - The default `EMAIL_WRAPPER` was `django.core.mail`, which has no `send()`,
    so every email the package sent failed on a host that didn't set one. The
    default is now `django_users.utils.DjangoMail`, a `send()` on Django's own
    mail. It refuses a named template with a clear `ImproperlyConfigured`: set
    `EMAIL_WRAPPER` (e.g. `post_office.mail`) for those.
  The message was saved before the 500, so no contacts were lost, but support
  was never emailed.
- **Contact form: support was emailed twice** when `CONTACT_FORM_NOTIFICATION_TO`
  was set, once by `add()` and once by the view. Now once: the view's when that
  setting is set, else `add()`'s. The setting is optional.
- **Affects:** hosts that don't set `EMAIL_WRAPPER`, and hosts on
  `CustomUserBaseBasic` (BuiltAir).
- **Host action:** none.

## 3.2.10 (8 Dec 2026)

- **Security: the create_user API could set anyone's password.** `api.CreateUser`
  took any signed-in caller (it set no permission, so the host's DRF default
  applied). For an email the IdP already held, Keycloak's 409 came back as that
  user, and the view then set the caller's password on them and marked their
  email verified: anyone signed in could take over any account on the realm.
  Now:
  - `CreateUser` is for administrators only (`IsAuthenticated, IsAdministrator`).
    A host that lets something else call it (e.g. a signed service) subclasses it
    with its own authentication and permission classes.
  - A person the IdP already holds is only linked: no password set, no email
    verified. The same in `AddUser` (no one-time password is then set or sent).
  - The 201 response adds `new_in_idp`: false when the IdP already held them.
- **Security: registering again could set an unverified account's password.**
  `RegisterView` (open to anyone) set the IdP password to the one given when an
  inactive user with an IdP id registered again. It no longer does: they go on to
  verify with the password they chose first, and are told to use Forgot your
  password? afterwards if they have forgotten it.
- Found in whinnie2's v2.4.1 ship review.
- **Affects:** all hosts with an IdP (`keycloak`, `authentik`).
- **Host action:** callers of `api/u1/create_user/` that are not administrators
  are now refused (403): give them their own subclass, or make them
  administrators. Skorie's organiser page `event_team_add.html` calls it.

## 3.2.9 (7 Dec 2026)

- **Forgot password: a badly formed address is a field error, not a 500.**
  `ForgotPassword.get_form_kwargs` normalised the address only to pre-fill
  the form and didn't catch the error, so an address `email_validator`
  rejects even without a DNS check (e.g. a reserved `.invalid` domain) was
  "Server Error (500)". It is now left as typed and the form's
  `clean_email()` reports it. Found by skorie1's e2e JavaScript-error check;
  the same fix is in 1.4.16 on the skorie_users line.
- **Affects:** all hosts.
- **Host action:** none.

## 3.2.8 (5 Dec 2026)

- **`api/u1/create_user/` works again with Keycloak.** `CreateUser` passes the
  IdP's id to `create_user()` as `keycloak_id` under Keycloak, but the manager
  only moved `authentik_id` onto the user, so `keycloak_id` reached `Person()`
  and every call failed with a 500 (TypeError). Both ids now go on the user.
- **Affects:** keycloak.
- **Host action:** none.

## 3.2.7 (29 Nov 2026)

- **Real names no longer dropped as bots at Create account.**
  `looks_like_bot_name` treated 5 consonants in a row as a bot name, so
  registrations from real people named Armstrong, Lindstrom, Goldthwaite or
  Knightsbridge were silently dropped with no error and no account. A run now
  has to be 6 or more, sch/ch/sh/th/ph/gh/ck/wh count as one letter, and only
  plain a-z consonants count, so accented vowels (Köck) break a run. A few
  short bot names (e.g. "Csttt Jxzwm") now get through; that is the chosen
  trade-off, since a false positive silently loses a real person.
  `drop_bot_users` uses the same rule. Skorie's `delete_dodgy_users` and
  health check had the same change.
- **Affects:** all hosts.
- **Host action:** none.

## 3.2.6 (13 Nov 2026)

- **Sign-in wording.** Everything users see now says "Sign in" / "Sign out"
  and "Create account", never Login, Log in, Register or Sign up: the sign-in,
  create account, problem signing in, phone sign-in, OTP, invite and account
  pages, flash messages, form errors and the users.js alerts. Sentences that
  were built from `LOGIN_TERM` / `REGISTER_TERM` are written out in full. The
  account page says "Sign-in details" and "Save details"; "Last Login" is
  "Last signed in". Code identifiers and URL names are unchanged. Skorie had
  the same change in 1.4.13 and 1.4.14 on `skorie_users`.
- **Affects:** all hosts.
- **Host action:** set `LOGIN_TERM = "Sign in"`, `REGISTER_TERM = "Create
  account"` and `LOGOUT_TERM = "Sign out"` in settings, since buttons and
  menus still use them.

## 3.2.5 (9 Nov 2026)

- **Change password now only follows a temporary-password sign-in.**
  `ChangePasswordNowView` sets a new password without the current one, and
  any signed-in session could use it, so someone at an unattended session
  could take the account. `LoginView` now marks the session when someone signs
  in with a temporary password (`activation_code`); the view checks that mark,
  sends anyone else signed in to `ChangePasswordView` (which asks for the
  current password) and clears the mark once the password is set.
  `tests/test_plain_host` covers both. Skorie had the same fix in 1.4.11 on
  `skorie_users`.
- **Affects:** all hosts.
- **Host action:** none. A host that links to `users:change_password_now` from
  anywhere but the temporary-password login should link to
  `users:change_password` instead.

## 3.2.4 (20 Oct 2026)

- **Change password no longer crashes when the session has ended.** Any new
  password ends the sessions signed in with the old one, e.g. an admin
  issuing a fresh OTP while the user has the form open (skorie4, 20 Oct 2026).
  Submitting `ChangePasswordView` from that session was a 500
  (`'NoneType' object has no attribute 'check_password'`). It now says the
  session has ended and sends the user to log in, then back to the form,
  on GET and POST. `ChangePasswordNowView` already sent a signed-out user to
  Forgot Password on GET; it now does on POST too, which was also a 500.
  `tests/test_plain_host` covers both.
- **Affects:** all hosts.
- **Host action:** none.

## 3.2.3 (19 Oct 2026)

- **`UserContact.add()` saved every contact twice.** It saved one row with no
  `site`, then created a second with it. The first save logged "No site set
  when adding to UserContact - possible attack" on every Contact Us and
  Subscribe & Interest form (seen on whinn.ie, 15 Oct 2026), and every contact
  was stored twice. Now one row, with `site` set, and no warning.
  `tests/test_plain_host` gains a concrete `UserContact` and a test.
- **Affects:** all hosts.
- **Host action:** none. Duplicate `UserContact` rows from before this release
  stay; they are harmless.

## 3.2.2 (15 Oct 2026)

- **Login form labels back.** The Email and Password labels in
  `include_login_form.html` were dropped in 8cc74f6 (3 Jul 2026). The fields
  use Bootstrap's floating labels, which hide the placeholder, so without a
  label the boxes were blank and typed text sat at the bottom of the box.
- **Affects:** all hosts.
- **Host action:** none.

## 3.2.1 (15 Oct 2026)

- **Open redirects closed.** A link to the login page with
  `?next=https://evil.example` signed the user in, then sent them off-site.
  Every redirect to a URL taken from the request now goes through
  `django_users.redirects.safe_next()`. It allows only this site, via Django's
  `url_has_allowed_host_and_scheme`; anything else falls back to the view's
  usual default. The places fixed:
  - `LoginView` (both paths) and `VerifyMagicLinkView`
  - `SendComms` and `ResetSessionView`
  - `logout`, and `ProblemSignup`, through `get_legitimate_redirect()`, which
    only rejected values starting `http` and missed `//host`, `/\host` and
    `HTTP://`
  - every `GoNextMixin` view, through `get_next()`, which accepted any value
    containing a `/`
  - the `next` that `GoNextTemplateMixin` puts in the template context (the
    login, change password and Send Comms pages), where `href="{{ next }}"`
    could carry `javascript:`. `AdminInviteView` builds its own context and
    is not covered yet.
  - `subscribe_only` / `unsubscribe_only`, which followed the client's
    Referer
- **No more 500s on a bad `next` at sign-in or magic-link login.** Before,
  `next=javascript:...` or a bare word such as `next=foo` made `redirect()`
  raise. A checked `next` is now always redirected to as a URL.
- Hand-built `?next=` query strings are URL-encoded (slashes kept), and so is
  `get_next()`'s `anchor`.
- **Affects:** all hosts.
- **Host action:** none, unless a host relies on either of these, which no
  longer work:
  - redirecting to another site through `next`, which now lands on the
    default page instead
  - passing a namespaced url name as `next` to these views (e.g.
    `next=users:user-profile`), which Django reads as a URL scheme, so it
    falls back. `get_next()`'s `go_next` url names still work.

## 3.2.0 (15 Oct 2026)

- **Limit on failed sign-ins** (`django_users/login_limits.py`, used by
  `LoginView`).
  - Counts failures only: 5 per email address in 15 minutes and 30 per client
    IP an hour by default.
  - Once a limit is reached, even the correct password is refused. The page
    returns 429 with "Too many sign-in attempts. Please wait up to N minutes,
    or reset your password."
  - A completed Forgot Password reset clears that email's count.
  - It fails open if the cache is down.
  - The per-IP limit is skipped for an address that isn't public (a proxy's),
    so one person can't lock out everyone behind it.
  - If the host has `UserHistory`, `login_rate_limited` is logged once, when a
    known user reaches the limit.
- **New checks:** `django_users.W010` warns when the counts' cache isn't shared
  between processes, and `W011` when `RATELIMIT_USE_CACHE` names a missing
  cache.
- **New dependency:** `django-ratelimit>=4.1,<5`.
- **Fixed before release:** the merge of 3.1.4 into the trunk dropped
  `looks_like_bot_name` from `views.py`'s imports, so registration was a
  `NameError` on the untagged trunk. No tag had it.
- **Affects:** all hosts.
- **Host action:**
  - Set `RATELIMIT_USE_CACHE` to a shared cache (Redis or memcached).
  - Behind nginx, set
    `RATELIMIT_IP_META_KEY = 'django_users.login_limits.forwarded_client_ip'`.
  - Optionally set `LOGIN_RATELIMIT_EMAIL` / `LOGIN_RATELIMIT_IP` (`None`
    turns a limit off).
  - Without a shared cache, the limit still works but counts per process.
    `manage.py check` warns.

## 3.1.4 (13 Oct 2026)

Found in skorie1's bug hunt (C5). The same fix is on `skorie_users` as 1.4.8.

- **Forgot Password could reset anyone's password.** The session kept
  "verified" as a bare True. Entering another email at step 1 did not clear
  it, and `set_current_user()` (run by `problem_register`) reset the step and
  email but not the flag, and step 3 skipped the code whenever it was set. So:
  verify your own address, open `problem_register`, enter anyone's email, and
  step 4 set their password. Administrators too.
  - `forgot_verified` now holds the pk of the user a code or link verified,
    and steps 3 and 4 check it against the user being reset
    (`ForgotPassword.is_verified_for`).
  - Step 1 clears any earlier channel, code and verification.
    `set_current_user()` clears `forgot_verified` and `forgot_vc_pk` with the
    rest of the flow.
- **`LOGIN_URL` may be a path.** Five places did `reverse(settings.LOGIN_URL)`,
  which only takes a url name, so each was a 500 on a host that sets a path:
  - Forgot Password, after a successful reset. The password was already
    saved, so the user saw an error after a reset that had worked.
  - `RegisterView`, for an email that already has an active account.
  - `ResetSessionView`.
  - `login_redirect`.
  - `send_otp()`, so no login code email could be sent.

  They now use `resolve_url()`, which takes a url name or a path; a url name
  gives the same result as before.
- `tests/test_plain_host` gains three forgot-password tests and four
  `LOGIN_URL` tests. On 3.1.3 all fail except the wrong-code test.

**Affects:** all hosts that route `users:forgot_password`; the `LOGIN_URL`
fixes, hosts that set it to a path.
**Host action:** none.

## 3.1.3 (27 Sep 2026)

Found by BuiltAir's full test run on 3.1.2 (HD-0154).

- **Login no longer depends on DNS.** `LoginView` passed the address through
  `normalise_email()`, which asked DNS whether the domain accepts mail, and an
  address that failed made login a 500. A DNS outage was a login outage, and a
  user on a domain with no mail server could never log in. 0.2.x did not check
  at login.
  - `normalise_email()` takes `check_deliverability` (default True).
  - The 15 call sites that look up an EXISTING account pass False: login,
    forgot password, the check-email APIs, sending a code.
  - The two that accept a NEW address keep the check: `RegisterView` and
    `ContactView`.
- **A bad or empty address at login is a failed login**, answered "Invalid
  email or password", not a 500. `normalise_email(None)` now raises
  `ValidationError` instead of `AttributeError`.
- `tests/test_plain_host` gains three login tests. Two fail on 3.1.2.

**Affects:** all hosts.
**Host action:** none.

## 3.1.2 (27 Sep 2026)

Found testing BuiltAir on 3.1.1 (BuiltAir HD-0154). BuiltAir is a plain-Django
host: the user model is built on `CustomUserBaseBasic` and tracks field
changes, and `django_users` is not an installed app. Every fault below broke
such a host outright, and none showed on a skorie host.

- **Users could not be saved.** `CustomUserBaseBasic.save()` read the previous
  row with `.only()`; a user model that tracks field changes recursed without
  end. It now uses `.values()`.
- **Codes could not be issued or verified.** Four `UserHistory` lookups called
  `apps.get_app_config('django_users')`, which raises when the app is not
  installed. They now check `apps.is_installed()` first; skorie behaviour is
  unchanged.
- **Verification failed on the Basic base.** `idp_id` existed only on
  `CustomUserBase`. It is now on `CustomUserBaseBasic` too, returning None
  under `AUTH_PROVIDER='django'`.
- **The profile page was a 500:**
  - it redirected through skorie's `users:tell_us_about` by default. It now
    redirects only when `CONFIRM_USER_PAGE` is set;
  - anonymous users now go through `LoginRequiredMixin` instead of a
    hand-built URL;
  - `skorie_news.Subscription` is looked up only when `USE_NEWSLETTER` is on
    and `skorie_news` is installed;
  - `USE_SUBSCRIBE` and `USE_NEWSLETTER` now default to False.
- **Forgot-password was a 500:** it read `USE_MAGIC_LINK_FOR_FORGOT` with no
  default. It now defaults to False.
- **`EXTRA_ROLES`** defaults to `{}` on `CustomUserBaseBasic`, which
  `user_roles()` reads.
- **New `tests/test_plain_host`:** a reference plain-Django host in BuiltAir's
  shape. Each fault above has a test. All 8 fail on 3.1.1 and pass here.

**Affects:** all hosts. Only plain-Django hosts on `CustomUserBaseBasic` were broken.

**Host action:** none.

**Documented here, for any host:** `django_users` needs these installed in
`INSTALLED_APPS`:
- `django.contrib.sites` and `django.contrib.flatpages` (models import them);
- `django_countries`, `rest_framework` and `rest_framework_api_key`
  (`django_users.urls` imports them).

The host's users app must be importable as the top-level module `users`,
because `serializers.py` imports `users.models`.

**Noticed, not fixed:** `user_roles(descriptions=True)` calls `.update()` on
the class-level `ModelRoles.ROLE_DESCRIPTIONS`, so extra roles leak into it for
every later caller.

## 3.1.1 (27 Sep 2026)

Found moving BuiltAir onto 3.1.0 (BuiltAir ticket HD-0154). Both faults stopped
a non-skorie host from starting at all.

- **Skorie role mixins moved** from `django_users.tools.permission_mixins` to
  `django_users.skorie.permission_mixins`: `UserCanAdministerOrIssuerMixin`,
  `UserCanAdministerOrganise`, `UserCanJudgeMixin`, `UserCanCompeteMixin` and
  `UserCanOrganiserMixin`. They read skorie roles (`ROLE_ISSUER`,
  `ROLE_ORGANISER`, `ROLE_JUDGE`, `JUDGE_ROLES`, `ROLE_COMPETITOR`) when defined,
  so importing the generic module crashed for any host without them. This is
  the first piece of decision 002's `django_users.skorie` subpackage.
- **`pycountry` declared** as a dependency. `django_users.api` imports it at the
  top, but it was never listed, so a host that lacked it could not start.
- **New `tests/test_boundary`:** a host with generic roles only must be able to
  import the generic modules, and no generic module may import
  `django_users.skorie`.

**Affects:** skorie hosts, and non-skorie hosts, which can now start.

**Host action:** skorie hosts change these imports when they pin 3.1.1:

```python
# was
from django_users.tools.permission_mixins import UserCanJudgeMixin
# now
from django_users.skorie.permission_mixins import UserCanJudgeMixin
```

Other hosts: none (`pycountry` installs with the package).

## 3.1.0 (27 Sep 2026)

The first tagged release from the trunk. `main` now carries it.

Trunk ports from `skorie_users` (decision 003, step 1). Nothing from `main`
needed porting: its changes are already on this branch in a newer form, or are
deliberately not taken (see below).

- **QR phone login** (`django_users.phone_login`, `views_phone_login`).
  - Replaces `QRLogin` on `qr_login/` (same URL name, `qr-login`) and adds
    `phone/`.
  - Single use, with a two-minute window.
  - The code sits after `#`, so it never reaches server logs.
  - The phone confirms before the code is spent.
  - A password change cancels outstanding codes.
  - Looks users up by primary key, so it works with every provider.
  - `lwt/` (`login_with_token`) is unchanged.
- **Bot registrations dropped.** `looks_like_bot_name()` spots UUID, hex,
  random-case and consonant-run names. `RegisterView` silently drops those
  registrations.
- **New command `drop_bot_users`:** finds and deletes existing bot accounts.
  Dry-run unless `--delete` is passed.
- **`drop_expired` now runnable.** It was in `management/command/`, a folder
  Django never looks in. It is now in `management/commands/` and is dry-run
  unless `--delete` is passed.
- **Both commands load rows normally**, with no `.iterator()` (server-side
  cursors fail behind a transaction-mode pgbouncer) and no `.only()` (host user
  models that track field changes reload each deferred field in its own query).

**Affects:** all hosts.

**Host action:**
- **Shared cache.** Single-use phone login needs a cache shared by every
  worker (Redis or Memcached). With Django's default per-process cache, a code
  can be used once per process.
- **Phone login templates.** Hosts on `django_users/users_narrow_base.html`
  get them working as shipped. Others set `template_name` on both views.
- **Phone login settings (optional):**
  - `DJANGO_USERS_PHONE_LOGIN_MAX_AGE` (default 120 seconds);
  - `DJANGO_USERS_PHONE_LOGIN_DEFAULT_NEXT` (default `/`);
  - `DJANGO_USERS_PHONE_LOGIN_SESSION_KEYS` (default none).
- **Skorie hosts' "Login on Mobile" changes:** the phone now shows a
  "Log in as …?" page before logging in.

**Deliberately not taken from `main`:**
- `improving user search` (d9efc2e). It made `MemberViewSet` a writable
  `ModelViewSet` over every user, with no `icansee()` scoping. The read-only,
  scoped version here stays.
- Post-office compatibility changes (dd7bfe3, 18729e8, 8550225, df5c3b9). These
  are workarounds for an old post-office version, and they read
  `CommsChannel.value`, which this line has removed.
- Zammad integration. Deferred (003).

Tests: `python -m tests.test_phone_login.runtests`,
`python -m tests.test_bot_names.runtests`.

## 3.0.0

`unified-auth`: `AUTH_PROVIDER` selects `django`, `keycloak` or `authentik`.
See `README.md` and `MIGRATING.md`.
