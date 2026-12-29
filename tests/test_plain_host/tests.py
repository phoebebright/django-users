"""The package on a plain-Django host shaped like BuiltAir (decision 003).

Each test is a fault found moving BuiltAir onto 3.1.1 (BuiltAir HD-0154).
Every one stopped a non-skorie host working, and none showed on a skorie host:
- A. saving a user recursed forever on a field-tracking user model (.only());
- B. issuing or verifying a code raised LookupError, because `django_users`
  is not an installed app;
- C. the profile page redirected through skorie's users:tell_us_about;
- D. forgot-password read an undeclared setting;
- E. verification read user.idp_id, which the Basic user base lacked.
"""
from django.contrib.auth import get_user_model
from django.core import mail
from django.test import Client, TestCase, override_settings
from django.urls import reverse

from users.models import CommsChannel, UserContact, VerificationCode

User = get_user_model()


class PlainHostTests(TestCase):
    PASSWORD = "testpass123"

    def make_user(self, email="plain@test.com"):
        return User.objects.create_user(email=email, password=self.PASSWORD)

    def test_A_users_can_be_created_and_resaved(self):
        user = self.make_user()
        user.email = "changed@test.com"
        user.save()   # the path that loads the previous row
        user.refresh_from_db()
        self.assertEqual(user.email, "changed@test.com")

    def test_A_changing_email_clears_its_verification(self):
        from django.utils import timezone
        user = self.make_user()
        User.objects.filter(pk=user.pk).update(email_verified_at=timezone.now())
        user.refresh_from_db()
        user.email = "new@test.com"
        user.save()
        user.refresh_from_db()
        self.assertIsNone(user.email_verified_at)

    def test_B_E_code_is_issued_and_verified(self):
        user = self.make_user()
        channel = CommsChannel.objects.get(user=user, channel_type="email")  # made on create
        row, info = VerificationCode.create_for_code(user, channel)
        self.assertTrue(row.code_hash)
        self.assertTrue(VerificationCode.verify_code(user=user, channel=channel, code=info["code"]))

    def test_E_idp_id_is_none_on_plain_django(self):
        self.assertIsNone(self.make_user().idp_id)

    def test_E_channel_verify(self):
        user = self.make_user()
        channel = CommsChannel.objects.get(user=user, channel_type="email")  # made on create
        channel.verify()
        user.refresh_from_db()
        self.assertIsNotNone(user.email_verified_at)

    def test_C_profile_page_without_a_confirm_page(self):
        self.make_user()
        client = Client()
        client.login(email="plain@test.com", password=self.PASSWORD)
        self.assertEqual(client.get(reverse("users:user-profile")).status_code, 200)

    def test_C_profile_page_sends_anonymous_to_login(self):
        response = Client().get(reverse("users:user-profile"))
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response["Location"].startswith("/users/login/"))

    def test_D_forgot_password_without_the_magic_link_setting(self):
        self.assertEqual(Client().get(reverse("users:forgot_password")).status_code, 200)


class LoginNormalisationTests(TestCase):
    """3.1.3: login looked up the account with a DNS deliverability check, and an
    address that failed it made login a 500. BuiltAir's own password-reset tests
    use pwtest.com, which accepts no mail, and caught it."""
    PASSWORD = "testpass123"

    def setUp(self):
        User.objects.create_user(email="someone@pwtest.com", password=self.PASSWORD)

    def test_login_does_not_ask_dns(self):
        from unittest import mock
        import django_users.utils as utils
        with mock.patch.object(utils, "validate_email", wraps=utils.validate_email) as spy:
            response = Client().post(reverse("users:login"), {
                "email": "someone@pwtest.com", "password": self.PASSWORD})
        self.assertEqual(response.status_code, 302)
        self.assertFalse(spy.call_args.kwargs["check_deliverability"])

    def test_an_unusable_address_is_a_failed_login_not_a_500(self):
        response = Client().post(reverse("users:login"), {"email": "not an email", "password": "x"})
        self.assertEqual(response.status_code, 200)
        response = Client().post(reverse("users:login"), {"password": "x"})
        self.assertEqual(response.status_code, 200)

    def test_new_addresses_are_still_checked(self):
        from unittest import mock
        import django_users.utils as utils
        with mock.patch.object(utils, "validate_email") as fake:
            fake.return_value.normalized = "new@pwtest.com"
            utils.normalise_email("new@pwtest.com")
        self.assertTrue(fake.call_args.kwargs["check_deliverability"])

    def test_forgot_password_bad_address_is_a_field_error_not_a_500(self):
        """3.2.9: ForgotPassword.get_form_kwargs normalised the address only to
        pre-fill the form and didn't catch the error, so a badly formed one (a
        reserved .invalid domain fails even without DNS) was a 500. Found by
        skorie1's e2e JavaScript-error check (1.4.16)."""
        response = Client().post(reverse("users:forgot_password"), {"email": "ghost@e2etest.invalid"})
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.context["form"].errors)


class ForgotPasswordTests(TestCase):
    """3.1.4: ForgotPassword kept "verified" as a bare True in the session.
    Starting again with another email didn't clear it, and problem_register
    reset the step and email but not the flag. So: verify your own address,
    open problem_register, enter anyone's email, and step 3 skipped the code -
    step 4 set their password. Found in skorie1's bug hunt (C5)."""
    NEW_PASSWORD = "Correct-horse-42"

    def setUp(self):
        from unittest import mock
        self.attacker = User.objects.create_user(email="attacker@test.com", password="attacker-old-pw")
        self.victim = User.objects.create_user(email="victim@test.com", password="victim-old-pw")

        # keep each code that is "sent", instead of sending it
        self.codes = {}
        create_for_code = VerificationCode.create_for_code

        def keep_code(**kwargs):
            row, info = create_for_code(**kwargs)
            self.codes[kwargs["user"].pk] = info["code"]
            return row, info

        for patcher in (mock.patch.object(VerificationCode, "create_for_code", side_effect=keep_code),
                        mock.patch.object(VerificationCode, "send_verification", return_value=True)):
            patcher.start()
            self.addCleanup(patcher.stop)

        self.url = reverse("users:forgot_password")
        self.client.get(self.url)

    def post(self, **data):
        # each step's form also wants the earlier steps' fields, as the page re-posts them
        self.fields.update(data)
        return self.client.post(self.url, self.fields)

    def verify(self, user, code=None):
        channel = CommsChannel.objects.get(user=user, channel_type="email")  # made on create
        self.fields = {}
        self.post(email=user.email)
        self.post(channel=str(channel.pk))
        self.post(verification_code=code or self.codes[user.pk])

    def set_password(self):
        return self.post(new_password=self.NEW_PASSWORD, confirm_password=self.NEW_PASSWORD)

    def assert_password_unchanged(self, user, old):
        user.refresh_from_db()
        self.assertTrue(user.check_password(old))
        self.assertFalse(user.check_password(self.NEW_PASSWORD))

    def test_user_can_reset_their_own_password(self):
        self.verify(self.attacker)
        self.set_password()

        self.attacker.refresh_from_db()
        self.assertTrue(self.attacker.check_password(self.NEW_PASSWORD))

    def test_verifying_your_own_email_does_not_reset_someone_elses(self):
        self.verify(self.attacker)

        self.client.get(reverse("users:problem_register"))
        self.verify(self.victim, code="000000")
        self.set_password()

        self.assert_password_unchanged(self.victim, "victim-old-pw")

    def test_wrong_code_does_not_reset_password(self):
        self.verify(self.victim, code="000000")
        self.set_password()

        self.assert_password_unchanged(self.victim, "victim-old-pw")


class LoginUrlIsAPathTests(TestCase):
    """3.1.4: five places did reverse(settings.LOGIN_URL), which only takes a
    url name. A host may set LOGIN_URL to a path, as this one does, and each
    of them was a 500 there. Forgot Password's is covered above."""
    LOGIN = "/users/login/"

    def setUp(self):
        self.user = User.objects.create_user(email="plain@test.com", password="testpass123")

    def request(self, method="get", path="/", **data):
        from django.contrib.messages.storage.fallback import FallbackStorage
        from django.contrib.sessions.middleware import SessionMiddleware
        from django.test import RequestFactory
        request = getattr(RequestFactory(), method)(path, data)
        SessionMiddleware(lambda r: None).process_request(request)
        request._messages = FallbackStorage(request)
        return request

    def test_login_redirect(self):
        from django_users.views import login_redirect
        response = login_redirect(self.request(next="/somewhere/"))
        self.assertEqual(response["Location"], f"{self.LOGIN}?next=%2Fsomewhere%2F")

    def test_register_with_an_existing_account_goes_to_login(self):
        from types import SimpleNamespace
        from unittest import mock
        from django_users.views import RegisterView
        view = RegisterView()
        view.setup(self.request("post"))
        form = SimpleNamespace(cleaned_data={
            "preferred_channel": "email", "email": self.user.email, "mobile": "",
            "password": "whatever", "first_name": "Plain", "last_name": "Host"})
        with mock.patch("django_users.views.normalise_email", side_effect=lambda e, **kw: e):
            response = view.form_valid(form)
        self.assertEqual(response["Location"], f"{self.LOGIN}?email=plain%40test.com")

    def test_reset_session_goes_to_login(self):
        self.client.force_login(self.user)
        response = self.client.post(reverse("users:reset-session"), {"next": "/back/"})
        self.assertEqual(response["Location"], f"{self.LOGIN}?next=/back/")

    def test_send_otp_links_to_login(self):
        from unittest import mock
        from django.conf import settings
        from django_users.utils import send_otp
        channel = CommsChannel.objects.get(user=self.user, channel_type="email")  # made on create
        with mock.patch("django_users.utils.get_mail_class") as mail_class:
            send_otp(channel, "123456")
        context = mail_class.return_value.send.call_args.kwargs["context"]
        self.assertEqual(context["login_url"], f"{settings.SITE_URL}{self.LOGIN}?email=plain%40test.com")


class UserContactAddTests(TestCase):
    """3.2.3: UserContact.add() saved the contact twice, the first time with no
    site. That save logged "No site set when adding to UserContact - possible
    attack" on every contact (whinn.ie, the subscribe form, 15Oct26) and left a
    duplicate row."""

    def test_add_saves_one_contact_with_the_site_and_no_warning(self):
        user = User.objects.create_user(email="system@test.com", password="x")
        with self.assertNoLogs("django", level="WARNING"):
            UserContact.add(user=user, method="Subscribe & Interest Form",
                            data={"email": "someone@test.com"}, send_mail=False)
        contact = UserContact.objects.get(user=user)
        self.assertEqual(contact.site, "http://testserver")


@override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
                   SUPPORT_EMAIL="support@test.com", CONTACT_FORM_NOTIFICATION_TO=["support@test.com"])
class ContactFormTests(TestCase):
    """3.2.11: sending the contact form was a 500 on a plain host (BuiltAir,
    10Dec26), for two reasons: UserContact.add() built the admin link from
    `authentik_id`, which a user on CustomUserBaseBasic hasn't got; and the
    default EMAIL_WRAPPER was django.core.mail, which has no send(). Support
    was also emailed twice, once by add() and once by the view."""

    def setUp(self):
        self.user = User.objects.create_user(email="plain@test.com", password="x")

    def send(self, email="plain@test.com"):
        return self.client.post(reverse("contact"), {"email": email, "message": "Help", "passed": "no"})

    def test_signed_in_it_is_saved_and_support_gets_one_email(self):
        self.client.force_login(self.user)
        response = self.send()
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response["Location"], reverse("contact-thanks"))
        self.assertEqual(UserContact.objects.filter(user=self.user).count(), 1)
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(mail.outbox[0].to, ["support@test.com"])

    def test_without_a_notification_address_add_sends_it_with_the_admin_link(self):
        self.client.force_login(self.user)
        with override_settings(CONTACT_FORM_NOTIFICATION_TO=None):
            self.send()
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn(reverse("users:admin_user", kwargs={"pk": self.user.pk}), mail.outbox[0].body)

    def test_the_default_wrapper_refuses_a_template_by_name(self):
        from django.core.exceptions import ImproperlyConfigured
        from django_users.utils import DjangoMail
        with self.assertRaisesMessage(ImproperlyConfigured, "EMAIL_WRAPPER"):
            DjangoMail.send("a@test.com", "b@test.com", template="send_otp", context={})


class ChangePasswordSignedOutTests(TestCase):
    """3.2.4: ChangePasswordView called check_password on whatever
    get_current_user() returned, so posting the form from a session that had
    ended was a 500 ('NoneType' object has no attribute 'check_password').
    Any new password ends the sessions signed in with the old one, e.g. an
    admin issuing a fresh OTP while the user is on the form (skorie4, 20Oct26).
    ChangePasswordNowView only checked for a signed-in user on GET."""
    PASSWORD = "testpass123"
    NEW_PASSWORD = "Correct-horse-42"

    def setUp(self):
        self.user = User.objects.create_user(email="plain@test.com", password=self.PASSWORD)
        self.client.force_login(self.user)

    def end_session(self):
        self.user.set_password("set-by-an-admin")
        self.user.save()

    def change(self, url_name):
        return self.client.post(reverse(url_name), {
            "current_password": self.PASSWORD,
            "new_password": self.NEW_PASSWORD,
            "confirm_password": self.NEW_PASSWORD,
        })

    def test_signed_in_user_changes_password(self):
        response = self.change("users:change_password")
        self.assertEqual(response["Location"], reverse("users:user-profile"))
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password(self.NEW_PASSWORD))

    def test_change_password_sends_a_signed_out_user_to_login(self):
        self.end_session()
        response = self.change("users:change_password")
        self.assertEqual(response["Location"], "/users/login/?next=/users/change_password/")

    def test_change_password_page_sends_a_signed_out_user_to_login(self):
        self.end_session()
        response = self.client.get(reverse("users:change_password"))
        self.assertEqual(response["Location"], "/users/login/?next=/users/change_password/")

    def test_change_password_now_sends_a_signed_out_user_to_forgot_password(self):
        self.end_session()
        response = self.change("users:change_password_now")
        self.assertEqual(response["Location"], reverse("users:forgot_password"))


class ChangePasswordNowTests(TestCase):
    """3.2.5: ChangePasswordNowView sets a password without the current one and
    let any signed-in session use it, so someone at an unattended session could
    take the account. It is now only for the session that has just signed in
    with a temporary password (activation_code), and only once."""
    PASSWORD = "testpass123"
    NEW_PASSWORD = "Correct-horse-42"
    NEW_FIELDS = {"new_password": NEW_PASSWORD, "confirm_password": NEW_PASSWORD}

    def setUp(self):
        self.user = User.objects.create_user(email="now@test.com", password=self.PASSWORD)

    def password_changed(self):
        self.user.refresh_from_db()
        return self.user.check_password(self.NEW_PASSWORD)

    def test_signed_in_session_cannot_skip_the_current_password(self):
        self.client.force_login(self.user)
        url = reverse("users:change_password_now")
        for response in (self.client.get(url), self.client.post(url, self.NEW_FIELDS)):
            self.assertEqual(response["Location"], reverse("users:change_password"))
        self.assertFalse(self.password_changed())

    def test_temporary_password_sign_in_can_set_a_new_password_once(self):
        self.user.activation_code = "123456"
        self.user.save(update_fields=["activation_code"])

        response = self.client.post(reverse("users:login"), {"email": self.user.email, "password": "123456"})
        url = reverse("users:change_password_now")
        self.assertEqual(response["Location"], url)

        self.assertEqual(self.client.get(url).status_code, 200)
        self.client.post(url, self.NEW_FIELDS)
        self.assertTrue(self.password_changed())

        # used up: setting it again needs the current password
        self.assertEqual(self.client.get(url)["Location"], reverse("users:change_password"))


class FakeIdP:
    """An IdP that records what is asked of it. `known` is the emails it already holds."""

    def __init__(self, known=()):
        from types import SimpleNamespace
        self.known = set(known)
        self.calls = []
        self._user = lambda email: SimpleNamespace(id="11111111-1111-1111-1111-111111111111", uuid=None, email=email)

    def find_by_email(self, email):
        self.calls.append(("find_by_email", email))
        return self._user(email) if email in self.known else None

    def create_user(self, *, email, first_name="", last_name="", attributes=None):
        self.calls.append(("create_user", email))
        self.known.add(email)
        return self._user(email)

    def set_password(self, idp_id, password):
        self.calls.append(("set_password", password))

    def mark_email_verified(self, idp_id):
        self.calls.append(("mark_email_verified", idp_id))

    def touched(self, name):
        return [c for c in self.calls if c[0] == name]


class CreateUserApiTests(TestCase):
    """3.2.10: api CreateUser took any signed-in caller, and for an email the IdP
    already held (Keycloak's 409, returned as that user) it set the caller's
    password on that person and marked them verified: anyone signed in could
    take over any account on the realm."""

    def call(self, user, data, idp):
        from unittest import mock
        from rest_framework.test import APIRequestFactory, force_authenticate
        from django_users.api import CreateUser
        request = APIRequestFactory().post("/api/create_user/", data, format="json")
        force_authenticate(request, user=user)
        with mock.patch("django_users.api.get_idp", return_value=idp), \
                mock.patch("django_users.api.get_auth_provider", return_value="keycloak"):
            try:
                return CreateUser.as_view()(request)
            except Exception:
                # this plain host's user has no keycloak_id to link: what matters
                # here is what was asked of the IdP before that point
                return None

    def test_an_ordinary_signed_in_user_is_refused(self):
        me = User.objects.create_user(email="me@test.com", password="x")
        idp = FakeIdP(known={"victim@test.com"})
        response = self.call(me, {"email": "victim@test.com", "password": "mine"}, idp)
        self.assertEqual(response.status_code, 403)
        self.assertEqual(idp.calls, [])

    def test_a_person_already_in_the_idp_keeps_their_password(self):
        admin = User.objects.create_superuser(email="admin@test.com", password="x")
        idp = FakeIdP(known={"victim@test.com"})
        self.call(admin, {"email": "victim@test.com", "password": "mine"}, idp)
        self.assertEqual(idp.touched("create_user"), [("create_user", "victim@test.com")])
        self.assertEqual(idp.touched("set_password"), [])
        self.assertEqual(idp.touched("mark_email_verified"), [])

    def test_a_new_person_gets_the_password_and_is_verified(self):
        admin = User.objects.create_superuser(email="admin@test.com", password="x")
        idp = FakeIdP()
        self.call(admin, {"email": "new@test.com", "password": "theirs"}, idp)
        self.assertEqual(idp.touched("set_password"), [("set_password", "theirs")])
        self.assertEqual(len(idp.touched("mark_email_verified")), 1)


class RegisterAgainTests(TestCase):
    """3.2.10: registering again with the email of an account that never finished
    verifying set the IdP password to the one given. Register is open to anyone,
    so anyone could set the password of an unverified account."""

    def test_registering_again_does_not_set_the_password(self):
        from types import SimpleNamespace
        from unittest import mock
        from django_users.views import RegisterView
        user = User.objects.create_user(email="unverified@test.com", password="first")
        User.objects.filter(pk=user.pk).update(is_active=False)
        idp = FakeIdP(known={"unverified@test.com"})
        view = RegisterView()
        view.setup(LoginUrlIsAPathTests.request(self, "post", "/users/register/"))
        form = SimpleNamespace(cleaned_data={
            "preferred_channel": "email", "email": user.email, "mobile": "",
            "password": "attackers", "first_name": "Some", "last_name": "One"})
        with mock.patch("django_users.views.normalise_email", side_effect=lambda e, **kw: e), \
                mock.patch("django_users.views.get_idp", return_value=idp), \
                mock.patch.object(User, "idp_id", new_callable=mock.PropertyMock,
                                  return_value="11111111-1111-1111-1111-111111111111"), \
                mock.patch.object(RegisterView, "get_success_url", return_value="/verify/"):
            view.form_valid(form)
        self.assertEqual(idp.touched("set_password"), [])


class AdminRoutesClosedTests(TestCase):
    """3.2.12: contact_list/, contact_viz/ and dedupe_role/<ref>/ had no check at all.
    contact_list and contact_viz showed every contact, with emails, to anyone signed
    out; dedupe_role merged a person's roles and deleted the rest on a plain GET.
    Found in skorie1's url review, 15 Dec 2026 (skorie1 #152)."""

    URLS = ["/users/contact_list/", "/users/contact_viz/", "/users/dedupe_role/R1234/"]

    def setUp(self):
        self.someone = User.objects.create_user(email="someone@test.com", password="x")
        self.admin = User.objects.create_user(email="admin@test.com", password="x")
        User.objects.filter(pk=self.admin.pk).update(is_superuser=True)

    def test_signed_out_is_sent_to_sign_in(self):
        for url in self.URLS:
            response = self.client.get(url)
            self.assertEqual(response.status_code, 302, url)

    def test_an_ordinary_account_is_refused(self):
        self.client.force_login(self.someone)
        for url in self.URLS:
            self.assertEqual(self.client.get(url).status_code, 302, url)

    def test_an_administrator_reaches_the_contact_pages(self):
        from unittest import mock
        from django.http import HttpResponse
        from django_users import views
        self.client.force_login(User.objects.get(pk=self.admin.pk))
        for url, cls in (("/users/contact_list/", views.SubscriptionDataFrameView),
                         ("/users/contact_viz/", views.UserContactAnalyticsView)):
            with mock.patch.object(cls, "get", return_value=HttpResponse("ok")) as get:
                response = self.client.get(url)
            self.assertEqual(response.status_code, 200, url)
            self.assertTrue(get.called, url)


class EmailExistsOr404Tests(TestCase):
    """3.2.13: email_exists_or_404 answers 200 for an account, 404 for a valid
    email with no account (a + address included), 400 for a bad one. A failed
    lookup named a status DRF hasn't got (HTTP_503_SERVER_ERROR), so it was a
    500 instead of a 503. (The page's "Invalid email" for every 404 was in
    users.js: back-ported from 1.4.12.)"""

    def setUp(self):
        from django.core.cache import cache
        cache.clear()   # CheckEmailThrottle allows 3 a minute from one address

    def ask(self, email):
        from rest_framework.test import APIRequestFactory
        from django_users.api import email_exists_or_404
        request = APIRequestFactory().post("/api/email_exists_or_404/", {"email": email})
        return email_exists_or_404(request)

    def test_an_account_is_found(self):
        User.objects.create_user(email="joe+horses@test.com", password="x")
        self.assertEqual(self.ask("joe+horses@test.com").status_code, 200)

    def test_no_account_is_404_with_or_without_a_plus(self):
        self.assertEqual(self.ask("nobody@test.com").status_code, 404)
        self.assertEqual(self.ask("nobody+test1@test.com").status_code, 404)

    def test_a_failed_lookup_is_503(self):
        from unittest import mock
        with mock.patch.object(User.objects, "get", side_effect=RuntimeError("db down")):
            self.assertEqual(self.ask("joe@test.com").status_code, 503)


@override_settings(VERIFICATION_AUTO_LOGIN=True)
class VerifyCodeSignsInTests(TestCase):
    """3.2.14: a correct code verified the email and then said "Please sign in";
    only the magic link signed the person in (VERIFICATION_AUTO_LOGIN). Now a
    correct code does too, but only in the browser that started creating the
    account or the "Problem signing in?" page for that person (the pending user
    in the session): a code alone never signs anyone in."""

    def setUp(self):
        from unittest import mock
        self.user = User.objects.create_user(email="new@test.com", password="chosen-pw-42")
        self.user.is_active = False      # as RegisterView makes it
        self.user.save()
        self.channel = CommsChannel.objects.get(user=self.user, channel_type="email")
        self.codes = []
        create_for_code = VerificationCode.create_for_code

        def keep_code(**kwargs):
            row, info = create_for_code(**kwargs)
            self.codes.append(info["code"])
            return row, info

        for patcher in (mock.patch.object(VerificationCode, "create_for_code", side_effect=keep_code),
                        mock.patch.object(VerificationCode, "send_verification", return_value=True)):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.url = reverse("users:verify_channel", kwargs={"channel_id": self.channel.pk})

    def pending(self, mode="REGISTER"):
        session = self.client.session
        session["user_id"] = self.user.pk
        session["user_login_mode"] = mode
        session.save()

    def enter(self, code=None, **extra):
        self.client.get(self.url)
        return self.client.post(self.url, {"code": code or self.codes[-1], **extra})

    def signed_in(self):
        return self.client.session.get("_auth_user_id") == str(self.user.pk)

    def test_the_browser_that_created_the_account_is_signed_in(self):
        self.pending()
        response = self.enter()
        self.assertTrue(self.signed_in())
        self.assertEqual(self.client.session["_auth_user_backend"],
                         "django.contrib.auth.backends.ModelBackend")
        self.assertRedirects(response, "/", fetch_redirect_response=False)
        self.user.refresh_from_db()
        self.assertTrue(self.user.is_active)

    def test_problem_signing_in_is_signed_in_too(self):
        self.pending("PROBLEM")
        self.enter()
        self.assertTrue(self.signed_in())

    def test_next_is_followed(self):
        self.pending()
        response = self.enter(next="/horses/")
        self.assertRedirects(response, "/horses/", fetch_redirect_response=False)

    def test_next_off_site_is_ignored(self):
        self.pending()
        response = self.enter(next="https://evil.example.com/")
        self.assertRedirects(response, "/", fetch_redirect_response=False)

    def test_without_the_pending_user_the_code_only_verifies(self):
        response = self.enter()
        self.assertFalse(self.signed_in())
        self.assertRedirects(response, reverse("users:login"), fetch_redirect_response=False)
        self.channel.refresh_from_db()
        self.assertIsNotNone(self.channel.verified_at)

    def test_a_wrong_code_signs_no_one_in(self):
        self.pending()
        self.client.get(self.url)
        wrong = "000000" if self.codes[-1] != "000000" else "111111"
        self.client.post(self.url, {"code": wrong})
        self.assertFalse(self.signed_in())

    @override_settings(VERIFICATION_AUTO_LOGIN=False)
    def test_setting_off_keeps_please_sign_in(self):
        self.pending()
        response = self.enter()
        self.assertFalse(self.signed_in())
        self.assertRedirects(response, reverse("users:login"), fetch_redirect_response=False)


class VerifyCodeGuessingTests(TestCase):
    """3.2.15: every visit to the verify page issues a fresh code, each good for
    5 tries, so the guesses had no limit. With 3.2.14 signing people in after a
    correct code, a guessed code could take over an account whose email wasn't
    verified (anyone can make it the session's pending user). Now wrong guesses
    are capped per channel and purpose across all its codes
    (VERIFICATION_MAX_ATTEMPTS_PER_DAY, default 20), and only an account the
    code makes active (just created) is signed in."""

    def setUp(self):
        self.user = User.objects.create_user(email="target@test.com", password="pw-42-target")
        self.channel = CommsChannel.objects.get(user=self.user, channel_type="email")

    def wrong(self, code):
        return "000000" if code != "000000" else "111111"

    def test_twenty_wrong_guesses_across_fresh_codes_lock_the_channel(self):
        for _ in range(4):                       # 4 codes x 5 tries = 20 wrong guesses
            _, info = VerificationCode.create_for_code(user=self.user, channel=self.channel)
            for _ in range(5):
                VerificationCode.verify_code(user=self.user, channel=self.channel, code=self.wrong(info["code"]))
        _, info = VerificationCode.create_for_code(user=self.user, channel=self.channel)
        self.assertFalse(VerificationCode.verify_code(user=self.user, channel=self.channel, code=info["code"]))
        self.channel.refresh_from_db()
        self.assertIsNone(self.channel.verified_at)

    def test_a_few_wrong_guesses_still_allow_the_right_code(self):
        _, info = VerificationCode.create_for_code(user=self.user, channel=self.channel)
        for _ in range(3):
            VerificationCode.verify_code(user=self.user, channel=self.channel, code=self.wrong(info["code"]))
        self.assertTrue(VerificationCode.verify_code(user=self.user, channel=self.channel, code=info["code"]))

    def test_the_cap_covers_forgot_password_codes_too(self):
        for _ in range(4):
            _, info = VerificationCode.create_for_code(user=self.user, channel=self.channel, purpose="forgot_password")
            for _ in range(5):
                VerificationCode.verify_code(user=self.user, channel=self.channel,
                                             code=self.wrong(info["code"]), purpose="forgot_password")
        _, info = VerificationCode.create_for_code(user=self.user, channel=self.channel, purpose="forgot_password")
        self.assertFalse(VerificationCode.verify_code(user=self.user, channel=self.channel,
                                                      code=info["code"], purpose="forgot_password"))

    @override_settings(VERIFICATION_AUTO_LOGIN=True)
    def test_a_code_for_an_active_account_verifies_but_signs_no_one_in(self):
        from unittest import mock
        codes = []
        create_for_code = VerificationCode.create_for_code

        def keep_code(**kwargs):
            row, info = create_for_code(**kwargs)
            codes.append(info["code"])
            return row, info

        session = self.client.session
        session["user_id"] = self.user.pk          # what problem_register's API sets for any email
        session["user_login_mode"] = "PROBLEM"
        session.save()
        url = reverse("users:verify_channel", kwargs={"channel_id": self.channel.pk})
        with mock.patch.object(VerificationCode, "create_for_code", side_effect=keep_code), \
                mock.patch.object(VerificationCode, "send_verification", return_value=True):
            self.client.get(url)
            response = self.client.post(url, {"code": codes[-1]})
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertRedirects(response, reverse("users:login"), fetch_redirect_response=False)
        self.channel.refresh_from_db()
        self.assertIsNotNone(self.channel.verified_at)
