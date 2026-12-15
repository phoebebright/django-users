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
from django.test import Client, TestCase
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


class AdminRoutesClosedTests(TestCase):
    """contact_list/, contact_viz/ and dedupe_role/<ref>/ had no check at all.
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
