import inspect
import json
import logging
import re
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.core import signing
from django.core.exceptions import ValidationError

from django.db.models import Q, F
from django.utils import timezone
from django.apps import apps
from django.template.loader import render_to_string
from django.conf import settings
from django.utils.http import urlencode, url_has_allowed_host_and_scheme
from twilio.rest import Client
from django.utils.translation import gettext_lazy as _
from django.urls import reverse_lazy, reverse
from django.utils.module_loading import import_string

from email_validator import validate_email, EmailNotValidError

logger = logging.getLogger('django')

# Matches UUID-like strings (e.g. "4245a264-f75d-49f4-9e68-79336fa5469") that bots
# submit as first/last names. Two or more hyphen-separated hex groups, hex-only.
_UUID_LIKE_RE = re.compile(r'^[0-9a-f]{4,}(?:-[0-9a-f]{2,}){2,}$', re.IGNORECASE)
# A single long hex blob with no hyphens (e.g. "4245a264f75d49f4").
_HEX_BLOB_RE = re.compile(r'^[0-9a-f]{16,}$', re.IGNORECASE)
# Splits a name into words on whitespace and the separators legitimately found in
# real names, so each word can be checked independently.
_NAME_SEP_RE = re.compile(r"[\s\-'./]+")
# Only plain a-z consonants count, so accented vowels (Köck, Súilleabháin) and
# other non-ASCII letters break a run rather than extend it.
_CONSONANTS = set('bcdfghjklmnpqrstvwxzBCDFGHJKLMNPQRSTVWXZ')
# Letter groups that sound as one consonant. Counting each as one letter keeps
# real names such as Goldthwaite (l-d-th-w) and Rothschild under the limit.
_CONSONANT_GROUP_RE = re.compile(r'sch|ch|sh|th|ph|gh|ck|wh', re.IGNORECASE)
# Real names reach 5 in a row (Armstrong, Lindstrom, Knightsbridge), so only
# 6 or more looks machine-generated.
_MAX_CONSONANT_RUN = 6


def _has_random_casing(word):
    """True for tokens with random internal capitalisation (e.g. "hREsCKna").

    Real names capitalise only the first letter of a word (optionally after a
    separator like "-" or "'", or one internal capital as in "McDonald"). Bot
    tokens scatter capitals through a mixed-case word, so two or more uppercase
    letters after the first position — alongside at least one lowercase letter —
    is the signal. All-caps words (e.g. "JOHN") have no lowercase and are ignored.
    """
    has_lower = any(c.islower() for c in word)
    internal_upper = sum(1 for i, c in enumerate(word) if i > 0 and c.isupper())
    return has_lower and internal_upper >= 2


def _has_long_consonant_run(word):
    """True if the word has a run of 6+ consecutive consonants (y treated as a
    vowel, sch/ch/sh/th/ph/gh/ck/wh counted as one). Catches random tokens that
    lack real-name structure; real names stop at 5 (Armstrong, Lindstrom)."""
    run = 0
    for c in _CONSONANT_GROUP_RE.sub('b', word):
        if c in _CONSONANTS:
            run += 1
            if run >= _MAX_CONSONANT_RUN:
                return True
        else:
            run = 0
    return False


def looks_like_bot_name(*names):
    """Return True if any supplied name looks machine-generated.

    Bots fill first_name/last_name with UUIDs, hex blobs, or random mixed-case /
    consonant-heavy tokens rather than real names. Used to silently drop those
    registrations and to find existing bot accounts for removal. Tuned for high
    precision (few false positives) since it gates a silent drop.
    """
    for name in names:
        if not name:
            continue
        candidate = name.strip()
        if not candidate:
            continue
        if _UUID_LIKE_RE.match(candidate) or _HEX_BLOB_RE.match(candidate):
            return True
        for word in _NAME_SEP_RE.split(candidate):
            if not word:
                continue
            if _has_random_casing(word) or _has_long_consonant_run(word):
                return True
    return False


def safe_return_url(request, candidate):
    """
    The page to return to after registering or verifying, if it is on this site, else "".
    Used for the next carried from the register page through the emailed verify link.
    """
    if candidate and url_has_allowed_host_and_scheme(
        candidate, allowed_hosts={request.get_host()}, require_https=request.is_secure(),
    ):
        return candidate
    return ""


def with_next(url, next_url):
    """url with next= added when there is a page to return to"""
    if not next_url:
        return url
    return f"{url}{'&' if '?' in url else '?'}{urlencode({'next': next_url})}"


def get_mail_class():
    """
    Load the configured mail class from settings.APP_MAIL_CLASS.
    Defaults to django.core.mail if not set.
    """
    dotted = getattr(settings, "EMAIL_WRAPPER", "django.core.mail")
    return import_string(dotted)


def send_otp(channel, code):
    context = {'verification_code': code,
                   'login_url': settings.SITE_URL + reverse(settings.LOGIN_URL) + '?' + urlencode({'email': channel.value})
               }
    template = 'send_otp'
    # we have not fully transitioned to using channels, so fallback to user.email
    if channel.value < ' ':
        to_email = channel.user.email
        logger.error(f"Channel id has no value {channel.id} ")
    else:
        to_email = channel.value

    mail = get_mail_class()
    mail.send(
        to_email,
        settings.DEFAULT_FROM_EMAIL,
        template=template,
        context=context,
        receiver=channel.user,
    )

    return True


def send_email_verification_code(verificationcode, context={}):
    template = 'email_verification_code'

    # we have not fully transitioned to using channels, so fallback to user.email
    if verificationcode.channel.value <= ' ':
        to_email = verificationcode.channel.user.email
        logger.error(f"Channel id has no value {verificationcode.channel.id} ")
    else:
        to_email = verificationcode.channel.value

    mail = get_mail_class()
    mail.send(
        to_email,
        settings.DEFAULT_FROM_EMAIL,
        template=template,
        context=context,
        receiver=verificationcode.user,
    )
    return True

def send_email_magic_link(verificationcode, context={}):
    template = 'email_verification_token'

    # we have not fully transitioned to using channels, so fallback to user.email
    if verificationcode.channel.value <= ' ':
        to_email = verificationcode.channel.user.email
        logger.error(f"Channel id has no value {verificationcode.channel.id} ")
    else:
        to_email = verificationcode.channel.value

    mail = get_mail_class()
    mail.send(
        to_email,
        settings.DEFAULT_FROM_EMAIL,
        template=template,
        context=context,
        receiver=verificationcode.user,
    )
    return True

def send_forgot_password(verificationcode, context={}):
    template = 'forgot_password_code'

    # we have not fully transitioned to using channels, so fallback to user.email
    if verificationcode.channel.value <= ' ':
        to_email = verificationcode.channel.user.email
        logger.error(f"Channel id has no value {verificationcode.channel.id} ")
    else:
        to_email = verificationcode.channel.value

    mail = get_mail_class()
    mail.send(
        to_email,
        settings.DEFAULT_FROM_EMAIL,
        template=template,
        context=context,
        receiver=verificationcode.user,
    )
    return True

def send_email_magic_login_link(verificationcode, context={}):
    '''this will auto login and not ask for password reset'''
    template = 'email_login_token'

    # we have not fully transitioned to using channels, so fallback to user.email
    if verificationcode.channel.value <= ' ':
        to_email = verificationcode.channel.user.email
        logger.error(f"Channel id has no value {verificationcode.channel.id} ")
    else:
        to_email = verificationcode.channel.value

    context['password_reset_link'] = settings.SITE_URL + reverse_lazy('users:change_password') + '?email=' + urlencode({'email': verificationcode.channel.value})

    mail = get_mail_class()
    mail.send(
        to_email,
        settings.DEFAULT_FROM_EMAIL,
        template=template,
        context=context,
        receiver=verificationcode.user,
    )
    return True


def send_sms_verification_code(phone_number, code):
    client = Client(settings.TWILIO_ACCOUNT_ID, settings.TWILIO_AUTH_TOKEN)
    message = _('Your verification code is: {code}').format(code=code)
    client.messages.create(
        body=message,
        from_=settings.TWILIO_PHONE_NUMBER,
        to=str(phone_number)
    )
    return True


def send_whatsapp_verification_code(phone_number, code):
    client = Client(settings.TWILIO_ACCOUNT_ID, settings.TWILIO_AUTH_TOKEN)
    message = _('Your verification code is: {code}').format(code=code)
    client.messages.create(
        body=message,
        from_='whatsapp:' + settings.TWILIO_WHATSAPP_NUMBER,
        to='whatsapp:' + str(phone_number)
    )
    return True

# django 5
# def generate_login_token(user, next='/', key=None):
#     payload = {
#         'user_id': str(user.keycloak_id),
#         'ts': timezone.now().timestamp(),  # you can actually drop this if you like
#         'next': next,
#     }
#     return signing.dumps(
#         payload,
#         key=key,
#         signer=signing.TimestampSigner,
#     )

def generate_login_token(user, next='/', key=None):
    """
    Create a token to login to same app on another device
    or on a related system (shared key between apps).
    """
    if key is None:
        key = settings.SECRET_KEY

    payload = {
        'user_id': str(user.keycloak_id),
        'next': next,
    }

    raw = json.dumps(payload)  # bytes expected by TimestampSigner

    params = inspect.signature(signing.TimestampSigner).parameters
    if "secret" in params:
        signer = signing.TimestampSigner(secret=key)
    if "key" in params:
        signer = signing.TimestampSigner(key=key)

    return signer.sign(raw)

def get_eligible_users_for_communication(communication_type, event=None):
    """
    Get users eligible for a specific communication type
    This integrates with your existing CommsLog system
    """
    User = get_user_model()
    now = timezone.now()

    if communication_type in ['signup_welcome', 'general_news']:
        # General communications - users subscribed to news
        return User.objects.filter(

            Q(unsubscribe_news__isnull=True) | Q(subscribe_news__gt=F('unsubscribe_news')),
            subscribe_news__isnull=False,
        )

    elif communication_type in ['event_opening', 'entries_closing_soon', 'results_announced', 'event_news']:
        # Event-related communications
        eligible_users = User.objects.none()

        # Users subscribed to all news
        news_users = User.objects.filter(

            Q(unsubscribe_news__isnull=True) | Q(subscribe_news__gt=F('unsubscribe_news')),
            subscribe_news__isnull=False,
        )
        eligible_users = eligible_users.union(news_users)

        # Users subscribed to events
        event_users = User.objects.filter(

            Q(unsubscribe_events__isnull=True) | Q(subscribe_events__gt=F('unsubscribe_events')),
            subscribe_events__isnull=False,
        )
        eligible_users = eligible_users.union(event_users)

        # Users subscribed to their events only (if they've entered this event)
        if event:
            myevent_users = User.objects.filter(

                Q(unsubscribe_myevents__isnull=True) | Q(subscribe_myevents__gt=F('unsubscribe_myevents')),
                subscribe_myevents__isnull=False,
                # Add your event entry relationship here
                # entries__event=event  # Adjust based on your Entry model
            )
            eligible_users = eligible_users.union(myevent_users)

        return eligible_users

    elif communication_type in ['event_entry_confirmation', 'payment_confirmation']:
        # Personal event communications - only for users entered in the event
        if event:
            return User.objects.filter(
                Q(

                    Q(unsubscribe_news__isnull=True) | Q(subscribe_news__gt=F('unsubscribe_news')),
                    subscribe_news__isnull=False,
                ) |
                Q(

                    Q(unsubscribe_events__isnull=True) | Q(subscribe_events__gt=F('unsubscribe_events')),
                    subscribe_events__isnull=False,
                ) |
                Q(

                    Q(unsubscribe_myevents__isnull=True) | Q(subscribe_myevents__gt=F('unsubscribe_myevents')),
                    subscribe_myevents__isnull=False,
                ),
                # entries__event=event  # Adjust based on your Entry model
            )

    return User.objects.none()


def get_subscription_analytics():
    """
    Get subscription analytics for agency reporting
    """
    User = get_user_model()
    total_users = User.objects.count()

    # Current subscriptions
    news_subscribers = User.objects.filter(

        Q(unsubscribe_news__isnull=True) | Q(subscribe_news__gt=F('unsubscribe_news')),
        subscribe_news__isnull=False,
    ).count()

    event_subscribers = User.objects.filter(

        Q(unsubscribe_events__isnull=True) | Q(subscribe_events__gt=F('unsubscribe_events')),
        subscribe_events__isnull=False,
    ).count()

    myevent_subscribers = User.objects.filter(

        Q(unsubscribe_myevents__isnull=True) | Q(subscribe_myevents__gt=F('unsubscribe_myevents')),
        subscribe_myevents__isnull=False,
    ).count()

    # Recent activity (last 30 days)
    thirty_days_ago = timezone.now() - timedelta(days=30)
    recent_subscriptions = User.objects.filter(
        Q(subscribe_news__gte=thirty_days_ago) |
        Q(subscribe_events__gte=thirty_days_ago) |
        Q(subscribe_myevents__gte=thirty_days_ago)
    ).count()

    recent_unsubscriptions = User.objects.filter(
        Q(unsubscribe_news__gte=thirty_days_ago) |
        Q(unsubscribe_events__gte=thirty_days_ago) |
        Q(unsubscribe_myevents__gte=thirty_days_ago)
    ).count()

    return {
        'total_users': total_users,
        'news_subscribers': news_subscribers,
        'event_subscribers': event_subscribers,
        'myevent_subscribers': myevent_subscribers,
        'recent_subscriptions': recent_subscriptions,
        'recent_unsubscriptions': recent_unsubscriptions,
        'news_rate': round((news_subscribers / total_users) * 100, 2) if total_users > 0 else 0,
        'event_rate': round((event_subscribers / total_users) * 100, 2) if total_users > 0 else 0,
        'myevent_rate': round((myevent_subscribers / total_users) * 100, 2) if total_users > 0 else 0,
    }

ALLOWED_FAKE_DOMAINS = {"example.com", "test.com",}
def normalise_email(addr: str, check_deliverability: bool = True) -> str:
    """Validate and normalise an email address.

    ``check_deliverability`` asks DNS whether the domain accepts mail. Use it
    only when accepting a NEW address (registration, contact form). Looking up
    an EXISTING account (login, forgot password, email checks) must pass False:
    a DNS failure there made login a 500 for everyone on that domain (1.4.16,
    back-port of 3.1.3).
    """
    if not addr:
        raise ValidationError("Enter an email address.")
    domain = addr.split("@")[-1].lower()
    try:
        v = validate_email(addr,
                           allow_smtputf8=True,
                           check_deliverability=check_deliverability and domain not in ALLOWED_FAKE_DOMAINS
                           )
        # v.normalized in v2; v.email in v1 – support both:
        return getattr(v, "normalized", v.email).lower()
    except EmailNotValidError as e:
        raise ValidationError(str(e))
