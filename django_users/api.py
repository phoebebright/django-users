import logging
import random
import string
import uuid

from django.db.models import Q, prefetch_related_objects
from django.apps import apps
from django.conf import settings
from django.contrib.auth.decorators import user_passes_test
from django.contrib.auth import get_user_model
from django.contrib import messages
from django.core.exceptions import ValidationError
from django.core.validators import validate_email
from django.db import transaction, IntegrityError
from django.http import JsonResponse, HttpResponseRedirect, Http404
from django.shortcuts import get_object_or_404
from django.urls import reverse_lazy, reverse
from django.utils import timezone
from django.utils.translation import gettext_lazy as _
from rest_framework import status, viewsets, filters
from rest_framework.authentication import SessionAuthentication
from rest_framework.decorators import api_view, permission_classes, authentication_classes, action, throttle_classes
from rest_framework.exceptions import PermissionDenied
from rest_framework.fields import EmailField
from rest_framework.generics import RetrieveUpdateAPIView
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.serializers import Serializer
from rest_framework.status import HTTP_400_BAD_REQUEST, HTTP_200_OK, HTTP_201_CREATED, HTTP_208_ALREADY_REPORTED, HTTP_404_NOT_FOUND
from rest_framework.throttling import AnonRateThrottle, UserRateThrottle
from rest_framework.views import APIView
from rest_framework_api_key.permissions import HasAPIKey
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from rest_framework.permissions import AllowAny
from rest_framework_datatables.filters import DatatablesFilterBackend
from rest_framework_datatables.pagination import DatatablesPageNumberPagination

from .serializers import UserSerializer, RoleSerializer, PersonSerializer, SubscriptionStatusSerializer, \
    SubscriptionUpdateSerializer, SubscriptionPreferencesSerializer, SubscriptionHistorySerializer, \
    OrganisationSerializer, UserShortSerializer, EmailExistsSerializer, UserProfileSerializer
from .tools.auth import DeviceKeyAuthentication
from .tools.exceptions import ChangePasswordException
from .tools.permission_mixins import UserCanAdministerMixin, IsAdministrator
from .tools.permissions import IsAdministratorPermission

from .utils import send_otp, normalise_email

from .views import send_sms, set_current_user
from rest_framework.throttling import SimpleRateThrottle
from pycountry import countries


from .idp import (AuthentikIdP, AuthentikError, IdPError, authentik_enabled,
                  keycloak_enabled, get_auth_provider, get_idp)

logger = logging.getLogger('django')

User = get_user_model()


class CustomAnonRateThrottle(AnonRateThrottle):
    rate = '3/minute'


class CheckEmailThrottle(AnonRateThrottle):
    # wanted 3 per 5 mins but too hard
    rate = '3/minute'


class CustomOrdinaryUserRateThrottle(UserRateThrottle):
    rate = '10/minute'


class AdminUserRateThrottle(UserRateThrottle):
    rate = '20/minute'


def is_administrator(user):
    return user.is_administrator


def normalize_boolean(value):
    """
    Normalize different representations of a boolean value to a Python boolean.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.lower() in ('true', '1', 'yes', 't', 'y')
    return bool(value)


class CommsChannelRateThrottle(SimpleRateThrottle):
    scope = 'comms_channel'
    THROTTLE_RATES = {
        'comms_channel': '5/hour',  # Default rate: 5 requests per hour
    }

    def get_cache_key(self, request, view):
        # Use user ID for authenticated requests, or IP address for anonymous
        if request.user.is_authenticated:
            return f"throttle_{self.scope}_{request.user.id}"
        return self.get_ident(request)

    def allow_request(self, request, view):
        # Check if the request is allowed by the throttle
        is_allowed = super().allow_request(request, view)

        if not is_allowed:
            # Log the throttle event
            user = request.user if request.user.is_authenticated else "Anonymous"
            ip_address = self.get_ident(request)
            path = request.path
            logger.warning(f"Throttle limit exceeded for {user} (IP: {ip_address}) on path: {path}")

            # Add a message to inform the user
            messages.add_message(request, messages.WARNING,
                                 "You have exceeded the request limit. Please try again in a minute.")

        return is_allowed


class UserViewset(viewsets.ModelViewSet):
    # use this one to retrieve a single user
    permission_classes = (IsAuthenticated, IsAdministratorPermission)
    queryset = User.objects.all().select_related('person','preferred_channel')
    serializer_class = UserSerializer
    http_method_names = ['get', ]
    filterset_fields = ('email', 'authentik_id')



    def get_object(self):
        lookup_value = self.kwargs.get(self.lookup_field)
        self.queryset = self.get_queryset()
        model = self.queryset.model

        # Try to determine if the lookup value is a UUID
        try:
            uuid_obj = uuid.UUID(str(lookup_value))
            # If no error, it's a UUID → use authentik_id
            return get_object_or_404(model, authentik_id=uuid_obj)
        except (ValueError, TypeError):
            # Not a UUID → treat it as an integer id
            return get_object_or_404(model, id=lookup_value)

    @action(methods=['get'], detail=True, permission_classes=[IsAdministrator])
    def activate(self, request, pk):
        '''set active = True'''
        user = self.get_object()

        if user.is_active:
            return Response("User is already activated", status=HTTP_208_ALREADY_REPORTED)

        user.is_active = True
        user.save()

        logger.info(f"Activating user {user} by {request.user}")

        return Response("OK")

    @action(methods=['get'], detail=True, permission_classes=[IsAdministrator])
    def activate_both(self, request, pk):
        '''set active = True in Django and mark email verified in the IdP'''
        user = self.get_object()

        if user.is_active:
            return Response("User is already activated", status=HTTP_208_ALREADY_REPORTED)

        user.is_active = True
        user.save()

        logger.info(f"Activating user {user} in django by {request.user}")

        idp = get_idp()
        if user.idp_id and idp:
            try:
                idp.mark_email_verified(user.idp_id)
                logger.info(f"Marked email verified in IdP for {user} by {request.user}")
            except IdPError as exc:
                logger.warning(f"Could not mark email verified in IdP for {user}: {exc}")

        return Response("OK")

    @action(methods=['get'], detail=True, permission_classes=[IsAdministrator])
    def deactivate(self, request, pk):
        '''set active = False'''

        user = self.get_object()

        if not user.is_active:
            return Response("User is already deactivated", status=HTTP_208_ALREADY_REPORTED)

        user.is_active = False
        user.save()

        logger.info(f"Deactivating user {user} by {request.user}")

        return Response("OK")

    @action(methods=['get'], detail=True, permission_classes=[IsAdministrator])
    def verify(self, request, pk):
        '''ensure the user has an Authentik record; create one if missing.'''
        user = self.get_object()

        if not user.idp_id:
            password = user.create_idp_user_from_user(requester=self.request.user)
            if password and get_idp():
                get_idp().mark_email_verified(user.idp_id)
                messages.info(self.request, f"Created IdP account — temporary password is {password}")
            else:
                messages.error(self.request, _('Failed to create user account in IdP.'))

        logger.info(f"Verify user {user} by {request.user}")

        return Response("OK")


# deprecated - call UserViewset directly
class UserViewsetBase(UserViewset):
    pass


class UserListViewset(viewsets.ReadOnlyModelViewSet):
    '''list of users'''
    permission_classes = (IsAuthenticated, IsAdministratorPermission)
    queryset = User.objects.all().exclude(is_active=False).select_related('person', )
    serializer_class = UserShortSerializer
    http_method_names = ['get', ]

    def get_queryset(self):
        queryset = self.queryset

        # if not settings.DEBUG:
        #     queryset = queryset.exclude(test=True)

        return queryset

# deprecated - use UserListViewset directly
class UserListViewsetBase(UserListViewset):
    pass

class UserDatatablesPagination(DatatablesPageNumberPagination):
    page_size = 100
    page_size_query_param = 'page_size'
    max_page_size = 1000

class PagedUserListViewset(viewsets.ReadOnlyModelViewSet):
    """DataTables-ready list of users"""
    permission_classes = (IsAuthenticated, IsAdministratorPermission)
    queryset = User.objects.filter(is_active=True).select_related('person')
    serializer_class = UserShortSerializer

    # DataTables magic:
    pagination_class = UserDatatablesPagination
    filter_backends = [DatatablesFilterBackend, filters.SearchFilter, filters.OrderingFilter]


    # What can be searched / ordered from the client:
    search_fields = ['username', 'email', 'first_name', 'last_name']
    ordering_fields = ['username', 'email', 'date_joined', 'last_login', 'id']
    ordering = ['-date_joined']  # default



class SendOTP2User(UserCanAdministerMixin, APIView):

    def post(self, request):
        CommsChannel = apps.get_model('users', 'CommsChannel')
        channel = CommsChannel.objects.get(pk=request.data['channel_id'])
        otp = request.data['new_password']

        send_otp(channel, otp)
        return Response(status=status.HTTP_200_OK)


class GenerateOTP(UserCanAdministerMixin, APIView):
    """Generate a 6-digit OTP for a user, set it as the IdP password, mark the
    user as must-change-password, and optionally send the code via the
    requested channel.

    POST payload (optional):
        - ``send`` — one of ``email``, ``sms``, ``whatsapp`` to also send the OTP

    Response: ``{"otp", "login_username", "channel": {"type", "address"} | null,
    "sent": <bool>}``
    """

    def post(self, request, pk):
        recipient = get_object_or_404(User, pk=pk)

        otp = ''.join(random.choices(string.digits, k=6))
        recipient.activation_code = otp

        idp = get_idp()
        if recipient.idp_id and idp:
            # External IdP owns the credential; set the password there and let
            # the IdP prompt for a change on next login. Keycloak refuses
            # direct-grant logins on must-change credentials, so there the OTP
            # also stays usable via the activation_code login fallback.
            recipient.save(update_fields=['activation_code'])
            try:
                idp.set_password(recipient.idp_id, otp)
                idp.set_must_change_password(recipient.idp_id, True)
            except IdPError as exc:
                return Response(
                    {"error": f"Failed to set IdP password: {exc}"},
                    status=status.HTTP_400_BAD_REQUEST,
                )
        else:
            # Plain Django auth (no external IdP): the OTP must be a usable
            # Django password so the user can log in via ModelBackend with it.
            recipient.set_password(otp)
            recipient.save(update_fields=['activation_code', 'password'])

        sent = False
        send_via = request.data.get('send')
        channel_info = _channel_info(recipient)
        if send_via and channel_info:
            try:
                _send_via(send_via, recipient, otp)
                sent = True
            except Exception as exc:
                return Response(
                    {"error": f"Failed to send OTP: {exc}"},
                    status=status.HTTP_400_BAD_REQUEST,
                )

        return Response({
            'otp': otp,
            'login_username': recipient.email,
            'channel': channel_info,
            'sent': sent,
        })


class GenerateRecoveryLink(UserCanAdministerMixin, APIView):
    """Generate an Authentik single-use recovery link for the user, and
    optionally send it via the requested channel.

    The link is single-use and time-limited (Authentik enforces). The user
    chooses their own new password on the recovery page.

    POST payload (optional):
        - ``send`` — one of ``email``, ``sms``, ``whatsapp`` to send the link

    Response: ``{"link", "login_username", "channel": {"type", "address"} | null,
    "sent": <bool>}``
    """

    def post(self, request, pk):
        recipient = get_object_or_404(User, pk=pk)

        provider = get_auth_provider()
        if provider == "authentik":
            if not getattr(recipient, 'authentik_id', None):
                return Response(
                    {"error": "User has no IdP account; cannot generate a recovery link."},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            try:
                link = AuthentikIdP().generate_recovery_link(recipient.authentik_id)
            except AuthentikError as exc:
                return Response(
                    {"error": f"Failed to generate recovery link: {exc}"},
                    status=status.HTTP_400_BAD_REQUEST,
                )
        elif provider == "keycloak":
            # Keycloak's equivalent (execute-actions email) sends its own mail
            # with different semantics; use the OTP endpoint for keycloak hosts.
            return Response(
                {"error": "Recovery links are not supported with Keycloak; generate an OTP instead."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        else:
            # Plain Django auth: reuse the package's single-use, time-limited
            # magic-link machinery (same links the forgot-password flow sends).
            CommsChannel = apps.get_model('users', 'CommsChannel')
            VerificationCode = apps.get_model('users', 'VerificationCode')
            channel = CommsChannel.objects.filter(
                user=recipient, channel_type='email').first()
            if not channel:
                return Response(
                    {"error": "User has no email channel to attach a recovery link to."},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            vc, context = VerificationCode.create_for_magic_link(
                user=recipient, channel=channel, purpose="forgot_password")
            link = context['magic_link']

        sent = False
        send_via = request.data.get('send')
        channel_info = _channel_info(recipient)
        if send_via and channel_info:
            try:
                _send_via(send_via, recipient, link, is_link=True)
                sent = True
            except Exception as exc:
                return Response(
                    {"error": f"Failed to send recovery link: {exc}"},
                    status=status.HTTP_400_BAD_REQUEST,
                )

        return Response({
            'link': link,
            'login_username': recipient.email,
            'channel': channel_info,
            'sent': sent,
        })


def _channel_info(user):
    channel_id = user.preferred_channel_id
    if not channel_id:
        return None
    CommsChannel = apps.get_model('users', 'CommsChannel')
    try:
        channel = CommsChannel.objects.get(pk=channel_id)
    except CommsChannel.DoesNotExist:
        return None
    return {'type': channel.channel_type, 'address': channel.address}


def _send_via(send_via, user, value, is_link: bool = False):
    """Send ``value`` (an OTP code or a recovery URL) via the chosen channel.

    Email uses the existing ``send_otp`` helper for OTP codes; for recovery
    links we use the generic mail wrapper with a recovery_link template.
    SMS/WhatsApp use Twilio helpers.
    """
    from .utils import (
        send_otp as send_otp_email,
        send_sms_verification_code,
        send_whatsapp_verification_code,
        get_mail_class,
    )
    CommsChannel = apps.get_model('users', 'CommsChannel')

    if send_via == 'email':
        channel = user.comms_channels.filter(channel_type='email').first()
        if channel is None:
            raise ValueError("User has no email channel.")
        if is_link:
            mail = get_mail_class()
            from django.conf import settings as _settings
            mail.send(
                user.email,
                _settings.DEFAULT_FROM_EMAIL,
                template='recovery_link',
                context={'recovery_link': value},
                receiver=user,
            )
        else:
            send_otp_email(channel, value)
        return

    if send_via in ('sms', 'whatsapp'):
        if not getattr(user, 'mobile', None):
            raise ValueError("User has no mobile number.")
        if send_via == 'sms':
            send_sms_verification_code(user.mobile, value)
        else:
            send_whatsapp_verification_code(user.mobile, value)
        return

    raise ValueError(f"Unsupported send channel: {send_via}")


class ChangePassword(APIView):
    """
    Only for use when called with a valid device key
    The device key authentication will set the request.user to the associated user
    """

    authentication_classes = [DeviceKeyAuthentication, ]
    permission_classes = []

    def post(self, request):

        new_password = request.data.get('pw', None)

        if not new_password:
            raise ChangePasswordException("Supply new password")

        # check password appears reasonable
        if not new_password.isalnum() or len(new_password) < 6 or len(new_password) > 20:
            raise ChangePasswordException()

        request.user.set_password(new_password)
        request.user.save()

        return Response("OK", status=status.HTTP_200_OK)


class CheckActivationBase(APIView):
    """
    Check for user activation - if the activ_code value matches the activation code in the invitation return {"status": 'OK'}
    otherwise return {"status": 'Error'}
    """

    authentication_classes = []
    permission_classes = []

    def get(self, request, format=None):
        User = get_user_model()
        if not request.user.is_authenticated:
            user = User.objects.get(email=request.query_params['email'])
        else:
            user = request.user

        if user.activation_code == int(request.GET.get('activ_code', 0)):
            user.activate()
            return Response({"status": 'OK'})
        elif user.activation_code == int(request.query_params.get('activ_code', 0)):
            user.activate()
            return Response({"status": 'OK'})
        else:
            return Response({"status": 'Error'})


class CheckPinBase(APIView):
    """
    Check this a valid upload pin and has not already been used
    """

    authentication_classes = []
    permission_classes = [HasAPIKey | IsAuthenticated]

    def post(self, request, format=None):
        User = get_user_model()
        if not request.user.is_authenticated:
            user = User.objects.get(email=request.query_params['email'])
        else:
            user = request.user

        if user.activation_code == int(request.GET.get('activ_code', 0)):
            user.activate()
            return Response({"status": 'OK'})
        elif user.activation_code == int(request.query_params.get('activ_code', 0)):
            user.activate()
            return Response({"status": 'OK'})
        else:
            return Response({"status": 'Error'})


@api_view(['GET'])
def resend_activation(request):
    '''trigger resend of activation email for email address specified'''
    User = get_user_model()
    if not request.user.is_authenticated:
        user = User.objects.get(email=request.query_params['email'])
    else:
        user = request.user

    user.send_activation()
    return Response("OK")




class UserProfileUpdate(viewsets.ModelViewSet):
    '''update user profile - only the user can update their own profile'''

    queryset = User.objects.none()
    serializer_class = UserProfileSerializer
    http_method_names = ['patch', ]
    filterset_fields = ('username', 'authentik_id')



    def get_object(self,  pk=None, username=None):
        if pk:
            user = User.objects.get(authentik_id=pk)
        elif username:
            user = User.objects.get(username=username)
        else:
            raise ValueError("Must supply username or pk")

        # can change own profile or admin can change
        if user == self.request.user or self.request.user.is_administrator:
            return user
        else:
            raise PermissionDenied()


    def update(self, request, *args, **kwargs):
        partial = kwargs.pop('partial', False)
        instance = self.get_object(**kwargs)

        serializer = self.get_serializer(instance, data=request.data, partial=partial)
        serializer.is_valid(raise_exception=True)
        self.perform_update(serializer)

        queryset = self.filter_queryset(self.get_queryset())
        if queryset._prefetch_related_lookups:
            # If 'prefetch_related' has been applied to a queryset, we need to
            # forcibly invalidate the prefetch cache on the instance,
            # and then re-prefetch related objects
            instance._prefetched_objects_cache = {}
            prefetch_related_objects([instance], *queryset._prefetch_related_lookups)

        return Response(serializer.data)




# deprecated - use UserProfileUpdate directly
class UserProfileUpdateBase(UserProfileUpdate):
    pass


class SendVerificationPinPublic(APIView):
    '''generate a 6-digit PIN and send it to the user's phone via SMS'''
    authentication_classes = []
    permission_classes = []
    throttle_classes = [CustomAnonRateThrottle]

    def post(self, request, *args, **kwargs):
        user_id = request.POST.get('user_id', None)
        phone_no = request.POST.get('phone_no', None)
        pin = ''.join(random.choices(string.digits, k=6))

        if user_id and phone_no:

            try:
                send_sms(user_id, phone_no, pin, request.user)
            except Exception as e:
                return Response(status=status.HTTP_500_INTERNAL_SERVER_ERROR)
            else:
                return Response({'pin': pin}, status=status.HTTP_200_OK)

        else:
            return Response(status=status.HTTP_404_NOT_FOUND)


#
# class VerifyUserWithSMS(APIView):
#     '''set keycloak account as verified even though email is not verified'''
#     authentication_classes = []
#     permission_classes = []
#     throttle_classes = [CustomAnonRateThrottle]
#
#     def post(self, request, *args, **kwargs):
#         user_id = request.POST.get('user_id', None)
#         phone_no = request.POST.get('phone_no', None)
#
#         # activate in keycloak
#         verify_user_without_email(user_id)
#
#         # add phone and status
#         return Response({'status': 'success'}, status=200)

@method_decorator(never_cache, name='dispatch')
class SendVerificationCode(APIView):
    '''email the user a magic link or 6-digit code to verify their email address'''
    authentication_classes = []
    permission_classes = []
    throttle_classes = [CustomAnonRateThrottle]

    def post(self, request, *args, **kwargs):
        """
        Body: {"email": "<address>"}
        Sends either a magic link or a 6-digit code to the user's email channel.
        Always returns a generic success message to avoid user enumeration.
        """
        data = request.data or {}
        email = data.get("email", None)
        purpose = "email_verify"

        # Do not reveal success/failure details (avoid enumeration/delivery probing)
        response_payload = {"status": "ok"}

        if not email:
            # Keep this generic; don't hint whether an email is required to avoid pattern probing
            return Response(response_payload, status=HTTP_200_OK)

        try:
            email = normalise_email(email, check_deliverability=False)
        except Exception as e:
            # Invalid email format; still respond generically
            logger.warning("email not supplied to SendVerificationCode")
            return Response({"status": "bad email", 'error': str(e)}, status=HTTP_400_BAD_REQUEST)

        User = get_user_model()
        VerificationCode = apps.get_model('users', 'VerificationCode')
        CommsChannel = apps.get_model('users', 'CommsChannel')

        # Wrap in transaction so checks + create are atomic
        with transaction.atomic():
            channel = None
            user = None


            # get user from email
            try:
                user = User.objects.select_for_update().get(email=email)
            except User.DoesNotExist:
                logger.warning(f"No user for email {email} in SendVerificationCode")
                # Do not reveal existence; do a fake delay if you like
                return Response(response_payload, status=HTTP_200_OK)

            channel_pk = data.get('channel_pk', None)
            if channel_pk:
                channel = CommsChannel.objects.get(pk=channel_pk)
                if channel.user != user:
                    logger.warning(f"User from email {email} does not match channel {channel_pk} user in SendVerificationCode")
                    return Response(response_payload, status=HTTP_200_OK)



            if not channel:
                channel = (user.comms_channels
                           .filter(channel_type='email')
                           .order_by('id')
                           .first())

                if channel is None:
                    # Fallback: create channel for this email - do we really want to do this?
                    logger.warning(f"Creating CommsChannel for email {email} in SendVerificationCode")
                    channel = CommsChannel.objects.create(
                        user=user,
                        channel_type='email',
                    )

            # Cooldown: avoid re-sending too frequently
            too_soon = VerificationCode.objects.filter(
                user=user, channel=channel, purpose=purpose,
                consumed_at__isnull=True,
                expires_at__gt=timezone.now(),
                created_at__gte=timezone.now() - timezone.timedelta(
                    minutes=getattr(settings, "VERIFICATION_SEND_COOLDOWN_MINUTES", 2))
            ).exists()
            if too_soon:
                return Response(response_payload, status=HTTP_200_OK)

            # Create either a magic link token or a 6-digit code
            redirect_url = reverse('users:verify_channel', args=[channel.id])
            if getattr(settings, "VERIFICATION_USE_MAGIC_LINK", True):
                vc, context = VerificationCode.create_for_magic_link(
                    user=user, channel=channel, purpose=purpose,
                )
                send_ok = vc.send_verification(context, purpose)
                response_payload['verification_type']   = 'link'
                response_payload['redirect_url'] = redirect_url
            else:
                vc, context = VerificationCode.create_for_code(
                    user=user, channel=channel, purpose=purpose
                )

                send_ok = vc.send_verification(context, purpose)
                response_payload['verification_type'] = 'code'
                response_payload['redirect_url'] = redirect_url


        return Response(response_payload, status=HTTP_200_OK)

    # Optional: keep GET for backward-compat, delegate to POST behavior
    def get(self, request, *args, **kwargs):
        # Legacy support; mirrors POST but reads from query param
        email = request.query_params.get('email')
        request._full_data = {"email": email}  # trick DRF into having .data
        return self.post(request, *args, **kwargs)


# CheckEmailInKeycloakPublic removed on the authentik branch.
# Authentik's admin UI replaces this support endpoint.


@api_view(["POST"])
@authentication_classes([])  # allow anonymous without CSRF/session auth
@permission_classes([AllowAny])
@throttle_classes([CheckEmailThrottle])
def email_exists_or_404(request):

    try:
        email = normalise_email(request.POST.get('email'), check_deliverability=False)
    except Exception as e:
        logger.warning(f"Call to email exists with bad email {request.POST.get('email')} {str(e)}")  # eg. bad domain
        return Response(status=status.HTTP_404_NOT_FOUND)

    if not email:
        logger.warning(f"Call to email exists with email {request.data['email']} that does not validate")
        return Response(status=status.HTTP_400_BAD_REQUEST)

    try:
        user = User.objects.get(email=email)
    except User.DoesNotExist:
        logger.warning(f"Call to email exists with email {email} not found")
        return Response(status=status.HTTP_404_NOT_FOUND)
    except Exception as e:
        logger.warning(f"Call to email exists with email {email} {str(e)}")
        return Response(status=status.HTTP_503_SERVICE_UNAVAILABLE)
    else:
        # historical confusing use of active - for the moment just provide both
        return Response({'active': user.is_active, 'is_active': user.is_active}, status=status.HTTP_200_OK)

    return Response(status=status.HTTP_400_BAD_REQUEST)

class CheckEmail(viewsets.ReadOnlyModelViewSet):
    '''
    check if an email has already been registered in the users file
    '''

    serializer_class = EmailExistsSerializer
    queryset = User.objects.none()
    lookup_field = 'email'
    http_method_names = ['post', ]  # using post so we can hide email in request
    filterset_fields = ('email',)


    def post(self, request, *args, **kwargs):
        User = get_user_model()
        email = normalise_email(request.POST.get('email'), check_deliverability=False)
        # logger.warning(f"CheckEmail used to check {email}")

        # check this is an email
        try:
            validate_email(email)
        except ValidationError as e:
            raise ValidationError("Not an email")

        queryset = User.objects.filter(email=email).first()

        serializer = self.get_serializer(queryset)
        return Response(serializer.data)

    def retrieve(self, request, *args, **kwargs):

        return self.list(request, *args, **kwargs)


# deprecated for skorie_users - use CheckEmail directly
class CheckEmailBase(CheckEmail):
    pass


class CheckUserPublic(CheckEmail):
    authentication_classes = []
    permission_classes = [AllowAny]
    throttle_classes = [CustomAnonRateThrottle]

    def get_throttle_classes(self):
        """
        Dynamically assign throttles based on user type.
        """
        if self.request.user.is_authenticated:
            if self.request.user.is_administrator:
                return [AdminUserRateThrottle()]
            else:
                return [CustomOrdinaryUserRateThrottle()]
        else:
            return [CustomAnonRateThrottle()]

    def post(self, request, *args, **kwargs):
        User = get_user_model()
        email = request.POST.get('email', None)

        if email:
            email = normalise_email(email, check_deliverability=False)

            channels = []

            # get user in django
            try:
                # username will be set by keycloak so use email as key
                django_user = User.objects.get(email=email)
            except User.DoesNotExist:
                return Response(status=status.HTTP_404_NOT_FOUND)
            else:
                set_current_user(request, django_user.id, "PROBLEM")
                channels = []

                for item in django_user.comms_channels.all():
                    channels.append(
                        {'channel_id': item.pk, 'channel_type': item.channel_type, 'email': item.obfuscated_email,
                         'mobile': item.obfuscated_mobile, 'verified': item.is_verified})

                # django_user = django_user.keycloak_id

                return JsonResponse({

                    "django_user_id": django_user.pk if django_user else 0,
                    "django_is_active": django_user.is_active,
                    "formal_name": django_user.person.formal_name,
                    "friendly_name": django_user.person.friendly_name or django_user.person.formal_name,
                    "channels": channels,
                })


# deprecated use CheckUserPublic directly
class CheckUserPublicBase(CheckUserPublic):
    pass


# ---------------------------------------------------------------------------
# Keycloak-only API views (ported from the skorie_users branch). Gated so the
# routes stay wired under every provider but 404 unless AUTH_PROVIDER is
# 'keycloak'. The admin troubleshoot JS (users.js/users_admin.js) drives these.
# ---------------------------------------------------------------------------

class _KeycloakOnlyAPIView(APIView):
    def initial(self, request, *args, **kwargs):
        from .idp import get_auth_provider
        if get_auth_provider() != 'keycloak':
            raise Http404("Not available: requires AUTH_PROVIDER='keycloak'")
        super().initial(request, *args, **kwargs)


class CheckEmailInKeycloak(_KeycloakOnlyAPIView):
    '''
    check if an email has already been registered in keycloak
    '''
    throttle_classes = [CustomOrdinaryUserRateThrottle, ]

    def get_throttle_classes(self):
        if self.request.user.is_administrator:
            return [AdminUserRateThrottle, ]
        else:
            return [CustomOrdinaryUserRateThrottle, ]

    def post(self, request, *args, **kwargs):
        from .keycloak import search_user_by_email_in_keycloak

        email = normalise_email(request.POST.get('email'), check_deliverability=False)
        if email:
            user = search_user_by_email_in_keycloak(email, request.user)
            if user:
                return Response(user, status=status.HTTP_200_OK)
            else:
                return Response({"status": "N"}, status=status.HTTP_200_OK)
        else:
            return Response({"status": "N"}, status=status.HTTP_400_BAD_REQUEST)


class CheckEmailInKeycloakPublic(_KeycloakOnlyAPIView):
    '''
    check if an email has already been registered in keycloak, cross-linking
    the django user (creating or linking keycloak_id where needed)
    '''

    permission_classes = [AllowAny]
    throttle_classes = [CustomAnonRateThrottle]

    def get_throttle_classes(self):
        """
        Dynamically assign throttles based on user type.
        """
        if self.request.user.is_authenticated:
            if self.request.user.is_administrator:
                return [AdminUserRateThrottle()]
            else:
                return [CustomOrdinaryUserRateThrottle()]
        else:
            return [CustomAnonRateThrottle()]

    def post(self, request, *args, **kwargs):
        from .keycloak import search_user_by_email_in_keycloak

        User = get_user_model()
        create_in_django = True  # for now we are defaulting to creating the django user if the keycloak one is created
        email = request.POST.get('email', None)
        updated_keycloak_id = False

        if not email:
            return Response({"status": "N"}, status=status.HTTP_400_BAD_REQUEST)

        email = normalise_email(email, check_deliverability=False)
        channels = []

        try:
            django_user = User.objects.get(email=email)
        except User.DoesNotExist:
            django_user = None
        else:
            set_current_user(request, django_user.id, "PROBLEM")

            # migrate existing channels
            django_user.migrate_channels()

            for item in django_user.comms_channels.all():
                channels.append(
                    {'channel_id': item.pk, 'channel_type': item.channel_type, 'value': item.value,
                     'verified': item.is_verified})

        keycloak_user = search_user_by_email_in_keycloak(email, request.user)

        # make sure we can link users
        if (django_user and keycloak_user) and not str(django_user.keycloak_id) == keycloak_user['id']:
            django_user.keycloak_id = keycloak_user['id']
            django_user.save(update_fields=['keycloak_id', ])
            updated_keycloak_id = True

        elif not django_user and keycloak_user and create_in_django:
            # remove this code when all users transitioned to new signup system as should not apply
            with transaction.atomic():
                # create user in django
                django_user = User.objects.create_user(email=email.lower(), username=email,
                                                       first_name=keycloak_user['firstName'],
                                                       last_name=keycloak_user['lastName'],
                                                       )
                django_user.keycloak_id = keycloak_user['id']
                django_user.save(update_fields=['keycloak_id', ])

                for item in django_user.comms_channels.all():
                    channels.append(
                        {'channel_id': item.pk, 'channel_type': item.channel_type, 'value': item.value,
                         'verified': item.is_verified})

            set_current_user(request, django_user.id, "REGISTER")

        if keycloak_user:
            data = {
                'updated_keycloak_id': updated_keycloak_id,
                "keycloak_created": keycloak_user['createdTimestamp'],
                "keycloak_enabled": keycloak_user['enabled'],
                "keycloak_actions": keycloak_user['requiredActions'],
                "keycloak_verified": keycloak_user['emailVerified'],
                "django_is_active": django_user.is_active,
                "formal_name": django_user.person.formal_name,
                "friendly_name": django_user.person.friendly_name or django_user.person.formal_name,
                "channels": channels,
            }
            if request.user.is_authenticated and request.user.is_organiser:
                data.update({
                    "keycloak_user_id": keycloak_user['id'],
                    "django_user_keycloak_id": django_user.keycloak_id if django_user else 0,
                    "django_user_id": django_user.pk if django_user else 0,
                })
            return JsonResponse(data)

        return JsonResponse({
            'updated_keycloak_id': updated_keycloak_id,
            "keycloak_user_id": '',
            "django_user_keycloak_id": django_user.keycloak_id if django_user else 0,
            "django_user_id": django_user.pk if django_user else 0,
            "django_is_active": django_user.is_active if django_user else False,
            "channels": channels,
        })


class SetTemporaryPassword(APIView):
    """Set a temporary password on an existing IdP user."""
    permission_classes = [IsAuthenticated, IsAdministratorPermission]

    def post(self, request, *args, **kwargs):
        sub = request.data.get('username')           # OIDC sub (UUID)
        new_password = request.data.get('new_password')

        if not sub or not new_password:
            return Response({"error": "username (sub) and new_password are required."}, status=status.HTTP_400_BAD_REQUEST)

        idp = get_idp()
        if not idp:
            return Response({"error": "No external IdP is configured (AUTH_PROVIDER=django)."},
                            status=status.HTTP_400_BAD_REQUEST)

        try:
            idp.set_password(sub, new_password)
        except IdPError as exc:
            return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

        return Response({"message": "Temporary password set successfully."})


class CommsChannelViewSet(viewsets.ModelViewSet):
    authentication_classes = []
    permission_classes = []
    # queryset = CommsChannel.objects.none()
    # serializer_class = CommsChannelSerializer
    http_method_names = ['patch', 'delete', 'post', 'get']

    throttle_classes = [CommsChannelRateThrottle]

    def get_serializer_context(self):
        # Add user to the context for the serializer
        context = super().get_serializer_context()
        context['user'] = self.request.user

        return context

    def get_serializer_class(self):
        if not hasattr(self, 'serializer_class') or self.serializer_class is None:
            raise NotImplementedError("Define `serializer_class` in the child class.")
        return self.serializer_class

    def get_queryset(self):
        return self.request.user.comms_channels.all()

    def get_object(self):
        return self.get_queryset().get(pk=self.kwargs['pk'])

    def partial_update(self, request, *args, **kwargs):
        instance = self.get_object()

        preferred_channel_id = instance

        # Fetch the user's comms channels and set the preferred one
        comms_channels = request.user.comms_channels.all()
        comms_channels.update(is_preferred=False)  # Unset all as preferred
        comms_channels.filter(id=preferred_channel_id).update(is_preferred=True)  # Set selected as preferred

        return Response("OK")

    def create(self, request, *args, **kwargs):
        '''create a new comms channel for the user'''
        # TODO: at the moment we can arrive here with no user object created - need to fix this
        CommsChannel = apps.get_model('users', 'CommsChannel')
        username_code = request.POST.get('username_code', None)
        if username_code:
            User = get_user_model()
            try:
                user = User.objects.get(password=username_code)
            except User.DoesNotExist:
                raise PermissionDenied
        else:
            user = request.user

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        # check we don't already have this one
        channel_type = serializer.validated_data['channel_type']

        created = False
        channel, created = CommsChannel.objects.get_or_create(user=user, channel_type=channel_type)

        if not created:
            # if channel exists but is unverified then continue to verificiation step else return error
            # if channel.is_verified:
            #     return Response({'errors': 'exists'}, status=400)
            # let's continue and let it be reverified rather than adding to the confusion
            pass

        back = request.POST.get('back', '')

        # could be adding channels from various points to trying to pass through where to go once verifieid
        return Response({'next': reverse('users:verify_channel', args=[channel.pk]) + '?next=' + back},
                        status=status.HTTP_200_OK)

    @action(methods=['post'], detail=True, permission_classes=[IsAdministrator])
    def manually_verify(self, request, pk):
        '''manually verify a channel'''
        CommsChannel = apps.get_model('users', 'CommsChannel')
        channel = CommsChannel.objects.get(pk=pk)
        channel.verified_at = timezone.now()
        channel.note = request.POST.get("note", "")
        channel.verified_by = request.user
        channel.save()

        return Response("OK")


class CommsChannelViewSetBase(CommsChannelViewSet):
    pass


class OrganisationViewSet(viewsets.ReadOnlyModelViewSet):
    '''When filtering on country we include Organisations that have no country (ie. worldwide)'''

    # serializer_class = OrganisationSerializer
    # removing filterset and doing all queries in t get_queryset
    filterset_fields = None
    serializer_class = OrganisationSerializer

    def get_queryset(self):
        Organisation = apps.get_model('users', 'Organisation')
        queryset = Organisation.objects.filter(active=True)

        if not settings.DEBUG:
            queryset = queryset.exclude(test=True)

        # Create a mutable copy of request.query_params
        query_params = self.request.query_params.copy()

        # Ignore default_authority=0
        default_authority = query_params.get('default_authority', None)
        default_authority_id = 0
        if default_authority:
            try:
                default_authority_id = int(default_authority)
            except ValueError:
                default_authority = None

        if default_authority_id > 0:
            queryset = queryset.filter(default_authority=default_authority_id)

        # Filter by country if provided
        country = query_params.get('country', None)
        if country:
            queryset = queryset.filter(country__in=[country, None])

        return queryset


class OrganisationViewSetBase(OrganisationViewSet):
    pass


@api_view(['PATCH'])
@user_passes_test(is_administrator)
def toggle_role(request):
    '''add or remove role for user
    payload example:
    {
        "username": "email or uuid",
        "role": "D",
        "active": true
    }
    '''

    me = request.user
    role_type = request.data['role']
    user = User.objects.get(username=request.data['username'])
    active = normalize_boolean(request.data.get('active', True))

    Role = apps.get_model('users', 'Role')

    created = False
    if active:
        role, created = Role.objects.get_or_create(user=user, role_type=role_type)

        role.active = active
        role.save()
        logger.info(f"Added role {role.role_type} for {user.username} and pk {user.pk}")
    else:
        try:
            role = Role.objects.get(user=user, role_type=role_type)
            try:
                role.delete()
                logger.info(f"Deleted role {role.role_type} for {user.username} and pk {user.pk}")
            except IntegrityError:
                # If deletion fails due to related objects, just deactivate the role
                role.active = False
                role.save()
                logger.info(f"Deactivated role {role.role_type} for {user.username} and pk {user.pk}")
        except Role.DoesNotExist:
            pass

    response = HTTP_201_CREATED if created else HTTP_200_OK
    return Response(response)


class CreateUser(APIView):
    """Administrators only (3.2.10): any signed-in user could call it before.
    A host that lets others call it (e.g. a signed service) subclasses it with
    its own authentication and permission classes."""
    throttle_classes = [CustomOrdinaryUserRateThrottle]
    permission_classes = [IsAuthenticated, IsAdministrator]

    def post(self, request, *args, **kwargs):
        """Create a user in the IdP, then a matching Django user.

        Auth at the IdP layer is the source of truth for identity; the
        Django user mirrors it for domain-data purposes. A person already in
        the IdP keeps their password and verification: this view only links
        them (3.2.10; before, it set the caller's password on them).
        """
        data = request.data
        requester = request.user
        email = data['email']
        password = (data.get('password') or '').replace(' ', '')

        idp = get_idp()
        if not idp:
            return Response({"error": "No external IdP is configured (AUTH_PROVIDER=django)."},
                            status=HTTP_400_BAD_REQUEST)

        try:
            existed = idp.find_by_email(email) is not None
            idp_user = idp.create_user(
                email=email,
                first_name=data.get('first_name', ''),
                last_name=data.get('last_name', ''),
            )
        except IdPError as exc:
            logger.error(f"Failed to create IdP user for {email}: {exc}")
            return Response({"error": "Failed to create IdP user"}, status=HTTP_400_BAD_REQUEST)

        # Authentik identifies users by uuid, Keycloak by id.
        idp_user_id = getattr(idp_user, 'uuid', None) or idp_user.id
        idp_field = 'keycloak_id' if get_auth_provider() == 'keycloak' else 'authentik_id'

        if not existed:
            if password:
                idp.set_password(idp_user_id, password)
            idp.mark_email_verified(idp_user_id)

        try:
            user = User.objects.get(**{idp_field: idp_user_id})
        except User.DoesNotExist:
            try:
                user = User.objects.get(email=email)
                logger.warning(
                    f"User {user.pk} already exists with email but no {idp_field}; linking to {idp_user_id}"
                )
                setattr(user, idp_field, idp_user_id)
                user.save()
                serializer = UserSerializer(user)
                return Response(serializer.data, status=status.HTTP_200_OK)
            except User.DoesNotExist:
                user = User.objects.create_user(
                    email=email,
                    username=email,
                    first_name=data.get('first_name', ''),
                    last_name=data.get('last_name', ''),
                    creator=requester,
                    activation_code=password,
                    **{idp_field: idp_user_id},
                )
                serializer = UserSerializer(user)
                # new to this site; new_in_idp says whether the IdP was new to them too
                return Response({**serializer.data, "new_in_idp": not existed},
                                status=status.HTTP_201_CREATED)
        else:
            serializer = UserSerializer(user)
            return Response(serializer.data, status=status.HTTP_208_ALREADY_REPORTED)


class MemberViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = User.objects.none()
    serializer_class = UserSerializer

    def get_queryset(self):
        # TODO: can only access people if you are an organiser (?) and they have been on a team for an event organised
        # by your organisation
        # THIS API should only return a list of emails to match a query OR a single entry to match a full email
        queryset = User.objects.icansee(self.request.user).select_related('person')
        q = self.request.query_params.get('q', None)

        if q is not None:
            return queryset.filter(
                Q(email__icontains=q) |
                Q(first_name__icontains=q) |
                Q(last_name__icontains=q) |
                Q(person__formal_name__icontains=q)
            )

        q = self.request.query_params.get('email', None)
        if q is not None:
            return queryset.filter(email=q)

        return User.objects.none()


class RoleViewSetBase(viewsets.ModelViewSet):
    queryset = None
    serializer_class = RoleSerializer

    def get_queryset(self):
        Role = apps.get_model('users', 'Role')
        return Role.objects.all()


class RoleViewSet(UserCanAdministerMixin, RoleViewSetBase):
    queryset = None
    serializer_class = RoleSerializer

    def get_queryset(self):
        Role = apps.get_model('users', 'Role')
        return Role.objects.all()

    @action(methods=['patch'], detail=True)
    def pick_active(self, request, pk=None, id=None):
        '''pick a role to be active and all other roles of same type for same user are deactivated'''

        Role = apps.get_model('users', 'Role')
        active = self.get_object()
        active.active = True
        active.save()

        for role in Role.objects.filter(user=active.user, role_type=active.role_type).exclude(pk=active.pk):
            # wrap in a transaction
            with transaction.atomic():
                role.active = False
                role.save()

                # now repoint anything pointing to these roles to the new active role
                if active.role_type == 'R':
                    queryset = Competitor.objects.filter(role__active=False, role=role)
                else:
                    queryset = EventRole.objects.filter(role__active=False, role=role)

                for ev in queryset:
                    ev.role = active
                    if ev.user and ev.user != active.user:
                        raise ValueError("EventRole user does not match active role user")
                    else:
                        ev.user = active.user
                    ev.save()

        return Response(status=status.HTTP_200_OK)


class PersonViewSet(viewsets.ModelViewSet):
    queryset = None
    lookup_field = 'ref'
    serializer_class = PersonSerializer

    def get_queryset(self):
        Person = apps.get_model('users', 'Person')
        return Person.objects.all()


# deprecated for skorie_users - use PersonViewSet directly
class PersonViewSetBase(PersonViewSet):
    pass


class SubscriptionStatusAPIView(APIView):
    """Get current subscription status"""

    def get(self, request):
        serializer = SubscriptionStatusSerializer(request.user)
        return Response(serializer.data)


class SubscriptionUpdateAPIView(APIView):
    """Quick subscription update API - deprecated, use newsletter app"""

    def post(self, request):
        serializer = SubscriptionUpdateSerializer(data=request.data)
        if serializer.is_valid():
            subscription_type = serializer.validated_data['subscription_type']
            action = serializer.validated_data['action']

            if action == 'subscribe':
                request.user.subscribe_to(subscription_type)
                message = f'Successfully subscribed to {subscription_type}'
            else:
                request.user.unsubscribe_from(subscription_type)
                message = f'Successfully unsubscribed from {subscription_type}'

            return Response({
                'success': True,
                'message': message,
                'current_level': request.user.communication_preference_level,
                'is_subscribed': getattr(request.user, f'is_subscribed_{subscription_type}')
            })

        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


class SubscriptionPreferencesAPIView(RetrieveUpdateAPIView):
    """Manage all subscription preferences via API"""

    serializer_class = SubscriptionPreferencesSerializer

    def get_object(self):
        return self.request.user


class SubscriptionHistoryAPIView(APIView):
    """Get subscription history"""

    def get(self, request):
        history = request.user.get_subscription_history()
        serializer = SubscriptionHistorySerializer(history, many=True)
        return Response(serializer.data)


class UserCountry(UserCanAdministerMixin, APIView):
    def get(self, request):
        # Initialize an empty dictionary to store country counts
        country_count = {}

        # Loop over all user profiles
        for item in User.objects.filter(country__isnull=False):
            country = None
            if item.country:
                country = item.country.alpha3
            elif type(item.profile) == dict:
                country = item.profile.get('country', None)
                if country:
                    # go from two letter to three letter code

                    try:
                        country = countries.lookup(country).alpha3
                    except LookupError:
                        country = None

            if country:
                if country in country_count:
                    country_count[country] += 1
                else:
                    country_count[country] = 1

        # Convert the dictionary to a list of dictionaries to return as JSON
        formatted_data = [{"country": country, "count": count} for country, count in country_count.items()]

        return JsonResponse(formatted_data, safe=False, status=status.HTTP_200_OK)
