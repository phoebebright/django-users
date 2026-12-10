from django.http import HttpResponse
from django.urls import include, path

from django_users.urls import urlpatterns as django_users_patterns
from django_users.views import ContactView

urlpatterns = [
    path("users/", include((django_users_patterns, "users"))),
    # The host routes the contact form (BuiltAir: /hi/).
    path("hi/", ContactView.as_view(), name="contact"),
    path("contact-thanks/", lambda request: HttpResponse("Thanks"), name="contact-thanks"),
]
