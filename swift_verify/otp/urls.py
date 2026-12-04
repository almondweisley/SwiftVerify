from django.urls import path

from .views import GenerateTokenView, VerifyTokenView

app_name = "otp"

urlpatterns = [
    path("generate/", GenerateTokenView.as_view(), name="generate"),
    path("verify/", VerifyTokenView.as_view(), name="verify"),
]
