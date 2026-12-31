from django.urls import include, path
from rest_framework.routers import DefaultRouter
from rest_framework_simplejwt.views import TokenRefreshView
from .views import (
    AccessLogViewSet,
    ConsultationViewSet,
    LoginView,
    LogoutView,
    MedecinListView,
    MeView,
    OrdonnancePDFView,
    PatientViewSet,
    RendezVousViewSet,
    ResultatAnalyseViewSet,
    ResultatAnalyseFichierView,
    TOTPSetupView,
    TOTPVerifyView,
)

router = DefaultRouter()
router.register(r"patients", PatientViewSet, basename="patient")
router.register(r"rendez-vous", RendezVousViewSet, basename="rendez-vous")
router.register(r"consultations", ConsultationViewSet, basename="consultation")
router.register(r"analyses", ResultatAnalyseViewSet, basename="analyse")
router.register(r"access-logs", AccessLogViewSet, basename="access-log")

urlpatterns = [
    path("auth/login/", LoginView.as_view(), name="login"),
    path("auth/refresh/", TokenRefreshView.as_view(), name="token_refresh"),
    path("auth/logout/", LogoutView.as_view(), name="logout"),
    path("auth/me/", MeView.as_view(), name="me"),
    path("auth/totp/setup/", TOTPSetupView.as_view(), name="totp-setup"),
    path("auth/totp/verify/", TOTPVerifyView.as_view(), name="totp-verify"),
    path("medecins/", MedecinListView.as_view(), name="medecin-list"),
    path("consultations/<int:pk>/ordonnance.pdf", OrdonnancePDFView.as_view(), name="ordonnance-pdf"),
    path("analyses/<int:pk>/fichier", ResultatAnalyseFichierView.as_view(), name="analyse-fichier"),
    path("", include(router.urls)),
]
