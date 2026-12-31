import base64
import io
import os
import binascii
from datetime import datetime, timezone
import pyotp
import qrcode
from cryptography.exceptions import InvalidTag
from django.conf import settings
from django.contrib.auth import authenticate
from django.http import FileResponse, HttpResponse
from django.shortcuts import get_object_or_404
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from rest_framework import status, viewsets
from rest_framework.exceptions import PermissionDenied
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle
from rest_framework.views import APIView
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.exceptions import TokenError

from .audit_logging import get_client_ip, log_security_event
from .models import AccessLog, Consultation, PatientProfile, RendezVous, ResultatAnalyse, User
from .crypto import decrypt_bytes
from .permissions import (
    IsAdminRole,
    IsMedecinTOTPSetupAllowed,
    IsTOTPReady,
    MedicalRecordWritePermission,
    RendezVousPermission,
    enforce_patient_access,
)
from .serializers import (
    AccessLogSerializer,
    ConsultationSerializer,
    PatientProfileSerializer,
    RendezVousSerializer,
    ResultatAnalyseSerializer,
    UserSerializer,
)


def _record_access(request, patient_profile, action: str, resource_type: str, resource_id=None):
    AccessLog.objects.create(
        utilisateur=request.user,
        role=request.user.role,
        action=action,
        dossier_patient=patient_profile,
        ressource_type=resource_type,
        ressource_id=resource_id,
        ip_address=get_client_ip(request),
    )
    log_security_event(
        event_type=action,
        status="success",
        user=request.user,
        request=request,
        target_patient_id=patient_profile.id,
        resource_type=resource_type,
        resource_id=resource_id,
    )


class LoginView(APIView):
    permission_classes = [AllowAny]
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "login"

    def post(self, request):
        username = request.data.get("username", "").strip()
        password = request.data.get("password", "")
        totp_code = request.data.get("totp_code", "").strip()
        recovery_code = request.data.get("recovery_code", "").strip()

        user = authenticate(request, username=username, password=password)
        if user is None:
            log_security_event(
                event_type="auth_login_failed",
                status="failed",
                request=request,
                details=f"Échec authentification pour username={username}",
            )
            return Response({"detail": "Identifiants invalides."}, status=status.HTTP_401_UNAUTHORIZED)

        if user.role == "medecin" and user.totp_enabled:
            if recovery_code:
                if not user.consume_totp_recovery_code(recovery_code):
                    log_security_event(
                        event_type="auth_totp_failed",
                        status="failed",
                        user=user,
                        request=request,
                        details="Code de récupération invalide ou déjà utilisé",
                    )
                    return Response(
                        {"detail": "Code de récupération invalide ou déjà utilisé."},
                        status=status.HTTP_401_UNAUTHORIZED,
                    )
                log_security_event(
                    event_type="totp_recovery_used",
                    status="success",
                    user=user,
                    request=request,
                )
            elif not totp_code:
                return Response(
                    {"detail": "Code TOTP requis pour les médecins.", "totp_required": True},
                    status=status.HTTP_403_FORBIDDEN,
                )
            else:
                totp = pyotp.TOTP(user.get_totp_secret())
                if not totp.verify(totp_code, valid_window=1):
                    log_security_event(
                        event_type="auth_totp_failed",
                        status="failed",
                        user=user,
                        request=request,
                        details="Code TOTP invalide",
                    )
                    return Response({"detail": "Code TOTP invalide."}, status=status.HTTP_401_UNAUTHORIZED)

        if user.role == "medecin" and not user.totp_enabled:
            refresh = RefreshToken.for_user(user)
            log_security_event(
                event_type="totp_setup_required",
                status="warning",
                user=user,
                request=request,
            )
            return Response(
                {
                    "access": str(refresh.access_token),
                    "refresh": str(refresh),
                    "user": UserSerializer(user).data,
                    "totp_setup_required": True,
                }
            )

        now_hour = datetime.now(timezone.utc).hour
        if user.role == "medecin" and (now_hour < settings.CLINIC_OPEN_HOUR or now_hour >= settings.CLINIC_CLOSE_HOUR):
            log_security_event(
                event_type="medecin_login_off_hours",
                status="warning",
                user=user,
                request=request,
                details=f"Connexion médecin hors horaires ({now_hour}h UTC)",
            )
        else:
            log_security_event(
                event_type="auth_login_success",
                status="success",
                user=user,
                request=request,
            )

        refresh = RefreshToken.for_user(user)
        return Response(
            {
                "access": str(refresh.access_token),
                "refresh": str(refresh),
                "user": UserSerializer(user).data,
                "totp_setup_required": user.role == "medecin" and not user.totp_enabled,
            }
        )


class MeView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        return Response(UserSerializer(request.user).data)


class LogoutView(APIView):
    permission_classes = [IsAuthenticated]
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "login"

    def post(self, request):
        refresh_token = request.data.get("refresh", "").strip()
        if not refresh_token:
            return Response({"detail": "Refresh token requis."}, status=status.HTTP_400_BAD_REQUEST)
        try:
            RefreshToken(refresh_token).blacklist()
        except (TokenError, ValueError):
            return Response({"detail": "Refresh token invalide."}, status=status.HTTP_400_BAD_REQUEST)

        log_security_event(
            event_type="auth_logout_success",
            status="success",
            user=request.user,
            request=request,
        )
        return Response(status=status.HTTP_204_NO_CONTENT)


class TOTPSetupView(APIView):
    permission_classes = [IsMedecinTOTPSetupAllowed]
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "totp"

    def post(self, request):
        user = request.user
        secret = pyotp.random_base32()
        user.set_totp_secret(secret)
        user.totp_enabled = False
        user.save(update_fields=["totp_secret_encrypted", "totp_enabled"])

        uri = pyotp.TOTP(secret).provisioning_uri(name=user.username, issuer_name="Clinique Nouakchott-Rosso")
        img = qrcode.make(uri)
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        qr_b64 = base64.b64encode(buf.getvalue()).decode("ascii")

        return Response({"secret": secret, "otpauth_uri": uri, "qr_code_base64": qr_b64})


class TOTPVerifyView(APIView):
    permission_classes = [IsMedecinTOTPSetupAllowed]
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "totp"

    def post(self, request):
        code = request.data.get("code", "").strip()
        user = request.user
        secret = user.get_totp_secret()
        if not secret:
            return Response({"detail": "TOTP non initialisé."}, status=status.HTTP_400_BAD_REQUEST)
        if pyotp.TOTP(secret).verify(code, valid_window=1):
            user.totp_enabled = True
            user.save(update_fields=["totp_enabled"])
            recovery_codes = user.generate_totp_recovery_codes()
            log_security_event(event_type="totp_enabled", status="success", user=user, request=request)
            return Response({
                "detail": "Authentification à deux facteurs activée.",
                "recovery_codes": recovery_codes,
            })
        return Response({"detail": "Code TOTP invalide."}, status=status.HTTP_400_BAD_REQUEST)


class MedecinListView(APIView):
    permission_classes = [IsTOTPReady]

    def get(self, request):
        medecins = User.objects.filter(role="medecin")
        return Response(UserSerializer(medecins, many=True).data)


class PatientViewSet(viewsets.ReadOnlyModelViewSet):
    serializer_class = PatientProfileSerializer

    def get_queryset(self):
        user = self.request.user
        if user.role in ("admin", "secretaire"):
            return PatientProfile.objects.select_related("user", "medecin_traitant").all()
        if user.role == "medecin":
            return PatientProfile.objects.select_related("user", "medecin_traitant").filter(medecin_traitant=user).distinct()
        if user.role == "patient":
            return PatientProfile.objects.select_related("user", "medecin_traitant").filter(user=user)
        return PatientProfile.objects.none()

    def retrieve(self, request, *args, **kwargs):
        patient = get_object_or_404(PatientProfile, pk=kwargs["pk"])
        if request.user.role != "secretaire" and not enforce_patient_access(request, patient, "patient_profile", patient.id):
            raise PermissionDenied("Accès refusé à ce dossier patient.")
        _record_access(request, patient, "patient_record_viewed", "patient_profile", patient.id)
        return Response(self.get_serializer(patient).data)


class RendezVousViewSet(viewsets.ModelViewSet):
    serializer_class = RendezVousSerializer
    permission_classes = [RendezVousPermission]

    def get_queryset(self):
        user = self.request.user
        if user.role in ("admin", "secretaire"):
            return RendezVous.objects.select_related("patient__user", "medecin").all().order_by("-date_heure")
        if user.role == "medecin":
            return RendezVous.objects.select_related("patient__user", "medecin").filter(medecin=user).order_by("-date_heure")
        if user.role == "patient":
            return RendezVous.objects.select_related("patient__user", "medecin").filter(patient__user=user).order_by("-date_heure")
        return RendezVous.objects.none()

    def perform_create(self, serializer):
        user = self.request.user
        if user.role == "patient":
            patient = get_object_or_404(PatientProfile, user=user)
            rdv = serializer.save(patient=patient)
        else:
            rdv = serializer.save()
        _record_access(self.request, rdv.patient, "rdv_created", "rendez_vous", rdv.id)


class ConsultationViewSet(viewsets.ModelViewSet):
    serializer_class = ConsultationSerializer
    permission_classes = [MedicalRecordWritePermission]

    def get_queryset(self):
        user = self.request.user
        if user.role == "admin":
            return Consultation.objects.select_related("patient__user", "medecin").all().order_by("-date_consultation")
        if user.role == "medecin":
            return Consultation.objects.select_related("patient__user", "medecin").filter(medecin=user).order_by("-date_consultation")
        if user.role == "patient":
            return Consultation.objects.select_related("patient__user", "medecin").filter(patient__user=user).order_by("-date_consultation")
        return Consultation.objects.none()

    def retrieve(self, request, *args, **kwargs):
        consultation = get_object_or_404(Consultation, pk=kwargs["pk"])
        if not enforce_patient_access(request, consultation.patient, "consultation", consultation.id):
            raise PermissionDenied("Accès refusé à cette consultation.")
        _record_access(request, consultation.patient, "consultation_viewed", "consultation", consultation.id)
        return Response(self.get_serializer(consultation).data)

    def list(self, request, *args, **kwargs):
        queryset = self.filter_queryset(self.get_queryset())
        serializer = self.get_serializer(queryset, many=True)
        for consultation in queryset:
            _record_access(
                request,
                consultation.patient,
                "consultation_list_viewed",
                "consultation",
                consultation.id,
            )
        return Response(serializer.data)

    def perform_create(self, serializer):
        if self.request.user.role != "medecin":
            raise PermissionDenied("Seul un médecin peut saisir une consultation.")
        patient = serializer.validated_data["patient"]
        if not enforce_patient_access(self.request, patient, "consultation"):
            raise PermissionDenied("Vous ne pouvez consulter que vos propres patients.")
        consultation = serializer.save(medecin=self.request.user)
        _record_access(self.request, patient, "consultation_created", "consultation", consultation.id)


class OrdonnancePDFView(APIView):
    permission_classes = [IsTOTPReady]

    def get(self, request, pk):
        consultation = get_object_or_404(Consultation, pk=pk)
        if not enforce_patient_access(request, consultation.patient, "ordonnance_pdf", consultation.id):
            raise PermissionDenied("Accès refusé à cette ordonnance.")

        _record_access(request, consultation.patient, "ordonnance_pdf_downloaded", "consultation", consultation.id)

        response = HttpResponse(content_type="application/pdf")
        response["Content-Disposition"] = f'attachment; filename="ordonnance_{consultation.id}.pdf"'

        p = canvas.Canvas(response, pagesize=A4)
        p.setFont("Helvetica-Bold", 16)
        p.drawString(50, 800, "Clinique de Nouakchott & Antenne de Rosso")
        p.setFont("Helvetica", 11)
        p.drawString(50, 775, f"Ordonnance médicale #{consultation.id}")
        p.drawString(50, 755, f"Date : {consultation.date_consultation.strftime('%Y-%m-%d %H:%M')}")
        p.drawString(50, 735, f"Patient : {consultation.patient.user.get_full_name() or consultation.patient.user.username}")
        p.drawString(50, 715, f"Médecin : Dr. {consultation.medecin.get_full_name() or consultation.medecin.username}")
        p.line(50, 700, 545, 700)

        p.setFont("Helvetica-Bold", 12)
        p.drawString(50, 675, "Prescription :")
        p.setFont("Helvetica", 11)
        y = 650
        for line in (consultation.ordonnance_texte or "Aucune prescription.").splitlines():
            p.drawString(55, y, line[:90])
            y -= 18
        p.showPage()
        p.save()
        return response


class ResultatAnalyseViewSet(viewsets.ModelViewSet):
    serializer_class = ResultatAnalyseSerializer
    permission_classes = [MedicalRecordWritePermission]

    def get_queryset(self):
        user = self.request.user
        if user.role == "admin":
            return ResultatAnalyse.objects.select_related("patient__user", "medecin").all().order_by("-cree_le")
        if user.role == "medecin":
            return ResultatAnalyse.objects.select_related("patient__user", "medecin").filter(patient__medecin_traitant=user).order_by("-cree_le")
        if user.role == "patient":
            return ResultatAnalyse.objects.select_related("patient__user", "medecin").filter(patient__user=user).order_by("-cree_le")
        return ResultatAnalyse.objects.none()

    def retrieve(self, request, *args, **kwargs):
        analyse = get_object_or_404(ResultatAnalyse, pk=kwargs["pk"])
        if not enforce_patient_access(request, analyse.patient, "resultat_analyse", analyse.id):
            raise PermissionDenied("Accès refusé à ce résultat d'analyse.")
        _record_access(request, analyse.patient, "analyse_viewed", "resultat_analyse", analyse.id)
        return Response(self.get_serializer(analyse).data)

    def list(self, request, *args, **kwargs):
        queryset = self.filter_queryset(self.get_queryset())
        serializer = self.get_serializer(queryset, many=True)
        for analyse in queryset:
            _record_access(
                request,
                analyse.patient,
                "analyse_list_viewed",
                "resultat_analyse",
                analyse.id,
            )
        return Response(serializer.data)

    def perform_create(self, serializer):
        if self.request.user.role != "medecin":
            raise PermissionDenied("Seul un médecin peut déposer un résultat d'analyse.")
        patient = serializer.validated_data["patient"]
        if not enforce_patient_access(self.request, patient, "resultat_analyse"):
            raise PermissionDenied("Vous ne pouvez déposer des résultats que pour vos patients.")
        analyse = serializer.save(medecin=self.request.user)
        _record_access(self.request, patient, "analyse_uploaded", "resultat_analyse", analyse.id)


class ResultatAnalyseFichierView(APIView):
    permission_classes = [IsTOTPReady]

    def get(self, request, pk):
        analyse = get_object_or_404(ResultatAnalyse, pk=pk)
        if not analyse.fichier:
            raise PermissionDenied("Aucun fichier associé à cette analyse.")
        if not enforce_patient_access(request, analyse.patient, "resultat_analyse_fichier", analyse.id):
            raise PermissionDenied("Accès refusé à ce fichier d'analyse.")

        _record_access(
            request,
            analyse.patient,
            "analyse_file_downloaded",
            "resultat_analyse",
            analyse.id,
        )
        analyse.fichier.open("rb")
        stored_bytes = analyse.fichier.read()
        analyse.fichier.close()

        if analyse.fichier_chiffre:
            try:
                plaintext = decrypt_bytes(stored_bytes)
            except (InvalidTag, ValueError, binascii.Error):
                raise PermissionDenied("Fichier corrompu ou altéré.")
        else:
            plaintext = stored_bytes

        filename = analyse.fichier_original_name or os.path.basename(analyse.fichier.name)
        content_type = analyse.fichier_content_type or "application/octet-stream"
        response = FileResponse(
            io.BytesIO(plaintext),
            as_attachment=True,
            filename=filename,
            content_type=content_type,
        )
        response["X-Content-Type-Options"] = "nosniff"
        return response


class AccessLogViewSet(viewsets.ReadOnlyModelViewSet):
    serializer_class = AccessLogSerializer
    permission_classes = [IsAdminRole]
    queryset = AccessLog.objects.select_related("utilisateur", "dossier_patient__user").all().order_by("-horodatage")
