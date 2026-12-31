from rest_framework.permissions import BasePermission
from .audit_logging import log_security_event


def can_access_patient_medical_data(user, patient_profile) -> bool:
    """Contrôle d'accès strict par rôle et par propriétaire (anti-IDOR)."""
    if not user or not user.is_authenticated:
        return False
    if user.role == "admin":
        return True
    if user.role == "patient":
        return patient_profile.user_id == user.id
    if user.role == "medecin":
        if patient_profile.medecin_traitant_id == user.id:
            return True
        return patient_profile.rendez_vous.filter(medecin=user).exists()
    return False


def enforce_patient_access(request, patient_profile, resource_type: str, resource_id=None):
    """Vérifie l'accès et journalise tout refus (tentative d'IDOR) pour le SIEM."""
    if not can_access_patient_medical_data(request.user, patient_profile):
        log_security_event(
            event_type="idor_or_access_denied",
            status="denied",
            user=request.user,
            request=request,
            target_patient_id=patient_profile.id,
            resource_type=resource_type,
            resource_id=resource_id,
            details="Tentative d'accès non autorisé à un dossier patient.",
        )
        return False
    return True


class IsMedecin(BasePermission):
    def has_permission(self, request, view):
        return bool(request.user and request.user.is_authenticated and request.user.role == "medecin")


class IsAdminRole(BasePermission):
    def has_permission(self, request, view):
        return bool(request.user and request.user.is_authenticated and request.user.role == "admin")


class IsMedecinOrSecretaireOrAdmin(BasePermission):
    def has_permission(self, request, view):
        return bool(
            request.user
            and request.user.is_authenticated
            and request.user.role in ("medecin", "secretaire", "admin")
        )


class RendezVousPermission(BasePermission):
    def has_permission(self, request, view):
        if not request.user or not request.user.is_authenticated:
            return False
        if request.user.role == "medecin" and not request.user.totp_enabled:
            return False
        if request.method in ("GET", "HEAD", "OPTIONS"):
            return True
        if request.method == "POST":
            return request.user.role in ("patient", "secretaire", "admin")
        return True

    def has_object_permission(self, request, view, obj):
        user = request.user
        if user.role == "medecin" and not user.totp_enabled:
            return False
        if request.method in ("GET", "HEAD", "OPTIONS"):
            if user.role in ("admin", "secretaire"):
                return True
            if user.role == "patient":
                return obj.patient.user_id == user.id
            if user.role == "medecin":
                return obj.medecin_id == user.id
            return False
        if user.role in ("admin", "secretaire"):
            return True
        if user.role == "medecin":
            return obj.medecin_id == user.id
        return False


class MedicalRecordWritePermission(BasePermission):
    def has_permission(self, request, view):
        if not request.user or not request.user.is_authenticated:
            return False
        if request.user.role == "medecin" and not request.user.totp_enabled:
            return False
        if request.method in ("GET", "HEAD", "OPTIONS"):
            return True
        if request.method == "POST":
            return request.user.role == "medecin"
        return True

    def has_object_permission(self, request, view, obj):
        user = request.user
        if user.role == "medecin" and not user.totp_enabled:
            return False
        patient = getattr(obj, "patient", None)
        if not patient:
            return False

        if request.method in ("GET", "HEAD", "OPTIONS"):
            if user.role == "admin":
                return True
            if user.role == "secretaire":
                return False
            return can_access_patient_medical_data(user, patient)

        if request.method in ("PUT", "PATCH", "DELETE"):
            if user.role == "medecin":
                return patient.medecin_traitant_id == user.id
            return False
        return False


class IsTOTPReady(BasePermission):
    def has_permission(self, request, view):
        if not request.user or not request.user.is_authenticated:
            return False
        if request.user.role == "medecin":
            return bool(request.user.totp_enabled)
        return True


class IsMedecinTOTPSetupAllowed(BasePermission):
    def has_permission(self, request, view):
        return bool(
            request.user
            and request.user.is_authenticated
            and request.user.role == "medecin"
            and not request.user.totp_enabled
        )
