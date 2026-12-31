import os
import uuid
import hashlib
import json
import secrets
from django.contrib.auth.models import AbstractUser
from django.contrib.auth.hashers import check_password, make_password
from django.core.exceptions import PermissionDenied
from django.db import models
from .crypto import decrypt_field, encrypt_field


class User(AbstractUser):
    ROLE_CHOICES = [
        ("patient", "Patient"),
        ("medecin", "Médecin"),
        ("secretaire", "Secrétaire"),
        ("admin", "Administrateur"),
    ]
    SITE_CHOICES = [
        ("nouakchott", "Clinique de Nouakchott"),
        ("rosso", "Antenne de Rosso"),
    ]

    role = models.CharField(max_length=20, choices=ROLE_CHOICES, default="patient")
    site = models.CharField(max_length=20, choices=SITE_CHOICES, default="nouakchott")
    totp_secret_encrypted = models.TextField(blank=True, default="")
    totp_enabled = models.BooleanField(default=False)
    totp_recovery_codes_hashed = models.TextField(blank=True, default="")

    def set_totp_secret(self, secret: str):
        self.totp_secret_encrypted = encrypt_field(secret)

    def get_totp_secret(self) -> str:
        return decrypt_field(self.totp_secret_encrypted)

    def generate_totp_recovery_codes(self, count=10):
        plain_codes = [f"SL-{secrets.token_hex(5).upper()}" for _ in range(count)]
        self.totp_recovery_codes_hashed = json.dumps(
            [make_password(code) for code in plain_codes],
            ensure_ascii=False,
        )
        self.save(update_fields=["totp_recovery_codes_hashed"])
        return plain_codes

    def consume_totp_recovery_code(self, code: str) -> bool:
        if not code:
            return False
        try:
            hashed_codes = json.loads(self.totp_recovery_codes_hashed or "[]")
        except json.JSONDecodeError:
            return False

        for index, hashed_code in enumerate(hashed_codes):
            if check_password(code, hashed_code):
                hashed_codes.pop(index)
                self.totp_recovery_codes_hashed = json.dumps(
                    hashed_codes,
                    ensure_ascii=False,
                )
                self.save(update_fields=["totp_recovery_codes_hashed"])
                return True
        return False


class PatientProfile(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name="patient_profile")
    medecin_traitant = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="patients_suivis",
        limit_choices_to={"role": "medecin"},
    )
    date_naissance = models.DateField(null=True, blank=True)
    telephone = models.CharField(max_length=30, blank=True, default="")
    site = models.CharField(max_length=20, choices=User.SITE_CHOICES, default="nouakchott")

    def __str__(self):
        return f"Dossier Patient #{self.id} ({self.user.username})"


class RendezVous(models.Model):
    STATUT_CHOICES = [
        ("planifie", "Planifié"),
        ("termine", "Terminé"),
        ("annule", "Annulé"),
    ]
    patient = models.ForeignKey(PatientProfile, on_delete=models.CASCADE, related_name="rendez_vous")
    medecin = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name="rendez_vous_medecin",
        limit_choices_to={"role": "medecin"},
    )
    site = models.CharField(max_length=20, choices=User.SITE_CHOICES, default="nouakchott")
    date_heure = models.DateTimeField()
    motif = models.CharField(max_length=255)
    statut = models.CharField(max_length=20, choices=STATUT_CHOICES, default="planifie")
    cree_le = models.DateTimeField(auto_now_add=True)


class Consultation(models.Model):
    patient = models.ForeignKey(PatientProfile, on_delete=models.CASCADE, related_name="consultations")
    medecin = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name="consultations_medecin",
        limit_choices_to={"role": "medecin"},
    )
    rendez_vous = models.OneToOneField(RendezVous, on_delete=models.SET_NULL, null=True, blank=True)
    date_consultation = models.DateTimeField(auto_now_add=True)
    diagnostic_chiffre = models.TextField()
    ordonnance_texte = models.TextField(blank=True, default="")

    @property
    def diagnostic(self) -> str:
        return decrypt_field(self.diagnostic_chiffre)

    @diagnostic.setter
    def diagnostic(self, value: str):
        self.diagnostic_chiffre = encrypt_field(value)


def analyse_upload_path(instance, filename):
    ext = os.path.splitext(filename)[1].lower()
    return f"analyses/{instance.patient_id}/{uuid.uuid4().hex}{ext}"


class ResultatAnalyse(models.Model):
    patient = models.ForeignKey(PatientProfile, on_delete=models.CASCADE, related_name="analyses")
    medecin = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        related_name="analyses_deposees",
        limit_choices_to={"role": "medecin"},
    )
    titre = models.CharField(max_length=200)
    resultat_chiffre = models.TextField()
    fichier = models.FileField(upload_to=analyse_upload_path, null=True, blank=True)
    fichier_original_name = models.CharField(max_length=255, blank=True, default="")
    fichier_content_type = models.CharField(max_length=100, blank=True, default="")
    fichier_chiffre = models.BooleanField(default=False)
    cree_le = models.DateTimeField(auto_now_add=True)

    @property
    def resultat(self) -> str:
        return decrypt_field(self.resultat_chiffre)

    @resultat.setter
    def resultat(self, value: str):
        self.resultat_chiffre = encrypt_field(value)


class AccessLogQuerySet(models.QuerySet):
    def _log_tamper_attempt(self):
        from .audit_logging import log_security_event

        log_security_event(
            event_type="access_log_tamper_attempt",
            status="denied",
            details="Tentative de modification ou suppression bloquée du journal d'accès.",
        )

    def update(self, **kwargs):
        self._log_tamper_attempt()
        raise PermissionDenied("Modification du journal d'accès interdite.")

    def delete(self):
        self._log_tamper_attempt()
        raise PermissionDenied("Suppression du journal d'accès interdite.")

    def bulk_create(self, objs, **kwargs):
        self._log_tamper_attempt()
        raise PermissionDenied("Création groupée dans le journal d'accès interdite.")


class AccessLogManager(models.Manager):
    def get_queryset(self):
        return AccessLogQuerySet(self.model, using=self._db)


class AccessLog(models.Model):
    """Journal d'accès immuable : qui a consulté quel dossier, et quand."""
    utilisateur = models.ForeignKey(User, on_delete=models.SET_NULL, null=True)
    role = models.CharField(max_length=20)
    action = models.CharField(max_length=80)
    dossier_patient = models.ForeignKey(PatientProfile, on_delete=models.SET_NULL, null=True, blank=True)
    ressource_type = models.CharField(max_length=50, blank=True, default="")
    ressource_id = models.IntegerField(null=True, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    horodatage = models.DateTimeField(auto_now_add=True)
    previous_hash = models.CharField(max_length=64, blank=True, default="")
    entry_hash = models.CharField(max_length=64, blank=True, default="")

    objects = AccessLogManager()

    def _log_tamper_attempt(self):
        from .audit_logging import log_security_event

        log_security_event(
            event_type="access_log_tamper_attempt",
            status="denied",
            details="Tentative de modification ou suppression bloquée du journal d'accès.",
        )

    def _compute_entry_hash(self):
        previous_hash = (
            type(self).objects.order_by("-id").values_list("entry_hash", flat=True).first()
            or ""
        )
        payload = {
            "utilisateur_id": self.utilisateur_id,
            "role": self.role,
            "action": self.action,
            "dossier_patient_id": self.dossier_patient_id,
            "ressource_type": self.ressource_type,
            "ressource_id": self.ressource_id,
            "ip_address": self.ip_address,
            "previous_hash": previous_hash,
        }
        canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
        self.previous_hash = previous_hash
        self.entry_hash = hashlib.sha256(canonical).hexdigest()

    def save(self, *args, **kwargs):
        if self.pk is not None:
            self._log_tamper_attempt()
            raise PermissionDenied("Modification du journal d'accès interdite.")
        if not self.entry_hash:
            self._compute_entry_hash()
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        self._log_tamper_attempt()
        raise PermissionDenied("Suppression du journal d'accès interdite.")
