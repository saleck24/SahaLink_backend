import os
import uuid
from django.contrib.auth.models import AbstractUser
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

    def set_totp_secret(self, secret: str):
        self.totp_secret_encrypted = encrypt_field(secret)

    def get_totp_secret(self) -> str:
        return decrypt_field(self.totp_secret_encrypted)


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
    cree_le = models.DateTimeField(auto_now_add=True)

    @property
    def resultat(self) -> str:
        return decrypt_field(self.resultat_chiffre)

    @resultat.setter
    def resultat(self, value: str):
        self.resultat_chiffre = encrypt_field(value)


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

    def save(self, *args, **kwargs):
        if self.pk is not None:
            raise PermissionDenied("Modification du journal d'accès interdite.")
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise PermissionDenied("Suppression du journal d'accès interdite.")
