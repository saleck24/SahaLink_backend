import os
from rest_framework import serializers
from .models import AccessLog, Consultation, PatientProfile, RendezVous, ResultatAnalyse, User


class UserSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = ["id", "username", "first_name", "last_name", "email", "role", "site", "totp_enabled"]


class PatientProfileSerializer(serializers.ModelSerializer):
    username = serializers.CharField(source="user.username", read_only=True)
    full_name = serializers.SerializerMethodField()
    medecin_nom = serializers.SerializerMethodField()

    class Meta:
        model = PatientProfile
        fields = ["id", "user", "username", "full_name", "medecin_traitant", "medecin_nom", "date_naissance", "telephone", "site"]

    def get_full_name(self, obj):
        return f"{obj.user.first_name} {obj.user.last_name}".strip() or obj.user.username

    def get_medecin_nom(self, obj):
        if obj.medecin_traitant:
            return f"Dr. {obj.medecin_traitant.first_name} {obj.medecin_traitant.last_name}".strip()
        return None


class RendezVousSerializer(serializers.ModelSerializer):
    patient_nom = serializers.CharField(source="patient.user.username", read_only=True)
    medecin_nom = serializers.SerializerMethodField()

    class Meta:
        model = RendezVous
        fields = ["id", "patient", "patient_nom", "medecin", "medecin_nom", "site", "date_heure", "motif", "statut", "cree_le"]

    def get_medecin_nom(self, obj):
        return f"{obj.medecin.first_name} {obj.medecin.last_name}".strip() or obj.medecin.username


class ConsultationSerializer(serializers.ModelSerializer):
    diagnostic = serializers.CharField(write_only=False)
    patient_nom = serializers.CharField(source="patient.user.username", read_only=True)
    medecin_nom = serializers.SerializerMethodField()

    class Meta:
        model = Consultation
        fields = ["id", "patient", "patient_nom", "medecin", "medecin_nom", "rendez_vous", "date_consultation", "diagnostic", "ordonnance_texte"]
        read_only_fields = ["medecin", "date_consultation"]

    def get_medecin_nom(self, obj):
        return f"{obj.medecin.first_name} {obj.medecin.last_name}".strip() or obj.medecin.username

    def to_representation(self, instance):
        data = super().to_representation(instance)
        data["diagnostic"] = instance.diagnostic
        return data

    def create(self, validated_data):
        diagnostic_plain = validated_data.pop("diagnostic")
        consultation = Consultation(**validated_data)
        consultation.diagnostic = diagnostic_plain
        consultation.save()
        return consultation


class ResultatAnalyseSerializer(serializers.ModelSerializer):
    resultat = serializers.CharField(write_only=False)
    patient_nom = serializers.CharField(source="patient.user.username", read_only=True)

    class Meta:
        model = ResultatAnalyse
        fields = ["id", "patient", "patient_nom", "medecin", "titre", "resultat", "fichier", "cree_le"]
        read_only_fields = ["medecin", "cree_le"]

    def validate_fichier(self, value):
        if value is None:
            return value
        ext = os.path.splitext(value.name)[1].lower()
        if ext not in [".pdf", ".png", ".jpg", ".jpeg"]:
            raise serializers.ValidationError("Extension non autorisée (PDF, PNG, JPG uniquement).")
        if value.size > 5 * 1024 * 1024:
            raise serializers.ValidationError("Fichier trop volumineux (max 5 Mo).")
        return value

    def to_representation(self, instance):
        data = super().to_representation(instance)
        data["resultat"] = instance.resultat
        return data

    def create(self, validated_data):
        resultat_plain = validated_data.pop("resultat")
        analyse = ResultatAnalyse(**validated_data)
        analyse.resultat = resultat_plain
        analyse.save()
        return analyse


class AccessLogSerializer(serializers.ModelSerializer):
    utilisateur_username = serializers.CharField(source="utilisateur.username", read_only=True)

    class Meta:
        model = AccessLog
        fields = ["id", "utilisateur", "utilisateur_username", "role", "action", "dossier_patient", "ressource_type", "ressource_id", "ip_address", "horodatage"]
