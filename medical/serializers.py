import os
from io import BytesIO
from django.core.files.uploadedfile import SimpleUploadedFile
from PIL import Image
from rest_framework import serializers
from .models import AccessLog, Consultation, PatientProfile, RendezVous, ResultatAnalyse, User
from .crypto import encrypt_bytes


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

        value.seek(0)
        content = value.read()
        value.seek(0)

        if ext == ".pdf":
            if not content.startswith(b"%PDF-"):
                raise serializers.ValidationError("Le contenu du fichier ne correspond pas à un PDF.")
            dangerous_markers = (b"/JavaScript", b"/JS", b"/Launch", b"/EmbeddedFile", b"/XFA")
            if any(marker in content for marker in dangerous_markers):
                raise serializers.ValidationError("Le PDF contient des éléments potentiellement dangereux.")
            declared_types = ("application/pdf",)
            if getattr(value, "content_type", None) not in declared_types:
                raise serializers.ValidationError("Type MIME PDF incohérent.")

        if ext in (".png", ".jpg", ".jpeg"):
            try:
                image = Image.open(BytesIO(content))
                image.verify()
                actual_format = image.format
            except Exception:
                raise serializers.ValidationError("Le contenu du fichier ne correspond pas à une image valide.")

            if ext == ".png" and actual_format != "PNG":
                raise serializers.ValidationError("Le contenu ne correspond pas à une image PNG.")
            if ext in (".jpg", ".jpeg") and actual_format != "JPEG":
                raise serializers.ValidationError("Le contenu ne correspond pas à une image JPEG.")

            declared_types = (
                "image/png",
                "image/jpeg",
                "image/jpg",
                "image/pjpeg",
            )
            if ext == ".png" and getattr(value, "content_type", None) not in ("image/png",):
                raise serializers.ValidationError("Type MIME PNG incohérent.")
            if ext in (".jpg", ".jpeg") and getattr(value, "content_type", None) not in (
                "image/jpeg",
                "image/jpg",
                "image/pjpeg",
            ):
                raise serializers.ValidationError("Type MIME JPEG incohérent.")

        return value

    def to_representation(self, instance):
        data = super().to_representation(instance)
        data["resultat"] = instance.resultat
        return data

    def create(self, validated_data):
        resultat_plain = validated_data.pop("resultat")
        uploaded_file = validated_data.pop("fichier", None)
        analyse = ResultatAnalyse(**validated_data)
        analyse.resultat = resultat_plain
        if uploaded_file is not None:
            uploaded_file.seek(0)
            original_name = uploaded_file.name
            original_content_type = getattr(uploaded_file, "content_type", "") or "application/octet-stream"
            encrypted_content = encrypt_bytes(uploaded_file.read())
            stored_name = f"{os.path.splitext(original_name)[0]}-{os.urandom(8).hex()}.enc"
            analyse.fichier = SimpleUploadedFile(
                stored_name,
                encrypted_content,
                content_type="application/octet-stream",
            )
            analyse.fichier_original_name = original_name
            analyse.fichier_content_type = original_content_type
            analyse.fichier_chiffre = True
        analyse.save()
        return analyse


class AccessLogSerializer(serializers.ModelSerializer):
    utilisateur_username = serializers.CharField(source="utilisateur.username", read_only=True)

    class Meta:
        model = AccessLog
        fields = [
            "id",
            "utilisateur",
            "utilisateur_username",
            "role",
            "action",
            "dossier_patient",
            "ressource_type",
            "ressource_id",
            "ip_address",
            "horodatage",
            "previous_hash",
            "entry_hash",
        ]
