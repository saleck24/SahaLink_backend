from django.urls import reverse
from django.core.cache import cache
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import override_settings
import pyotp
from PIL import Image
from io import BytesIO
from unittest.mock import patch
from django.core.exceptions import PermissionDenied
from cryptography.exceptions import InvalidTag
import hashlib
import json
from rest_framework import status
from rest_framework.test import APITestCase

from .models import AccessLog, Consultation, PatientProfile, RendezVous, ResultatAnalyse, User
from .crypto import decrypt_field, encrypt_field


class MedicalAccessControlTests(APITestCase):
    def setUp(self):
        cache.clear()
        self.admin = self._create_user("admin_test", "admin")
        self.secretary = self._create_user("sec_test", "secretaire")
        self.doctor_1 = self._create_user("doctor_1", "medecin")
        self.doctor_2 = self._create_user("doctor_2", "medecin")

        self.patient_1 = self._create_user("patient_1", "patient")
        self.patient_2 = self._create_user("patient_2", "patient")
        self.profile_1 = PatientProfile.objects.create(
            user=self.patient_1,
            medecin_traitant=self.doctor_1,
        )
        self.profile_2 = PatientProfile.objects.create(
            user=self.patient_2,
            medecin_traitant=self.doctor_2,
        )

        self.appointment = RendezVous.objects.create(
            patient=self.profile_1,
            medecin=self.doctor_1,
            site="nouakchott",
            date_heure="2030-01-01T10:00:00Z",
            motif="Contrôle",
        )
        self.consultation = Consultation(
            patient=self.profile_1,
            medecin=self.doctor_1,
        )
        self.consultation.diagnostic = "Diagnostic de test"
        self.consultation.save()
        self.analysis = ResultatAnalyse(
            patient=self.profile_1,
            medecin=self.doctor_1,
            titre="Analyse de test",
        )
        self.analysis.resultat = "Résultat de test"
        self.analysis.save()

    def _create_user(self, username, role):
        user = User.objects.create_user(username=username, password="Test@Password123")
        user.role = role
        user.save(update_fields=["role"])
        return user

    def _authenticate(self, user):
        self.client.force_authenticate(user=user)

    def test_patient_cannot_retrieve_another_patient_profile(self):
        self._authenticate(self.patient_1)
        response = self.client.get(reverse("patient-detail", args=[self.profile_2.id]))
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    def test_patient_cannot_retrieve_another_consultation(self):
        other_consultation = Consultation(
            patient=self.profile_2,
            medecin=self.doctor_2,
        )
        other_consultation.diagnostic = "Diagnostic privé"
        other_consultation.save()
        self._authenticate(self.patient_1)
        response = self.client.get(reverse("consultation-detail", args=[other_consultation.id]))
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    def test_patient_cannot_download_another_prescription(self):
        other_consultation = Consultation(
            patient=self.profile_2,
            medecin=self.doctor_2,
        )
        other_consultation.diagnostic = "Diagnostic privé"
        other_consultation.save()
        self._authenticate(self.patient_1)
        response = self.client.get(
            reverse("ordonnance-pdf", args=[other_consultation.id])
        )
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    def test_patient_cannot_retrieve_another_analysis(self):
        other_analysis = ResultatAnalyse(
            patient=self.profile_2,
            medecin=self.doctor_2,
            titre="Analyse privée",
        )
        other_analysis.resultat = "Résultat privé"
        other_analysis.save()
        self._authenticate(self.patient_1)
        response = self.client.get(reverse("analyse-detail", args=[other_analysis.id]))
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    def test_patient_cannot_modify_or_delete_own_consultation(self):
        self._authenticate(self.patient_1)
        detail_url = reverse("consultation-detail", args=[self.consultation.id])

        update_response = self.client.patch(detail_url, {"diagnostic": "Altération"})
        delete_response = self.client.delete(detail_url)

        self.assertEqual(update_response.status_code, status.HTTP_403_FORBIDDEN)
        self.assertEqual(delete_response.status_code, status.HTTP_403_FORBIDDEN)

    def test_patient_cannot_modify_or_delete_own_analysis(self):
        self._authenticate(self.patient_1)
        detail_url = reverse("analyse-detail", args=[self.analysis.id])

        update_response = self.client.patch(detail_url, {"resultat": "Altération"})
        delete_response = self.client.delete(detail_url)

        self.assertEqual(update_response.status_code, status.HTTP_403_FORBIDDEN)
        self.assertEqual(delete_response.status_code, status.HTTP_403_FORBIDDEN)

    def test_doctor_cannot_retrieve_another_doctors_patient_profile(self):
        self._authenticate(self.doctor_2)
        response = self.client.get(reverse("patient-detail", args=[self.profile_1.id]))
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    def test_doctor_cannot_modify_another_doctors_consultation(self):
        self._authenticate(self.doctor_2)
        detail_url = reverse("consultation-detail", args=[self.consultation.id])
        response = self.client.patch(detail_url, {"diagnostic": "Altération"})
        self.assertIn(response.status_code, (status.HTTP_403_FORBIDDEN, status.HTTP_404_NOT_FOUND))

    def test_doctor_cannot_modify_another_doctors_analysis(self):
        self._authenticate(self.doctor_2)
        detail_url = reverse("analyse-detail", args=[self.analysis.id])
        response = self.client.patch(detail_url, {"resultat": "Altération"})
        self.assertIn(response.status_code, (status.HTTP_403_FORBIDDEN, status.HTTP_404_NOT_FOUND))

    def test_secretary_cannot_retrieve_consultation(self):
        self._authenticate(self.secretary)
        response = self.client.get(
            reverse("consultation-detail", args=[self.consultation.id])
        )
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    def test_secretary_cannot_create_consultation(self):
        self._authenticate(self.secretary)
        response = self.client.post(
            reverse("consultation-list"),
            {
                "patient": self.profile_1.id,
                "diagnostic": "Interdit",
            },
            format="json",
        )
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    def test_disabled_doctor_login_returns_setup_session_only(self):
        response = self.client.post(
            reverse("login"),
            {"username": self.doctor_1.username, "password": "Test@Password123"},
            format="json",
        )
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertTrue(response.data["totp_setup_required"])
        self.assertIn("access", response.data)

    def test_disabled_doctor_cannot_access_medical_data_before_totp_setup(self):
        login_response = self.client.post(
            reverse("login"),
            {"username": self.doctor_1.username, "password": "Test@Password123"},
            format="json",
        )
        self.client.credentials(
            HTTP_AUTHORIZATION=f"Bearer {login_response.data['access']}"
        )
        response = self.client.get(reverse("consultation-list"))
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    def test_non_doctor_cannot_use_totp_setup_or_verify(self):
        self._authenticate(self.patient_1)
        setup_response = self.client.post(reverse("totp-setup"))
        verify_response = self.client.post(reverse("totp-verify"), {"code": "123456"})
        self.assertEqual(setup_response.status_code, status.HTTP_403_FORBIDDEN)
        self.assertEqual(verify_response.status_code, status.HTTP_403_FORBIDDEN)

    def test_secretary_cannot_use_totp_setup_or_verify(self):
        self._authenticate(self.secretary)
        setup_response = self.client.post(reverse("totp-setup"))
        verify_response = self.client.post(reverse("totp-verify"), {"code": "123456"})
        self.assertEqual(setup_response.status_code, status.HTTP_403_FORBIDDEN)
        self.assertEqual(verify_response.status_code, status.HTTP_403_FORBIDDEN)

    def test_doctor_can_activate_totp_then_access_medical_data(self):
        login_response = self.client.post(
            reverse("login"),
            {"username": self.doctor_1.username, "password": "Test@Password123"},
            format="json",
        )
        self.client.credentials(
            HTTP_AUTHORIZATION=f"Bearer {login_response.data['access']}"
        )

        setup_response = self.client.post(reverse("totp-setup"))
        self.assertEqual(setup_response.status_code, status.HTTP_200_OK)
        secret = pyotp.random_base32()
        self.doctor_1.refresh_from_db()
        secret = self.doctor_1.get_totp_secret()
        code = pyotp.TOTP(secret).now()

        verify_response = self.client.post(
            reverse("totp-verify"),
            {"code": code},
            format="json",
        )
        self.assertEqual(verify_response.status_code, status.HTTP_200_OK)
        self.doctor_1.refresh_from_db()
        self.assertTrue(self.doctor_1.totp_enabled)

        response = self.client.get(reverse("consultation-list"))
        self.assertEqual(response.status_code, status.HTTP_200_OK)

    def test_enabled_doctor_requires_totp_for_login(self):
        self.doctor_1.set_totp_secret(pyotp.random_base32())
        self.doctor_1.totp_enabled = True
        self.doctor_1.save(update_fields=["totp_secret_encrypted", "totp_enabled"])

        missing_response = self.client.post(
            reverse("login"),
            {"username": self.doctor_1.username, "password": "Test@Password123"},
            format="json",
        )
        self.assertEqual(missing_response.status_code, status.HTTP_403_FORBIDDEN)
        self.assertTrue(missing_response.data["totp_required"])

        invalid_response = self.client.post(
            reverse("login"),
            {
                "username": self.doctor_1.username,
                "password": "Test@Password123",
                "totp_code": "000000",
            },
            format="json",
        )
        self.assertEqual(invalid_response.status_code, status.HTTP_401_UNAUTHORIZED)

        valid_code = pyotp.TOTP(self.doctor_1.get_totp_secret()).now()
        valid_response = self.client.post(
            reverse("login"),
            {
                "username": self.doctor_1.username,
                "password": "Test@Password123",
                "totp_code": valid_code,
            },
            format="json",
        )
        self.assertEqual(valid_response.status_code, status.HTTP_200_OK)
        self.assertIn("access", valid_response.data)

    def test_recovery_code_is_single_use_and_prevents_replay(self):
        login_response = self.client.post(
            reverse("login"),
            {"username": self.doctor_1.username, "password": "Test@Password123"},
            format="json",
        )
        self.client.credentials(
            HTTP_AUTHORIZATION=f"Bearer {login_response.data['access']}"
        )
        setup_response = self.client.post(reverse("totp-setup"))
        self.assertEqual(setup_response.status_code, status.HTTP_200_OK)
        self.doctor_1.refresh_from_db()
        secret = self.doctor_1.get_totp_secret()

        verify_response = self.client.post(
            reverse("totp-verify"),
            {"code": pyotp.TOTP(secret).now()},
            format="json",
        )
        self.assertEqual(verify_response.status_code, status.HTTP_200_OK)
        recovery_codes = verify_response.data["recovery_codes"]
        self.assertEqual(len(recovery_codes), 10)

        self.client.credentials()
        wrong_response = self.client.post(
            reverse("login"),
            {
                "username": self.doctor_1.username,
                "password": "Test@Password123",
                "recovery_code": "INVALIDE-000000",
            },
            format="json",
        )
        self.assertEqual(wrong_response.status_code, status.HTTP_401_UNAUTHORIZED)

        valid_response = self.client.post(
            reverse("login"),
            {
                "username": self.doctor_1.username,
                "password": "Test@Password123",
                "recovery_code": recovery_codes[0],
            },
            format="json",
        )
        self.assertEqual(valid_response.status_code, status.HTTP_200_OK)

        replay_response = self.client.post(
            reverse("login"),
            {
                "username": self.doctor_1.username,
                "password": "Test@Password123",
                "recovery_code": recovery_codes[0],
            },
            format="json",
        )
        self.assertEqual(replay_response.status_code, status.HTTP_401_UNAUTHORIZED)

    def _png_upload(self, name="test.png"):
        content = BytesIO()
        Image.new("RGB", (1, 1), color="white").save(content, format="PNG")
        return SimpleUploadedFile(
            name,
            content.getvalue(),
            content_type="image/png",
        )

    def test_doctor_can_upload_valid_png_for_owned_patient(self):
        self.doctor_1.totp_enabled = True
        self.doctor_1.save(update_fields=["totp_enabled"])
        self._authenticate(self.doctor_1)
        response = self.client.post(
            reverse("analyse-list"),
            {
                "patient": self.profile_1.id,
                "titre": "Analyse PNG",
                "resultat": "Résultat PNG",
                "fichier": self._png_upload(),
            },
            format="multipart",
        )
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)

    def test_malicious_executable_disguised_as_pdf_is_rejected(self):
        self.doctor_1.totp_enabled = True
        self.doctor_1.save(update_fields=["totp_enabled"])
        self._authenticate(self.doctor_1)
        malicious = SimpleUploadedFile(
            "document.pdf",
            b"MZ\x90\x00\x03\x00\x00\x00",
            content_type="application/pdf",
        )
        response = self.client.post(
            reverse("analyse-list"),
            {
                "patient": self.profile_1.id,
                "titre": "Fichier malveillant",
                "resultat": "Doit être refusé",
                "fichier": malicious,
            },
            format="multipart",
        )
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_extension_mime_mismatch_is_rejected(self):
        self.doctor_1.totp_enabled = True
        self.doctor_1.save(update_fields=["totp_enabled"])
        self._authenticate(self.doctor_1)
        mismatched = SimpleUploadedFile(
            "document.png",
            b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF",
            content_type="application/pdf",
        )
        response = self.client.post(
            reverse("analyse-list"),
            {
                "patient": self.profile_1.id,
                "titre": "MIME incohérent",
                "resultat": "Doit être refusé",
                "fichier": mismatched,
            },
            format="multipart",
        )
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_patient_cannot_download_another_patients_analysis_file(self):
        self.analysis.fichier.save(
            "test.png",
            self._png_upload(),
            save=True,
        )
        self._authenticate(self.patient_2)
        response = self.client.get(
            reverse("analyse-fichier", args=[self.analysis.id])
        )
        self.assertIn(
            response.status_code,
            (status.HTTP_403_FORBIDDEN, status.HTTP_404_NOT_FOUND),
        )

    def test_analysis_file_is_encrypted_at_rest_and_decrypted_on_authorized_download(self):
        self.doctor_1.totp_enabled = True
        self.doctor_1.save(update_fields=["totp_enabled"])
        self._authenticate(self.doctor_1)

        upload_response = self.client.post(
            reverse("analyse-list"),
            {
                "patient": self.profile_1.id,
                "titre": "Analyse chiffrée",
                "resultat": "Résultat chiffré",
                "fichier": self._png_upload("resultat.png"),
            },
            format="multipart",
        )
        self.assertEqual(upload_response.status_code, status.HTTP_201_CREATED)
        analyse = ResultatAnalyse.objects.get(titre="Analyse chiffrée")
        analyse.refresh_from_db()
        self.assertTrue(analyse.fichier_chiffre)

        with analyse.fichier.open("rb") as stored_file:
            stored_bytes = stored_file.read()
        self.assertFalse(stored_bytes.startswith(b"\x89PNG\r\n\x1a\n"))

        self._authenticate(self.patient_1)
        download_response = self.client.get(
            reverse("analyse-fichier", args=[analyse.id])
        )
        self.assertEqual(download_response.status_code, status.HTTP_200_OK)
        downloaded_bytes = b"".join(download_response.streaming_content)
        self.assertTrue(downloaded_bytes.startswith(b"\x89PNG\r\n\x1a\n"))

    def test_tampered_encrypted_analysis_file_is_rejected(self):
        self.doctor_1.totp_enabled = True
        self.doctor_1.save(update_fields=["totp_enabled"])
        self._authenticate(self.doctor_1)
        upload_response = self.client.post(
            reverse("analyse-list"),
            {
                "patient": self.profile_1.id,
                "titre": "Analyse altérée",
                "resultat": "Résultat",
                "fichier": self._png_upload("alteree.png"),
            },
            format="multipart",
        )
        self.assertEqual(upload_response.status_code, status.HTTP_201_CREATED)
        analyse = ResultatAnalyse.objects.get(titre="Analyse altérée")
        analyse.fichier.open("rb")
        stored_path = analyse.fichier.path
        analyse.fichier.close()
        with open(stored_path, "r+b") as stored_file:
            stored_file.seek(-1, 2)
            last = stored_file.read(1)
            stored_file.seek(-1, 2)
            stored_file.write(b"A" if last != b"A" else b"B")

        self._authenticate(self.patient_1)
        download_response = self.client.get(
            reverse("analyse-fichier", args=[analyse.id])
        )
        self.assertIn(
            download_response.status_code,
            (status.HTTP_403_FORBIDDEN, status.HTTP_500_INTERNAL_SERVER_ERROR),
        )

    def test_access_log_entries_form_integrity_chain(self):
        first = AccessLog.objects.create(
            utilisateur=self.patient_1,
            role="patient",
            action="first_action",
            dossier_patient=self.profile_1,
        )
        second = AccessLog.objects.create(
            utilisateur=self.patient_1,
            role="patient",
            action="second_action",
            dossier_patient=self.profile_1,
        )

        self.assertEqual(first.previous_hash, "")
        self.assertTrue(first.entry_hash)
        self.assertEqual(second.previous_hash, first.entry_hash)
        self.assertTrue(second.entry_hash)

        first_payload = {
            "utilisateur_id": first.utilisateur_id,
            "role": first.role,
            "action": first.action,
            "dossier_patient_id": first.dossier_patient_id,
            "ressource_type": first.ressource_type,
            "ressource_id": first.ressource_id,
            "ip_address": first.ip_address,
            "previous_hash": "",
        }
        first_expected = hashlib.sha256(
            json.dumps(first_payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        self.assertEqual(first.entry_hash, first_expected)

        second_payload = {
            "utilisateur_id": second.utilisateur_id,
            "role": second.role,
            "action": second.action,
            "dossier_patient_id": second.dossier_patient_id,
            "ressource_type": second.ressource_type,
            "ressource_id": second.ressource_id,
            "ip_address": second.ip_address,
            "previous_hash": first.entry_hash,
        }
        second_expected = hashlib.sha256(
            json.dumps(second_payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        self.assertEqual(second.entry_hash, second_expected)

    def test_consultation_list_logs_each_returned_consultation(self):
        self._authenticate(self.patient_1)
        before_count = AccessLog.objects.count()
        response = self.client.get(reverse("consultation-list"))

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(AccessLog.objects.count(), before_count + 1)
        log = AccessLog.objects.latest("id")
        self.assertEqual(log.utilisateur, self.patient_1)
        self.assertEqual(log.role, "patient")
        self.assertEqual(log.action, "consultation_list_viewed")
        self.assertEqual(log.dossier_patient, self.profile_1)
        self.assertEqual(log.ressource_type, "consultation")
        self.assertEqual(log.ressource_id, self.consultation.id)

    def test_analysis_list_logs_each_returned_analysis(self):
        self._authenticate(self.patient_1)
        before_count = AccessLog.objects.count()
        response = self.client.get(reverse("analyse-list"))

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(AccessLog.objects.count(), before_count + 1)
        log = AccessLog.objects.latest("id")
        self.assertEqual(log.utilisateur, self.patient_1)
        self.assertEqual(log.role, "patient")
        self.assertEqual(log.action, "analyse_list_viewed")
        self.assertEqual(log.dossier_patient, self.profile_1)
        self.assertEqual(log.ressource_type, "resultat_analyse")
        self.assertEqual(log.ressource_id, self.analysis.id)

    def test_access_log_instance_and_queryset_updates_are_blocked(self):
        log = AccessLog.objects.create(
            utilisateur=self.admin,
            role="admin",
            action="admin_view",
        )

        with self.assertRaises(PermissionDenied):
            log.action = "altered"
            log.save()

        with self.assertRaises(PermissionDenied):
            AccessLog.objects.filter(pk=log.pk).update(action="altered")

    def test_access_log_delete_and_tamper_event_are_blocked(self):
        log = AccessLog.objects.create(
            utilisateur=self.admin,
            role="admin",
            action="admin_view",
        )

        with patch("medical.audit_logging.log_security_event") as mocked_log:
            with self.assertRaises(PermissionDenied):
                log.delete()

            with self.assertRaises(PermissionDenied):
                AccessLog.objects.filter(pk=log.pk).delete()

        tamper_events = [
            call
            for call in mocked_log.call_args_list
            if call.kwargs.get("event_type") == "access_log_tamper_attempt"
        ]
        self.assertGreaterEqual(len(tamper_events), 1)

    def test_aes_gcm_round_trip_and_unique_nonce(self):
        first = encrypt_field("Donnée médicale sensible")
        second = encrypt_field("Donnée médicale sensible")

        self.assertNotEqual(first, second)
        self.assertEqual(decrypt_field(first), "Donnée médicale sensible")
        self.assertEqual(decrypt_field(second), "Donnée médicale sensible")

    def test_aes_gcm_rejects_tampered_ciphertext(self):
        ciphertext = encrypt_field("Diagnostic confidentiel")
        tampered = ciphertext[:-1] + (
            "A" if ciphertext[-1] != "A" else "B"
        )

        with self.assertRaises(InvalidTag):
            decrypt_field(tampered)

    @override_settings(FIELD_ENCRYPTION_KEY="")
    def test_aes_gcm_rejects_missing_key(self):
        with self.assertRaises(ValueError):
            encrypt_field("Test")

    @override_settings(FIELD_ENCRYPTION_KEY="c2hvcnQ=")
    def test_aes_gcm_rejects_invalid_key_length(self):
        with self.assertRaises(ValueError):
            encrypt_field("Test")

    def test_medical_models_store_sensitive_fields_encrypted(self):
        self.assertNotEqual(
            self.consultation.diagnostic_chiffre,
            "Diagnostic de test",
        )
        self.assertEqual(self.consultation.diagnostic, "Diagnostic de test")
        self.assertNotEqual(
            self.analysis.resultat_chiffre,
            "Résultat de test",
        )
        self.assertEqual(self.analysis.resultat, "Résultat de test")

    def test_totp_secret_is_stored_encrypted(self):
        secret = pyotp.random_base32()
        self.doctor_1.set_totp_secret(secret)
        self.doctor_1.save(update_fields=["totp_secret_encrypted"])
        self.doctor_1.refresh_from_db()

        self.assertNotEqual(self.doctor_1.totp_secret_encrypted, secret)
        self.assertEqual(self.doctor_1.get_totp_secret(), secret)

    def test_logout_blacklists_refresh_token(self):
        login_response = self.client.post(
            reverse("login"),
            {"username": self.patient_1.username, "password": "Test@Password123"},
            format="json",
        )
        self.assertEqual(login_response.status_code, status.HTTP_200_OK)
        refresh_token = login_response.data["refresh"]
        self.client.credentials(
            HTTP_AUTHORIZATION=f"Bearer {login_response.data['access']}"
        )

        logout_response = self.client.post(
            reverse("logout"),
            {"refresh": refresh_token},
            format="json",
        )
        self.assertEqual(logout_response.status_code, status.HTTP_204_NO_CONTENT)

        refresh_response = self.client.post(
            reverse("token_refresh"),
            {"refresh": refresh_token},
            format="json",
        )
        self.assertIn(
            refresh_response.status_code,
            (status.HTTP_401_UNAUTHORIZED, status.HTTP_400_BAD_REQUEST),
        )
