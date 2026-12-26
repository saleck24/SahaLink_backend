from django.core.management.base import BaseCommand
from medical.models import Consultation, PatientProfile, RendezVous, ResultatAnalyse, User
from django.utils import timezone


class Command(BaseCommand):
    help = "Crée des utilisateurs et données de démonstration pour la clinique Nouakchott / Rosso."

    def handle(self, *args, **options):
        admin, _ = User.objects.get_or_create(
            username="admin",
            defaults={"role": "admin", "site": "nouakchott", "is_staff": True, "is_superuser": True, "first_name": "Admin", "last_name": "SI"},
        )
        admin.set_password("Admin@Nouakchott2026!")
        admin.save()

        med_nktt, _ = User.objects.get_or_create(
            username="dr.diallo",
            defaults={"role": "medecin", "site": "nouakchott", "first_name": "Mamadou", "last_name": "Diallo"},
        )
        med_nktt.set_password("Medecin@Nktt2026!")
        med_nktt.save()

        med_rosso, _ = User.objects.get_or_create(
            username="dr.mint",
            defaults={"role": "medecin", "site": "rosso", "first_name": "Aicha", "last_name": "Mint"},
        )
        med_rosso.set_password("Medecin@Rosso2026!")
        med_rosso.save()

        sec, _ = User.objects.get_or_create(
            username="sec.fatima",
            defaults={"role": "secretaire", "site": "nouakchott", "first_name": "Fatima", "last_name": "Sall"},
        )
        sec.set_password("Secretaire@2026!")
        sec.save()

        pat1_user, _ = User.objects.get_or_create(
            username="patient1",
            defaults={"role": "patient", "site": "nouakchott", "first_name": "Sidi", "last_name": "Ould"},
        )
        pat1_user.set_password("Patient1@2026!")
        pat1_user.save()
        pat1, _ = PatientProfile.objects.get_or_create(
            user=pat1_user,
            defaults={"medecin_traitant": med_nktt, "telephone": "+222 22 00 00 01", "site": "nouakchott"},
        )

        pat2_user, _ = User.objects.get_or_create(
            username="patient2",
            defaults={"role": "patient", "site": "rosso", "first_name": "Mariem", "last_name": "Ba"},
        )
        pat2_user.set_password("Patient2@2026!")
        pat2_user.save()
        pat2, _ = PatientProfile.objects.get_or_create(
            user=pat2_user,
            defaults={"medecin_traitant": med_rosso, "telephone": "+222 22 00 00 02", "site": "rosso"},
        )

        if not Consultation.objects.exists():
            rdv = RendezVous.objects.create(
                patient=pat1,
                medecin=med_nktt,
                site="nouakchott",
                date_heure=timezone.now(),
                motif="Suivi tension artérielle",
                statut="termine",
            )
            c = Consultation(
                patient=pat1,
                medecin=med_nktt,
                rendez_vous=rdv,
                ordonnance_texte="Amlodipine 5mg : 1 comprimé le matin pendant 30 jours.\nContrôle tensionnel dans 1 mois.",
            )
            c.diagnostic = "Hypertension artérielle légère bien contrôlée."
            c.save()

            a = ResultatAnalyse(patient=pat1, medecin=med_nktt, titre="Bilan sanguin complet")
            a.resultat = "Glycémie à jeun : 0.92 g/L (normal). Créatinine : 9 mg/L (normal)."
            a.save()

        self.stdout.write(self.style.SUCCESS("Données de démonstration initialisées avec succès."))
