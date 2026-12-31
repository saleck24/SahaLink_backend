import os

from django.db import migrations, models


def backfill_file_metadata(apps, schema_editor):
    ResultatAnalyse = apps.get_model("medical", "ResultatAnalyse")
    for analyse in ResultatAnalyse.objects.exclude(fichier="").iterator():
        name = os.path.basename(analyse.fichier.name)
        ext = os.path.splitext(name)[1].lower()
        content_type = {
            ".pdf": "application/pdf",
            ".png": "image/png",
            ".jpg": "image/jpeg",
            ".jpeg": "image/jpeg",
        }.get(ext, "application/octet-stream")
        analyse.fichier_original_name = name
        analyse.fichier_content_type = content_type
        analyse.fichier_chiffre = False
        analyse.save(
            update_fields=[
                "fichier_original_name",
                "fichier_content_type",
                "fichier_chiffre",
            ]
        )


def reverse_file_metadata(apps, schema_editor):
    ResultatAnalyse = apps.get_model("medical", "ResultatAnalyse")
    ResultatAnalyse.objects.update(
        fichier_original_name="",
        fichier_content_type="",
        fichier_chiffre=False,
    )


class Migration(migrations.Migration):
    dependencies = [
        ("medical", "0003_user_totp_recovery_codes"),
    ]

    operations = [
        migrations.AddField(
            model_name="resultatanalyse",
            name="fichier_original_name",
            field=models.CharField(blank=True, default="", max_length=255),
        ),
        migrations.AddField(
            model_name="resultatanalyse",
            name="fichier_content_type",
            field=models.CharField(blank=True, default="", max_length=100),
        ),
        migrations.AddField(
            model_name="resultatanalyse",
            name="fichier_chiffre",
            field=models.BooleanField(default=False),
        ),
        migrations.RunPython(backfill_file_metadata, reverse_file_metadata),
    ]
