import hashlib
import json

from django.db import migrations, models


def backfill_access_log_hashes(apps, schema_editor):
    AccessLog = apps.get_model("medical", "AccessLog")
    previous_hash = ""

    for entry in AccessLog.objects.order_by("id").iterator():
        payload = {
            "utilisateur_id": entry.utilisateur_id,
            "role": entry.role,
            "action": entry.action,
            "dossier_patient_id": entry.dossier_patient_id,
            "ressource_type": entry.ressource_type,
            "ressource_id": entry.ressource_id,
            "ip_address": entry.ip_address,
            "previous_hash": previous_hash,
        }
        canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
        entry.previous_hash = previous_hash
        entry.entry_hash = hashlib.sha256(canonical).hexdigest()
        entry.save(update_fields=["previous_hash", "entry_hash"])
        previous_hash = entry.entry_hash


def reverse_access_log_hashes(apps, schema_editor):
    AccessLog = apps.get_model("medical", "AccessLog")
    AccessLog.objects.update(previous_hash="", entry_hash="")


class Migration(migrations.Migration):
    dependencies = [
        ("medical", "0001_initial"),
    ]

    operations = [
        migrations.AddField(
            model_name="accesslog",
            name="entry_hash",
            field=models.CharField(blank=True, default="", max_length=64),
        ),
        migrations.AddField(
            model_name="accesslog",
            name="previous_hash",
            field=models.CharField(blank=True, default="", max_length=64),
        ),
        migrations.RunPython(backfill_access_log_hashes, reverse_access_log_hashes),
    ]
