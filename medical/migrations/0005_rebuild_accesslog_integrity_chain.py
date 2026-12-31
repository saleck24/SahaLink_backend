import hashlib
import json

from django.db import migrations


def rebuild_access_log_hashes(apps, schema_editor):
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


def noop(apps, schema_editor):
    pass


class Migration(migrations.Migration):
    dependencies = [
        ("medical", "0004_resultatanalyse_file_encryption_fields"),
    ]

    operations = [
        migrations.RunPython(rebuild_access_log_hashes, noop),
    ]
