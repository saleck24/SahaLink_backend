from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("medical", "0002_accesslog_integrity_fields"),
    ]

    operations = [
        migrations.AddField(
            model_name="user",
            name="totp_recovery_codes_hashed",
            field=models.TextField(blank=True, default=""),
        ),
    ]
