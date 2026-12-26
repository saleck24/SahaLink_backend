import json
import logging
from datetime import datetime, timezone

security_logger = logging.getLogger("telemed.security")


def get_client_ip(request) -> str:
    if request is None:
        return "unknown"
    x_forwarded_for = request.META.get("HTTP_X_FORWARDED_FOR")
    if x_forwarded_for:
        return x_forwarded_for.split(",")[0].strip()
    return request.META.get("REMOTE_ADDR", "unknown")


def log_security_event(
    event_type: str,
    status: str = "success",
    user=None,
    request=None,
    target_patient_id=None,
    resource_type: str = "",
    resource_id=None,
    details: str = "",
):
    """
    Émet un journal structuré JSON pour le SIEM Wazuh.
    Ne contient JAMAIS de mot de passe, jeton JWT, secret TOTP ni donnée médicale en clair.
    """
    payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "status": status,
        "user_id": getattr(user, "id", None) if user and getattr(user, "is_authenticated", False) else None,
        "username": getattr(user, "username", None) if user and getattr(user, "is_authenticated", False) else None,
        "role": getattr(user, "role", None) if user and getattr(user, "is_authenticated", False) else None,
        "site": getattr(user, "site", None) if user and getattr(user, "is_authenticated", False) else None,
        "ip_address": get_client_ip(request),
        "target_patient_id": target_patient_id,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "details": details,
    }
    security_logger.info(json.dumps(payload, ensure_ascii=False))
