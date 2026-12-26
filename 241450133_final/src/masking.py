"""Hassas verilerin log ve API çıktılarında maskelenmesini sağlar."""

import re


def mask_email(value: str) -> str:
    """E-posta adresinin kullanıcı adını kısmen gizler (ör. a***@ornek.example)."""
    if "@" not in value:
        return "***"
    local, domain = value.split("@", 1)
    if len(local) <= 1:
        masked_local = "*"
    elif len(local) == 2:
        masked_local = f"{local[0]}*"
    else:
        masked_local = f"{local[0]}{'*' * min(len(local) - 2, 4)}{local[-1]}"
    return f"{masked_local}@{domain}"


def mask_phone(value: str) -> str:
    """Telefon numarasının orta hanelerini gizler, yalnızca son 2 haneyi gösterir."""
    digits = re.sub(r"\D", "", value)
    if len(digits) < 4:
        return "***"
    prefix = "+" if value.strip().startswith("+") else ""
    visible_tail = digits[-2:]
    masked_body = "*" * (len(digits) - 2)
    return f"{prefix}{masked_body}{visible_tail}"


def mask_card(value: str) -> str:
    """Kart benzeri numaranın yalnızca son 4 hanesini görünür bırakır."""
    digits = re.sub(r"\D", "", value)
    if len(digits) < 4:
        return "****"
    return f"****-****-****-{digits[-4:]}"


def mask_id_like(value: str) -> str:
    """11 haneli kimlik benzeri örüntünün ilk 2 ve son 2 hanesini bırakır."""
    digits = re.sub(r"\D", "", value)
    if len(digits) < 5:
        return "***********"
    return f"{digits[:2]}{'*' * (len(digits) - 4)}{digits[-2:]}"


def mask_keyword(value: str) -> str:
    """Gizlilik anahtar kelimesini güvenlik logları için kısmen maskeler."""
    cleaned = value.strip()
    if len(cleaned) <= 3:
        return f"{cleaned[0]}**" if cleaned else "***"
    return f"{cleaned[:2]}{'*' * min(len(cleaned) - 3, 5)}{cleaned[-1]}"


def mask_value(finding_type: str, value: str) -> str:
    """Bulgu türüne göre uygun maskeleme fonksiyonunu uygular."""
    dispatch = {
        "EMAIL": mask_email,
        "PHONE": mask_phone,
        "CARD_LIKE": mask_card,
        "ID_LIKE": mask_id_like,
        "SECRET_KEYWORD": mask_keyword,
    }
    func = dispatch.get(finding_type)
    if func is None:
        return "***"
    return func(value)
