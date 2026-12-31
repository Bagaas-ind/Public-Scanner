"""Consent-based phone exposure checks; no reliable free exact-match source is integrated."""
import re


def normalize_phone(phone: str, default_country: str = "ID") -> str:
    """Normalize common Indonesian phone formats to E.164-style +62."""
    if not isinstance(phone, str):
        raise ValueError("Nomor harus berupa teks.")

    value = re.sub(r"[\s().-]", "", phone.strip())
    if not re.fullmatch(r"\+?[0-9]{8,15}", value):
        raise ValueError("Nomor tidak valid. Gunakan format 08..., 62..., atau +62....")

    if not isinstance(default_country, str) or not re.fullmatch(r"[A-Za-z]{2}", default_country):
        raise ValueError("Kode negara harus berupa kode dua huruf.")

    default_country = default_country.upper()
    if default_country == "ID":
        if value.startswith("08"):
            value = "+62" + value[1:]
        elif value.startswith("8"):
            value = "+62" + value
        elif value.startswith("62"):
            value = "+" + value
        elif not value.startswith("+"):
            raise ValueError("Gunakan nomor Indonesia 08..., 62..., atau +62....")

        if value.startswith("+620"):
            raise ValueError("Setelah kode negara +62, nomor tidak boleh diawali angka 0.")
        if not value.startswith("+628"):
            raise ValueError("Nomor Indonesia harus menggunakan awalan +628.")
    elif not value.startswith("+"):
        raise ValueError("Nomor internasional harus memakai awalan +.")

    digits = value[1:]
    if not 8 <= len(digits) <= 15:
        raise ValueError("Panjang nomor di luar rentang E.164.")
    return "+" + digits


def mask_phone(phone: str) -> str:
    normalized = normalize_phone(phone)
    return normalized[:5] + ("*" * max(3, len(normalized) - 8)) + normalized[-3:]


def check_phone_breaches(phone: str) -> dict:
    """Report unsupported honestly; never invent phone matches or scrape private data."""
    normalized = normalize_phone(phone)
    return {
        "status": "unsupported",
        "source": "No supported free phone-number breach lookup",
        "message": "Pencarian breach berdasarkan nomor HP belum tersedia. Sumber gratis yang terintegrasi hanya mendukung pencarian email; nomor ini tidak dikirim ke layanan pihak ketiga.",
        "breaches": [],
        "phone": mask_phone(normalized),
        "lookup_type": "phone_number",
        "coverage_note": "Nomor HP sebagai kategori data dalam sebuah insiden bukan bukti bahwa nomor Anda ikut bocor.",
    }
