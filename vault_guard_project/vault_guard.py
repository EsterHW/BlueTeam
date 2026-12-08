"""
vault_guard.py
==============
כספת מקומית להצפנת קובץ סודות באמצעות PyNaCl.

פקודות:
    python vault_guard.py lock
    python vault_guard.py unlock

קבצים:
    prod_secrets.txt   - קובץ המקור לפני Lock
    prod_secrets.vault - הכספת המוצפנת

הערות אבטחה:
- Argon2id מפיק מפתח מסיסמת המשתמש ומ-Salt אקראי.
- Aead (XChaCha20-Poly1305) מספקת הצפנה ואימות.
- פרטי המטא-דאטה מאומתים באמצעות AAD.
- הכספת נכתבת לקובץ זמני, ורק לאחר flush/fsync מתבצעת החלפה.
- קובץ המקור נמחק רק לאחר שמירת הכספת בהצלחה.
- Unlock מציג את התוכן בחלון הטרמינל. יש לוודא שהטרמינל אינו מוקלט
  ושאין אנשים לא מורשים שיכולים לצפות במסך.

זהו פרויקט לימודי בסיסי, ולא תחליף לביקורת אבטחה לפני שימוש ארגוני/רגיש.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
import sys
import tempfile
from pathlib import Path

from nacl.exceptions import CryptoError
from nacl.pwhash import argon2id
from nacl.secret import Aead


# כל הקבצים נמצאים באותה תיקייה שבה נמצא vault_guard.py.
PROJECT_DIR = Path(__file__).resolve().parent
SOURCE_FILE = PROJECT_DIR / "prod_secrets.txt"
VAULT_FILE = PROJECT_DIR / "prod_secrets.vault"

# גרסת פורמט הכספת. שינוי מבנה בעתיד יצריך גרסה חדשה.
FORMAT_VERSION = 1
KDF_NAME = "argon2id"
CIPHER_NAME = "xchacha20poly1305"

# ערכים מומלצים של libsodium לאיזון בין אבטחה לביצועים.
# אנו שומרים אותם בכספת, וב-Unlock בודקים שהם הערכים הצפויים
# לפני שמריצים KDF, כדי לא לקבל פרמטרים זדוניים שידרשו משאבים עצומים.
OPSLIMIT = argon2id.OPSLIMIT_MODERATE
MEMLIMIT = argon2id.MEMLIMIT_MODERATE


def derive_key(password: str, salt: bytes) -> bytes:
    """
    מפיק מפתח Aead באורך הנדרש מתוך סיסמת המשתמש ו-Salt.

    password - סיסמת מאסטר כמחרוזת.
    salt     - Salt אקראי שנשמר בתוך קובץ הכספת.
    """
    if not password:
        raise ValueError("Password cannot be empty.")

    if len(salt) != argon2id.SALTBYTES:
        raise ValueError("Invalid salt length.")

    return argon2id.kdf(
        size=Aead.KEY_SIZE,
        password=password.encode("utf-8"),
        salt=salt,
        opslimit=OPSLIMIT,
        memlimit=MEMLIMIT,
    )


def encode_b64(data: bytes) -> str:
    """המרת bytes למחרוזת Base64 לצורך שמירה ב-JSON."""
    return base64.b64encode(data).decode("ascii")


def decode_b64(value: object) -> bytes:
    """פענוח Base64 תוך בדיקת תקינות."""
    if not isinstance(value, str):
        raise ValueError("Invalid vault format.")
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise ValueError("Invalid vault format.") from exc


def canonical_json(data: dict) -> bytes:
    """
    יצירת ייצוג JSON אחיד של המטא-דאטה.
    אותם שדות ואותם ערכים יפיקו בדיוק אותם bytes עבור AAD.
    """
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def build_metadata(salt: bytes) -> dict:
    """בניית המטא-דאטה שאותה נאמת באמצעות AAD."""
    return {
        "version": FORMAT_VERSION,
        "kdf": KDF_NAME,
        "cipher": CIPHER_NAME,
        "opslimit": OPSLIMIT,
        "memlimit": MEMLIMIT,
        "salt": encode_b64(salt),
    }


def save_vault(vault_data: dict) -> None:
    """
    שמירת הכספת באופן בטוח יותר:
    1. כתיבה לקובץ זמני באותה תיקייה.
    2. flush + fsync.
    3. החלפה באמצעות os.replace.

    אם הכתיבה נכשלת, קובץ הכספת הקיים אינו מוחלף.
    """
    temp_path = None

    try:
        fd, temp_name = tempfile.mkstemp(
            prefix=".vault_guard_",
            suffix=".tmp",
            dir=PROJECT_DIR,
        )
        temp_path = Path(temp_name)

        # הרשאות מצומצמות במערכות שתומכות בכך (בעיקר Linux/macOS).
        try:
            os.chmod(temp_path, 0o600)
        except OSError:
            pass

        with os.fdopen(fd, "wb") as temp_file:
            serialized = json.dumps(
                vault_data,
                indent=2,
                ensure_ascii=False,
            ).encode("utf-8")

            temp_file.write(serialized)
            temp_file.flush()
            os.fsync(temp_file.fileno())

        # במקרה של Lock לא נדרוס כספת קיימת בטעות.
        if VAULT_FILE.exists():
            raise FileExistsError(
                f"{VAULT_FILE.name} already exists. "
                "Move or back it up before creating a new vault."
            )

        os.replace(temp_path, VAULT_FILE)
        temp_path = None

        # ניסיון לסנכרן גם את רשומת התיקייה בדיסק (נתמך בעיקר ב-Unix).
        # כישלון כאן אינו מבטל את העובדה שההחלפה כבר בוצעה.
        if hasattr(os, "O_DIRECTORY"):
            try:
                dir_fd = os.open(PROJECT_DIR, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                pass

    finally:
        # ניקוי קובץ זמני אם הכתיבה/ההחלפה נכשלה.
        if temp_path is not None:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass


def load_vault() -> tuple[dict, bytes]:
    """טעינת הכספת ובדיקת המבנה הבסיסי שלה."""
    raw = VAULT_FILE.read_bytes()
    data = json.loads(raw.decode("utf-8"))

    if not isinstance(data, dict) or set(data) != {"metadata", "encrypted_data"}:
        raise ValueError("Invalid vault format.")

    metadata = data["metadata"]
    if not isinstance(metadata, dict):
        raise ValueError("Invalid vault format.")

    expected_fields = {
        "version", "kdf", "cipher", "opslimit", "memlimit", "salt"
    }
    if set(metadata) != expected_fields:
        raise ValueError("Invalid vault metadata.")

    # בדיקות טיפוס וערכים לפני הפעלת Argon2id.
    if type(metadata["version"]) is not int or metadata["version"] != FORMAT_VERSION:
        raise ValueError("Unsupported vault version.")

    if metadata["kdf"] != KDF_NAME or metadata["cipher"] != CIPHER_NAME:
        raise ValueError("Unsupported vault algorithms.")

    if type(metadata["opslimit"]) is not int or metadata["opslimit"] != OPSLIMIT:
        raise ValueError("Unsupported KDF parameters.")

    if type(metadata["memlimit"]) is not int or metadata["memlimit"] != MEMLIMIT:
        raise ValueError("Unsupported KDF parameters.")

    salt = decode_b64(metadata["salt"])
    if len(salt) != argon2id.SALTBYTES:
        raise ValueError("Invalid vault salt.")

    encrypted_data = decode_b64(data["encrypted_data"])
    minimum_size = Aead.NONCE_SIZE + Aead.MACBYTES
    if len(encrypted_data) < minimum_size:
        raise ValueError("Invalid encrypted data.")

    return metadata, encrypted_data


def lock_file() -> None:
    """הצפנת prod_secrets.txt ושמירת התוצאה ב-prod_secrets.vault."""
    if not SOURCE_FILE.is_file():
        print(f"Source file not found: {SOURCE_FILE.name}")
        return

    if VAULT_FILE.exists():
        print(
            f"{VAULT_FILE.name} already exists. "
            "No file was changed."
        )
        return

    password = getpass.getpass("Create master password: ")
    confirmation = getpass.getpass("Confirm master password: ")

    if password != confirmation:
        print("Passwords do not match. Source file was not changed.")
        return

    if not password:
        print("Password cannot be empty.")
        return

    try:
        plaintext = SOURCE_FILE.read_bytes()

        # Salt חדש לכל כספת.
        salt = os.urandom(argon2id.SALTBYTES)
        metadata = build_metadata(salt)
        key = derive_key(password, salt)

        # המטא-דאטה אינה מוצפנת, אך מאומתת באמצעות AAD.
        aad = canonical_json(metadata)

        box = Aead(key)
        encrypted = box.encrypt(plaintext, aad)

        vault_data = {
            "metadata": metadata,
            # bytes(encrypted) מכיל גם Nonce וגם ciphertext+tag.
            "encrypted_data": encode_b64(bytes(encrypted)),
        }

        save_vault(vault_data)

        # מסירים את המקור רק לאחר שהכספת נשמרה בהצלחה.
        try:
            SOURCE_FILE.unlink()
        except OSError:
            print(
                "WARNING: Vault was saved, but the original file "
                "could not be deleted. Protect or remove the plaintext file manually."
            )
            return

        print("Lock completed successfully.")
        print(f"Encrypted vault: {VAULT_FILE.name}")
        print(f"Original file removed: {SOURCE_FILE.name}")

    except (OSError, ValueError, CryptoError) as exc:
        print(f"Lock failed: {exc}")
        print("The original file was not intentionally removed.")

    finally:
        # זה מסיר את ההפניה לשם המשתנה בלבד; אינו מבטיח wipe של הזיכרון.
        password = None
        confirmation = None


def unlock_file() -> None:
    """פענוח הכספת ואימות התוכן לפני הצגתו."""
    if not VAULT_FILE.is_file():
        print(f"Vault file not found: {VAULT_FILE.name}")
        return

    password = getpass.getpass("Enter master password: ")
    if not password:
        print("Password cannot be empty.")
        return

    try:
        metadata, encrypted_data = load_vault()

        salt = decode_b64(metadata["salt"])
        key = derive_key(password, salt)

        # משחזרים את אותם bytes של AAD מהמטא-דאטה שבקובץ.
        aad = canonical_json(metadata)

        box = Aead(key)
        plaintext = box.decrypt(encrypted_data, aad)

        # מציגים רק לאחר שהאימות והפענוח הצליחו במלואם.
        print("\n========== DECRYPTED CONTENT ==========")
        try:
            print(plaintext.decode("utf-8"))
        except UnicodeDecodeError:
            print("[The decrypted data is not valid UTF-8 text.]")
            print("Raw bytes were decrypted successfully but not displayed.")
        print("=======================================\n")

    except CryptoError:
        print("Unlock failed: Invalid password or corrupted/modified vault.")
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        # אין להציג תוכן חלקי במקרה של שגיאה.
        print(f"Unlock failed: {exc}")
    finally:
        password = None


def main() -> None:
    """נקודת הכניסה לתוכנית: בחירת Lock או Unlock."""
    parser = argparse.ArgumentParser(
        description="Encrypt and authenticate a local secrets file."
    )
    parser.add_argument(
        "action",
        choices=("lock", "unlock"),
        help="lock: encrypt source file; unlock: decrypt and display vault",
    )
    args = parser.parse_args()

    if args.action == "lock":
        lock_file()
    else:
        unlock_file()


if __name__ == "__main__":
    main()
