from __future__ import annotations

import argparse
import base64
import os
from pathlib import Path
from typing import Iterable

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from pypdf import PdfReader, PdfWriter


PASSWORD_FILE_HEADER = "PDFPASSWORDS_V1"
DEFAULT_PASSWORD_FILE_PASSPHRASE_PATH = Path.home() / ".config/passwordremover/password_file.passphrase"
PBKDF2_ITERATIONS = 390_000


def get_password_file_passphrase(explicit_passphrase: str | None = None) -> str | None:
    if explicit_passphrase:
        return explicit_passphrase.strip() or None

    passphrase = os.getenv("PDF_PASSWORD_FILE_PASSPHRASE")
    if passphrase:
        return passphrase.strip() or None

    if DEFAULT_PASSWORD_FILE_PASSPHRASE_PATH.is_file():
        stored_passphrase = DEFAULT_PASSWORD_FILE_PASSPHRASE_PATH.read_text(encoding="utf-8", errors="ignore").strip()
        if stored_passphrase:
            return stored_passphrase

    return None


def derive_fernet_key(passphrase: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))


def encrypt_password_lines(passwords: list[str], passphrase: str) -> str:
    salt = os.urandom(16)
    fernet = Fernet(derive_fernet_key(passphrase, salt))
    payload = "\n".join(passwords).encode("utf-8")
    token = fernet.encrypt(payload)
    return (
        f"{PASSWORD_FILE_HEADER}\n"
        f"salt={base64.urlsafe_b64encode(salt).decode('ascii')}\n"
        f"token={token.decode('ascii')}\n"
    )


def decrypt_password_lines(password_file: Path, encrypted_text: str, passphrase: str | None = None) -> list[str]:
    passphrase = get_password_file_passphrase(passphrase)
    if passphrase is None:
        raise SystemExit(
            "Encrypted password file detected, but no passphrase was found. "
            "Set --password_file_passphrase, PDF_PASSWORD_FILE_PASSPHRASE, or create ~/.config/passwordremover/password_file.passphrase."
        )

    salt: bytes | None = None
    token: str | None = None
    for raw_line in encrypted_text.splitlines():
        line = raw_line.strip()
        if not line or line == PASSWORD_FILE_HEADER:
            continue
        if line.startswith("salt="):
            salt = base64.urlsafe_b64decode(line.removeprefix("salt=").encode("ascii"))
            continue
        if line.startswith("token="):
            token = line.removeprefix("token=")

    if salt is None or token is None:
        raise SystemExit(f"Invalid encrypted password file format: {password_file}")

    fernet = Fernet(derive_fernet_key(passphrase, salt))
    decrypted = fernet.decrypt(token.encode("ascii")).decode("utf-8")
    return [password.strip() for password in decrypted.splitlines() if password.strip()]


def read_passwords(password_file: Path, passphrase: str | None = None) -> list[str]:
    raw_text = password_file.read_text(encoding="utf-8", errors="ignore")

    if raw_text.startswith(PASSWORD_FILE_HEADER):
        passwords = decrypt_password_lines(password_file, raw_text, passphrase)
    else:
        passwords = [line.strip() for line in raw_text.splitlines() if line.strip()]

    seen: set[str] = set()
    deduped_passwords: list[str] = []
    for password in passwords:
        if password in seen:
            continue
        seen.add(password)
        deduped_passwords.append(password)

    return deduped_passwords


def reencrypt_password_file(password_file: Path, passphrase: str | None = None) -> None:
    if not password_file.is_file():
        raise SystemExit(f"Password file does not exist: {password_file}")

    raw_text = password_file.read_text(encoding="utf-8", errors="ignore")
    if raw_text.startswith(PASSWORD_FILE_HEADER):
        passwords = decrypt_password_lines(password_file, raw_text, passphrase)
    else:
        passwords = [line.strip() for line in raw_text.splitlines() if line.strip()]

    passphrase = get_password_file_passphrase(passphrase)
    if passphrase is None:
        raise SystemExit(
            "Cannot encrypt password file because no passphrase was found. "
            "Set --password_file_passphrase, PDF_PASSWORD_FILE_PASSPHRASE, or create ~/.config/passwordremover/password_file.passphrase."
        )

    password_file.write_text(encrypt_password_lines(passwords, passphrase), encoding="utf-8")


def decrypt_password_file(password_file: Path, output_file: Path, passphrase: str | None = None) -> None:
    if not password_file.is_file():
        raise SystemExit(f"Password file does not exist: {password_file}")

    passwords = read_passwords(password_file, passphrase)
    output_file.parent.mkdir(parents=True, exist_ok=True)
    output_file.write_text("\n".join(passwords) + "\n", encoding="utf-8")


def iter_pdf_files(input_dir: Path, recursive: bool) -> Iterable[Path]:
    pattern = "**/*.pdf" if recursive else "*.pdf"
    yield from sorted(path for path in input_dir.glob(pattern) if path.is_file())


def sanitize_metadata(metadata: object) -> dict[str, str]:
    if not metadata:
        return {}

    result: dict[str, str] = {}
    for key, value in dict(metadata).items():
        if value is None:
            continue
        result[str(key)] = str(value)
    return result


def decrypt_pdf(source: Path, destination: Path, passwords: list[str]) -> tuple[bool, str | None]:
    reader = PdfReader(str(source))

    if reader.is_encrypted:
        unlocked = False
        for password in ["", *passwords]:
            if reader.decrypt(password):
                unlocked = True
                break
        if not unlocked:
            return False, "encrypted PDF could not be decrypted with any supplied password"

    writer = PdfWriter()
    for page in reader.pages:
        writer.add_page(page)

    metadata = sanitize_metadata(reader.metadata)
    if metadata:
        writer.add_metadata(metadata)

    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("wb") as output_file:
        writer.write(output_file)

    return True, None


def build_output_path(input_dir: Path, output_dir: Path, pdf_path: Path, recursive: bool) -> Path:
    if recursive:
        return output_dir / pdf_path.relative_to(input_dir)
    return output_dir / pdf_path.name


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Remove PDF passwords by trying passwords from a list file."
    )
    parser.add_argument("input_dir", nargs="?", type=Path, help="Directory containing PDF files")
    parser.add_argument(
        "password_file",
        nargs="?",
        type=Path,
        help="Text file with one candidate password per line",
    )
    parser.add_argument("output_dir", nargs="?", type=Path, help="Directory for password-free PDFs")
    parser.add_argument("--input_dir", dest="input_dir_flag", type=Path, help="Directory containing PDF files")
    parser.add_argument(
        "--password_file",
        dest="password_file_flag",
        type=Path,
        help="Text file with one candidate password per line",
    )
    parser.add_argument(
        "--password_file_passphrase",
        dest="password_file_passphrase",
        help="Passphrase used to decrypt or re-encrypt the password file.",
    )
    parser.add_argument(
        "--output_dir",
        dest="output_dir_flag",
        type=Path,
        help="Directory for password-free PDFs",
    )
    parser.add_argument(
        "--recursive",
        action="store_true",
        help="Scan input_dir recursively for PDFs",
    )
    parser.add_argument(
        "--re-encrypt-password-file",
        dest="reencrypt_password_file",
        type=Path,
        help="Rewrite a password list using the encrypted-at-rest format and exit.",
    )
    parser.add_argument(
        "--decrypt-password-file",
        dest="decrypt_password_file",
        type=Path,
        help="Export a password list as plaintext and exit.",
    )

    args = parser.parse_args()

    source_password_file = args.password_file_flag or args.password_file

    if args.reencrypt_password_file is not None:
        reencrypt_password_file(args.reencrypt_password_file, args.password_file_passphrase)
        print(f"Re-encrypted password file: {args.reencrypt_password_file}")
        return 0

    if args.decrypt_password_file is not None:
        if source_password_file is None:
            raise SystemExit(
                "Missing source password file. Provide it as --password_file or as the second positional argument."
            )
        decrypt_password_file(source_password_file, args.decrypt_password_file, args.password_file_passphrase)
        print(f"Decrypted password file: {args.decrypt_password_file}")
        return 0

    input_dir = args.input_dir_flag or args.input_dir
    password_file = source_password_file
    output_dir = args.output_dir_flag or args.output_dir

    if input_dir is None:
        raise SystemExit("Missing input directory. Provide it as --input_dir or as the first positional argument.")
    if password_file is None:
        raise SystemExit("Missing password file. Provide it as --password_file or as the second positional argument.")
    if output_dir is None:
        output_dir = input_dir / "output"

    if not input_dir.is_dir():
        raise SystemExit(f"Input directory does not exist: {input_dir}")
    if not password_file.is_file():
        raise SystemExit(f"Password file does not exist: {password_file}")

    input_dir = input_dir.resolve()
    output_dir = output_dir.resolve()

    if input_dir == output_dir:
        raise SystemExit("Output directory must be different from input directory.")

    passwords = read_passwords(password_file, args.password_file_passphrase)
    pdf_files = [
        pdf_path
        for pdf_path in iter_pdf_files(input_dir, args.recursive)
        if output_dir not in pdf_path.resolve().parents
    ]

    if not pdf_files:
        print("No PDF files found.")
        return 0

    unlocked = 0
    skipped = 0

    for pdf_path in pdf_files:
        output_path = build_output_path(input_dir, output_dir, pdf_path, args.recursive)
        try:
            success, _ = decrypt_pdf(pdf_path, output_path, passwords)
        except Exception as exc:  # noqa: BLE001
            skipped += 1
            print(f"[error] {pdf_path}: {exc}")
            continue

        if success:
            unlocked += 1
            # print(f"[ok] {pdf_path} -> {output_path}")
        else:
            skipped += 1
            print(f"[error] {pdf_path.name}: encrypted PDF could not be decrypted with any supplied password")

    print(f"Done. Unlocked {unlocked} PDF(s), skipped {skipped}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())