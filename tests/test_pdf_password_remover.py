from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

import pdf_password_remover as module


class PdfPasswordRemoverTests(unittest.TestCase):
    def test_get_password_file_passphrase_prefers_explicit_value(self) -> None:
        self.assertEqual(module.get_password_file_passphrase("  direct-passphrase  "), "direct-passphrase")

    def test_get_password_file_passphrase_uses_env_then_default_file(self) -> None:
        with patch.dict(os.environ, {"PDF_PASSWORD_FILE_PASSPHRASE": "env-passphrase"}, clear=True):
            self.assertEqual(module.get_password_file_passphrase(), "env-passphrase")

        with tempfile.TemporaryDirectory() as temp_dir:
            passphrase_file = Path(temp_dir) / "password_file.passphrase"
            passphrase_file.write_text("file-passphrase\n", encoding="utf-8")

            with patch.object(module, "DEFAULT_PASSWORD_FILE_PASSPHRASE_PATH", passphrase_file), patch.dict(
                os.environ, {}, clear=True
            ):
                self.assertEqual(module.get_password_file_passphrase(), "file-passphrase")

    def test_derive_fernet_key_is_deterministic(self) -> None:
        salt = b"1234567890abcdef"
        key_one = module.derive_fernet_key("passphrase", salt)
        key_two = module.derive_fernet_key("passphrase", salt)

        self.assertEqual(key_one, key_two)
        self.assertIsInstance(key_one, bytes)

    def test_encrypt_and_decrypt_password_lines_round_trip(self) -> None:
        encrypted_text = module.encrypt_password_lines(["alpha", "beta"], "passphrase")
        passwords = module.decrypt_password_lines(Path("passwords.txt"), encrypted_text, "passphrase")

        self.assertEqual(passwords, ["alpha", "beta"])

    def test_read_passwords_handles_plaintext_and_encrypted_files(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            plaintext_file = Path(temp_dir) / "passwords.txt"
            plaintext_file.write_text("one\n\ntwo\none\n", encoding="utf-8")
            self.assertEqual(module.read_passwords(plaintext_file), ["one", "two"])

            encrypted_file = Path(temp_dir) / "passwords.encrypted.txt"
            encrypted_file.write_text(module.encrypt_password_lines(["one", "two", "two"], "passphrase"), encoding="utf-8")
            self.assertEqual(module.read_passwords(encrypted_file, "passphrase"), ["one", "two"])

    def test_reencrypt_password_file_rewrites_in_encrypted_format(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            password_file = Path(temp_dir) / "passwords.txt"
            password_file.write_text("one\ntwo\n", encoding="utf-8")

            module.reencrypt_password_file(password_file, "passphrase")

            contents = password_file.read_text(encoding="utf-8")
            self.assertTrue(contents.startswith(module.PASSWORD_FILE_HEADER))
            self.assertEqual(module.read_passwords(password_file, "passphrase"), ["one", "two"])

    def test_decrypt_password_file_writes_plaintext_output(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            password_file = Path(temp_dir) / "passwords.txt"
            output_file = Path(temp_dir) / "passwords.plain.txt"
            password_file.write_text(module.encrypt_password_lines(["one", "two"], "passphrase"), encoding="utf-8")

            module.decrypt_password_file(password_file, output_file, "passphrase")

            self.assertEqual(output_file.read_text(encoding="utf-8"), "one\ntwo\n")

    def test_iter_pdf_files_lists_flat_and_recursive_pdfs(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "a.pdf").write_text("x", encoding="utf-8")
            (root / "a.txt").write_text("x", encoding="utf-8")
            nested = root / "nested"
            nested.mkdir()
            (nested / "b.pdf").write_text("x", encoding="utf-8")

            self.assertEqual([path.name for path in module.iter_pdf_files(root, False)], ["a.pdf"])
            self.assertEqual([path.name for path in module.iter_pdf_files(root, True)], ["a.pdf", "b.pdf"])

    def test_sanitize_metadata_removes_none_values_and_stringifies_keys(self) -> None:
        result = module.sanitize_metadata({"/Title": "Statement", "/Author": None})

        self.assertEqual(result, {"/Title": "Statement"})

    def test_decrypt_pdf_writes_output_for_unencrypted_pdf(self) -> None:
        reader = MagicMock()
        reader.is_encrypted = False
        reader.pages = ["page-1", "page-2"]
        reader.metadata = {"/Title": "Test"}

        writer = MagicMock()

        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "source.pdf"
            destination = Path(temp_dir) / "destination.pdf"
            source.write_text("pdf", encoding="utf-8")

            with patch.object(module, "PdfReader", return_value=reader), patch.object(module, "PdfWriter", return_value=writer):
                success, message = module.decrypt_pdf(source, destination, ["passphrase"])

        self.assertTrue(success)
        self.assertIsNone(message)
        writer.add_page.assert_any_call("page-1")
        writer.add_page.assert_any_call("page-2")
        writer.add_metadata.assert_called_once_with({"/Title": "Test"})
        writer.write.assert_called_once()

    def test_decrypt_pdf_returns_error_when_passwords_do_not_work(self) -> None:
        reader = MagicMock()
        reader.is_encrypted = True
        reader.decrypt.return_value = 0

        writer = MagicMock()

        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "source.pdf"
            destination = Path(temp_dir) / "destination.pdf"
            source.write_text("pdf", encoding="utf-8")

            with patch.object(module, "PdfReader", return_value=reader), patch.object(module, "PdfWriter", return_value=writer):
                success, message = module.decrypt_pdf(source, destination, ["passphrase"])

        self.assertFalse(success)
        self.assertEqual(message, "encrypted PDF could not be decrypted with any supplied password")
        writer.add_page.assert_not_called()
        writer.write.assert_not_called()

    def test_build_output_path_respects_recursive_mode(self) -> None:
        input_dir = Path("/tmp/input")
        output_dir = Path("/tmp/output")
        pdf_path = input_dir / "nested" / "file.pdf"

        self.assertEqual(module.build_output_path(input_dir, output_dir, pdf_path, False), output_dir / "file.pdf")
        self.assertEqual(module.build_output_path(input_dir, output_dir, pdf_path, True), output_dir / "nested" / "file.pdf")

    def test_main_reencrypt_mode_exits_early(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            password_file = Path(temp_dir) / "passwords.txt"
            password_file.write_text("one\n", encoding="utf-8")

            fake_argv = [
                "pdf_password_remover.py",
                "--password_file_passphrase",
                "passphrase",
                "--re-encrypt-password-file",
                str(password_file),
            ]

            with patch.object(sys, "argv", fake_argv), patch.object(module, "reencrypt_password_file") as reencrypt_mock:
                exit_code = module.main()

        self.assertEqual(exit_code, 0)
        reencrypt_mock.assert_called_once()

    def test_main_decrypt_mode_exits_early(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            password_file = Path(temp_dir) / "passwords.txt"
            password_file.write_text(module.encrypt_password_lines(["one"], "passphrase"), encoding="utf-8")
            output_file = Path(temp_dir) / "passwords.plain.txt"

            fake_argv = [
                "pdf_password_remover.py",
                "--password_file",
                str(password_file),
                "--password_file_passphrase",
                "passphrase",
                "--decrypt-password-file",
                str(output_file),
            ]

            with patch.object(sys, "argv", fake_argv), patch.object(module, "decrypt_password_file") as decrypt_mock:
                exit_code = module.main()

        self.assertEqual(exit_code, 0)
        decrypt_mock.assert_called_once_with(password_file, output_file, "passphrase")


if __name__ == "__main__":
    unittest.main()