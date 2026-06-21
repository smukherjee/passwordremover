# PDF Password Remover

Small command-line tool that scans a directory for PDF files, tries candidate passwords from a text file, and writes unlocked copies to an output directory.

## Install

```bash
/opt/homebrew/bin/python3 -m pip install -r requirements.txt
```

## Usage

```bash
/opt/homebrew/bin/python3 pdf_password_remover.py /path/to/input /path/to/passwords.txt /path/to/output

python pdf_password_remover.py --input_dir='/Users/sujoymukherjee/Library/CloudStorage/GoogleDrive-sujoym@gmail.com/My Drive/sujoym+box@gmail.com - box/Personal/Money/Tax/FY 2025 2026 (AY 2026 2027)/interest certificates' --password_file='/Users/sujoymukherjee/code/passwordremover/passwords.txt' --output_dir='/Users/sujoymukherjee/Library/CloudStorage/GoogleDrive-sujoym@gmail.com/My Drive/sujoym+box@gmail.com - box/Personal/Money/Tax/FY 2025 2026 (AY 2026 2027)/interest certificates/output'

```

Each line in `passwords.txt` should contain one password candidate. Blank lines are ignored.

The password file can also be encrypted at rest. When the file starts with `PDFPASSWORDS_V1`, the script decrypts it using a passphrase from `PDF_PASSWORD_FILE_PASSPHRASE` or from `~/.config/passwordremover/password_file.passphrase`.

Keep the passphrase outside git.

You can also pass the passphrase directly on the command line with `--password_file_passphrase`.

To refresh the encrypted file after changing the list, run:

```bash
/opt/homebrew/bin/python3 pdf_password_remover.py --password_file_passphrase 'your-passphrase' --re-encrypt-password-file passwords.txt
```

To export the encrypted list as plaintext so you can edit it, run:

```bash
/opt/homebrew/bin/python3 pdf_password_remover.py --password_file passwords.txt --password_file_passphrase 'your-passphrase' --decrypt-password-file passwords.plain.txt
```

The suggested plaintext export name, `passwords.plain.txt`, is ignored by git.

To scan subdirectories too, add `--recursive`.

```bash
/opt/homebrew/bin/python3 pdf_password_remover.py /path/to/input passwords.txt output --recursive
```
