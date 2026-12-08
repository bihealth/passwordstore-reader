import getpass
import logging
import os
import stat
import sys
from pathlib import Path

import gnupg

from .validator import validate_path

# How often the passphrase is prompted for before giving up; gpg itself also allows 3 tries.
_PASSPHRASE_ATTEMPTS = 3

# gpg status line for a wrong passphrase: source GPG Agent (4), code 11 BAD_PASSPHRASE.
# python-gnupg does not report it in its status, so gpg's output has to be checked.
_BAD_PASSPHRASE = "ERROR pkdecrypt_failed 67108875"

# gpg error code for "no secret key": source gpg (2), code 17 NO_SECKEY.
_GPG_NO_SECKEY = "33554449"


def _gpg_output(result: gnupg.Crypt) -> str:
    """gpg's stderr, including its status lines, for a decryption."""
    # python-gnupg assigns stderr to every result outside the class, so type checkers miss it.
    stderr: str = getattr(result, "stderr")
    return stderr


def _is_wrong_passphrase(result: gnupg.Crypt) -> bool:
    """Whether gpg rejected the passphrase of a failed decryption."""
    return _BAD_PASSPHRASE in _gpg_output(result)


def _has_no_secret_key(result: gnupg.Crypt) -> bool:
    """Whether the keyring holds the secret key of none of the entry's recipients.

    python-gnupg's "no secret key" status alone does not tell: gpg reports NO_SECKEY for every
    recipient without a secret key, and gpg 2.3+ also for the own key when it cannot ask for its
    passphrase. Only then does gpg-agent report an error of its own, though; without a usable key,
    gpg reports none, or only its own NO_SECKEY error.
    """
    if result.status != "no secret key":
        return False
    codes = {
        line.split()[3]
        for line in _gpg_output(result).splitlines()
        if line.startswith("[GNUPG:] ERROR pkdecrypt_failed ")
    }
    return codes <= {_GPG_NO_SECKEY}


def _read_passphrase_file(path: str) -> str:
    """Return the passphrase stored in ``path``, without its trailing newline.

    Raises:
        RuntimeError: If group or others have any access to the file.
    """
    mode = stat.S_IMODE(os.stat(path).st_mode)
    if mode & 0o077:
        raise RuntimeError(
            f"Passphrase file {path} is accessible by group or others (mode {mode:o}); "
            f"restrict it with: chmod 600 {path}"
        )
    return Path(path).read_text().removesuffix("\n")


def _below_warning(record: logging.LogRecord) -> bool:
    """Logging filter that lets only records below WARNING through."""
    return record.levelno < logging.WARNING


class PasswordStore:
    """Read access to an existing pass password store.

    Entries are decrypted directly with GnuPG, so the ``pass`` command is not needed.

    Attributes:
        password_store_dir (str): Directory of the password store in use.
        passphrase_file (str | None): File holding the GPG key passphrase, or None to prompt.
    """

    def __init__(
        self, password_store_dir: str | None = None, passphrase_file: str | None = None
    ) -> None:
        """Open the password store in ``password_store_dir``.

        Args:
            password_store_dir (str | None): Directory of the password store. If not given, the
                ``PASSWORD_STORE_DIR`` environment variable is used.
            passphrase_file (str | None): File holding the GPG key passphrase, used instead of
                a prompt. If not given, the ``PASSWORD_STORE_PASSPHRASE_FILE`` environment
                variable is used; if that is not set either, the passphrase is prompted for.

        Raises:
            RuntimeError: If no directory is given and ``PASSWORD_STORE_DIR`` is not set.
            ValueError: If the directory does not exist or its path contains characters other
                than letters, digits, ``.``, ``_``, ``/`` and ``-`` (so no spaces or ``~``).
        """

        self.password_store_dir = password_store_dir or os.environ.get("PASSWORD_STORE_DIR", "")

        if not self.password_store_dir:
            raise RuntimeError(
                "password_store_dir not set. Please provide PASSWORD_STORE_DIR in the "
                "environment or pass a directory to the constructor"
            )

        validate_path(self.password_store_dir)

        self.passphrase_file = (
            passphrase_file or os.environ.get("PASSWORD_STORE_PASSPHRASE_FILE") or None
        )

    def show(self, entry: str) -> str:
        """Decrypt and return an entry, like ``pass show <entry>``.

        Decryption is first tried without a passphrase, so a passphrase cached by gpg-agent is
        used without prompting. Only if that fails is the passphrase read from the passphrase
        file, if one is set, or else prompted for; gpg-agent then caches it for later calls.

        Args:
            entry (str): Name of the entry, relative to the store and without ``.gpg``,
                e.g. ``example/api_key``.

        Returns:
            str: The decrypted content with leading and trailing whitespace stripped.
            Multi-line entries are returned in full.

        Raises:
            RuntimeError: If the entry name is empty, the entry cannot be decrypted, or the
                passphrase file is accessible by group or others.
            ValueError: If the entry contains disallowed characters, escapes the password
                store directory, or does not exist.
        """
        if not entry:
            raise RuntimeError("Entry name cannot be empty")

        gpg = gnupg.GPG()
        password_store_file = self.password_store_dir + "/" + entry + ".gpg"

        validate_path(password_store_file, self.password_store_dir)

        # Without a cached passphrase this attempt fails by design, and python-gnupg would log
        # that failure as warnings; drop them so they don't look like an error.
        gnupg_logger = logging.getLogger("gnupg")
        gnupg_logger.addFilter(_below_warning)
        try:
            with open(password_store_file, "rb") as fh:
                decrypted_data = gpg.decrypt_file(fh)
        finally:
            gnupg_logger.removeFilter(_below_warning)

        # None of the keys the entry is encrypted to has its secret key in the keyring, so no
        # passphrase can help.
        if not decrypted_data.ok and _has_no_secret_key(decrypted_data):
            raise RuntimeError(
                f"Failed to decrypt password file for entry '{entry}': no secret key. None of "
                "the keys it is encrypted to has its secret key in your GnuPG keyring; import "
                "your secret key or check GNUPGHOME"
            )

        if not decrypted_data.ok and self.passphrase_file:
            passphrase = _read_passphrase_file(self.passphrase_file)
            with open(password_store_file, "rb") as fh:
                decrypted_data = gpg.decrypt_file(fh, passphrase=passphrase)
            if not decrypted_data.ok and _is_wrong_passphrase(decrypted_data):
                raise RuntimeError(
                    f"Failed to decrypt password file for entry '{entry}': wrong passphrase in "
                    f"passphrase file {self.passphrase_file}"
                )
        elif not decrypted_data.ok:
            for attempt in range(1, _PASSPHRASE_ATTEMPTS + 1):
                if decrypted_data.ok:
                    break
                if attempt > 1:
                    if not _is_wrong_passphrase(decrypted_data):
                        break
                    print("Wrong passphrase, please try again.", file=sys.stderr)
                passphrase = getpass.getpass("Enter gpg key password: ")
                with open(password_store_file, "rb") as fh:
                    decrypted_data = gpg.decrypt_file(fh, passphrase=passphrase)

            if not decrypted_data.ok and _is_wrong_passphrase(decrypted_data):
                raise RuntimeError(
                    f"Failed to decrypt password file for entry '{entry}': wrong passphrase "
                    f"({_PASSPHRASE_ATTEMPTS} attempts)"
                )

        if not decrypted_data.ok:
            raise RuntimeError(
                f"Failed to decrypt password file for entry '{entry}': {decrypted_data.status}"
            )

        data = decrypted_data.data
        # python-gnupg sets data to bytes on a successful decrypt; '' is only its placeholder.
        assert isinstance(data, bytes)

        return data.decode().strip()
