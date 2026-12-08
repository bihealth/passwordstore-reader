import logging
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, mock_open, patch

import pytest

from passwordstore_reader import PasswordStore

# gpg status output (gpg 2.2.40) for an entry encrypted to two recipients, of whom only the second
# (1111111111111111) has the secret key in the keyring. gpg reports NO_SECKEY for every recipient
# it has no secret key for, so python-gnupg's status is "no secret key" in all three cases.
_ENC_TO = "[GNUPG:] ENC_TO AAAAAAAAAAAAAAAA 1 0\n[GNUPG:] ENC_TO 1111111111111111 1 0\n"
_FAILED = "[GNUPG:] BEGIN_DECRYPTION\n[GNUPG:] DECRYPTION_FAILED\n[GNUPG:] END_DECRYPTION\n"
NOT_CACHED_STDERR = (
    _ENC_TO
    + "[GNUPG:] ERROR pkdecrypt_failed 67108949\n[GNUPG:] NO_SECKEY AAAAAAAAAAAAAAAA\n"
    + _FAILED
)
WRONG_PASSPHRASE_STDERR = (
    _ENC_TO
    + "[GNUPG:] ERROR pkdecrypt_failed 67108875\n[GNUPG:] NO_SECKEY AAAAAAAAAAAAAAAA\n"
    + _FAILED
)
NO_SECRET_KEY_STDERR = (
    _ENC_TO + "[GNUPG:] NO_SECKEY 1111111111111111\n[GNUPG:] NO_SECKEY AAAAAAAAAAAAAAAA\n" + _FAILED
)

# gpg 2.4.8 lists the own subkey (1111111111111111) as NO_SECKEY too when it cannot ask for its
# passphrase (no pinentry, nothing cached), and emits no ENC_TO lines. The secret key is present.
NOT_CACHED_STDERR_GPG24 = (
    "[GNUPG:] KEY_CONSIDERED 1111111111111111111111111111111111111111 0\n"
    "[GNUPG:] NO_SECKEY CCCCCCCCCCCCCCCC\n"
    "[GNUPG:] NO_SECKEY 1111111111111111\n"
    "[GNUPG:] NO_SECKEY DDDDDDDDDDDDDDDD\n"
    "[GNUPG:] ERROR pkdecrypt_failed 67108949\n" + _FAILED
)
# Newer gpg with none of the secret keys: NO_SECKEY for all recipients plus gpg's own NO_SECKEY
# error (source gpg 2, code 17), as reported by a user whose key was not imported.
NO_SECRET_KEY_STDERR_GPG24 = (
    "[GNUPG:] NO_SECKEY CCCCCCCCCCCCCCCC\n"
    "[GNUPG:] NO_SECKEY 1111111111111111\n"
    "[GNUPG:] NO_SECKEY DDDDDDDDDDDDDDDD\n"
    "[GNUPG:] ERROR pkdecrypt_failed 33554449\n" + _FAILED
)


class TestPasswordStore:
    """Tests for the PasswordStore class."""

    def test_init_with_explicit_dir(self) -> None:
        """Test initialization with explicit password_store_dir."""
        with patch("os.path.isdir", return_value=True):
            store = PasswordStore(password_store_dir="/home/user/.password-store")
            assert store.password_store_dir == "/home/user/.password-store"

    def test_init_with_env_variable(self) -> None:
        """Test initialization using PASSWORD_STORE_DIR environment variable."""
        with patch.dict("os.environ", {"PASSWORD_STORE_DIR": "/custom/pass/dir"}):
            with patch("os.path.isdir", return_value=True):
                store = PasswordStore()
                assert store.password_store_dir == "/custom/pass/dir"

    def test_init_explicit_dir_overrides_env(self) -> None:
        """Test that explicit directory overrides environment variable."""
        with patch.dict("os.environ", {"PASSWORD_STORE_DIR": "/env/dir"}):
            with patch("os.path.isdir", return_value=True):
                store = PasswordStore(password_store_dir="/explicit/dir")
                assert store.password_store_dir == "/explicit/dir"

    def test_init_raises_error_when_no_dir_provided(self) -> None:
        """Test that initialization raises error when no directory is set."""
        with patch.dict("os.environ", {}, clear=True):
            with pytest.raises(RuntimeError) as exc_info:
                PasswordStore()
            assert "password_store_dir not set" in str(exc_info.value)

    def test_init_raises_error_when_empty_string_provided(self) -> None:
        """Test that initialization raises error when empty string is provided."""
        with patch.dict("os.environ", {}, clear=True):
            with pytest.raises(RuntimeError) as exc_info:
                PasswordStore(password_store_dir="")
            assert "password_store_dir not set" in str(exc_info.value)

    def test_init_raises_value_error_for_nonexistent_dir(self) -> None:
        """Test that a store dir that does not exist is rejected with ValueError."""
        with (
            patch("os.path.isdir", return_value=False),
            patch("os.path.isfile", return_value=False),
        ):
            with pytest.raises(ValueError) as exc_info:
                PasswordStore(password_store_dir="/home/user/.password-store")
            assert "does not point to a directory or file" in str(exc_info.value)

    def test_show_raises_value_error_for_nonexistent_entry(self) -> None:
        """Test that an entry without a .gpg file is rejected with ValueError."""
        store_dir = "/home/user/.password-store"
        with (
            patch("passwordstore_reader.core.gnupg.GPG"),
            patch("getpass.getpass", return_value="dummy_pass"),
            patch("os.path.isdir", side_effect=lambda path: path == store_dir),
            patch("os.path.isfile", return_value=False),
        ):
            store = PasswordStore(password_store_dir=store_dir)
            with pytest.raises(ValueError) as exc_info:
                store.show("nonexistent")
            assert "does not point to a directory or file" in str(exc_info.value)

    def test_successful_password_retrieval(self) -> None:
        """Test successfully retrieving a password."""
        mock_decrypted = MagicMock()
        mock_decrypted.ok = True
        mock_decrypted.data = b"my_secret_password\n"

        mock_gpg = MagicMock()
        mock_gpg.decrypt_file.return_value = mock_decrypted

        with (
            patch("passwordstore_reader.core.gnupg.GPG", return_value=mock_gpg),
            patch("builtins.open", mock_open(read_data=b"encrypted_data")),
            patch("getpass.getpass", return_value="dummy_pass"),
            patch("os.path.isdir", return_value=True),
        ):
            store = PasswordStore(password_store_dir="/home/user/.password-store")
            password = store.show("email/work")
            assert password == "my_secret_password"
            mock_gpg.decrypt_file.assert_called_once()

    def test_password_with_whitespace_stripped(self) -> None:
        """Test that whitespace is properly stripped from password."""
        mock_decrypted = MagicMock()
        mock_decrypted.ok = True
        mock_decrypted.data = b"  password_with_spaces  \n\n"

        mock_gpg = MagicMock()
        mock_gpg.decrypt_file.return_value = mock_decrypted

        with (
            patch("passwordstore_reader.core.gnupg.GPG", return_value=mock_gpg),
            patch("builtins.open", mock_open(read_data=b"encrypted_data")),
            patch("getpass.getpass", return_value="dummy_pass"),
            patch("os.path.isdir", return_value=True),
        ):
            store = PasswordStore(password_store_dir="/home/user/.password-store")
            password = store.show("test")
            assert password == "password_with_spaces"

    def test_nonexistent_entry_raises_error(self) -> None:
        """Test that a nonexistent entry raises RuntimeError."""
        with (
            patch("passwordstore_reader.core.gnupg.GPG"),
            patch("builtins.open", side_effect=FileNotFoundError("No such file")),
            patch("getpass.getpass", return_value="dummy_pass"),
            patch("os.path.isdir", return_value=True),
        ):
            store = PasswordStore(password_store_dir="/home/user/.password-store")
            with pytest.raises(FileNotFoundError):
                store.show("nonexistent")

    def test_multiline_password_allowed(self) -> None:
        """Test that legitimate multiline passwords work (without tree characters)."""
        mock_decrypted = MagicMock()
        mock_decrypted.ok = True
        mock_decrypted.data = b"line1\nline2\nline3"

        mock_gpg = MagicMock()
        mock_gpg.decrypt_file.return_value = mock_decrypted

        with (
            patch("passwordstore_reader.core.gnupg.GPG", return_value=mock_gpg),
            patch("builtins.open", mock_open(read_data=b"encrypted_data")),
            patch("getpass.getpass", return_value="dummy_pass"),
            patch("os.path.isdir", return_value=True),
        ):
            store = PasswordStore(password_store_dir="/home/user/.password-store")
            password = store.show("multiline-entry")
            assert password == "line1\nline2\nline3"

    def test_empty_entry_name(self) -> None:
        """Test behavior with empty entry name."""
        with patch("os.path.isdir", return_value=True):
            store = PasswordStore(password_store_dir="/home/user/.password-store")
            with pytest.raises(RuntimeError) as exc_info:
                store.show("")

            assert "Entry name cannot be empty" in str(exc_info.value)

    def test_entry_with_special_characters(self) -> None:
        """Test entry names with special characters are rejected by the validator."""
        mock_decrypted = MagicMock()
        mock_decrypted.ok = True
        mock_decrypted.data = b"secret123"

        mock_gpg = MagicMock()
        mock_gpg.decrypt_file.return_value = mock_decrypted

        with (
            patch("passwordstore_reader.core.gnupg.GPG", return_value=mock_gpg),
            patch("builtins.open", mock_open(read_data=b"encrypted_data")),
            patch("getpass.getpass", return_value="dummy_pass"),
            patch("os.path.isdir", return_value=True),
        ):
            store = PasswordStore(password_store_dir="/home/user/.password-store")
            with pytest.raises(ValueError) as exc_info:
                store.show("email/user@example.com")
            assert "Invalid path" in str(exc_info.value)

    def test_decryption_failure_raises_error(self) -> None:
        """Test that decryption failure raises RuntimeError."""
        mock_decrypted = MagicMock()
        mock_decrypted.ok = False
        mock_decrypted.status = "decryption failed"

        mock_gpg = MagicMock()
        mock_gpg.decrypt_file.return_value = mock_decrypted

        with (
            patch("passwordstore_reader.core.gnupg.GPG", return_value=mock_gpg),
            patch("builtins.open", mock_open(read_data=b"encrypted_data")),
            patch("getpass.getpass", return_value="dummy_pass"),
            patch("os.path.isdir", return_value=True),
        ):
            store = PasswordStore(password_store_dir="/home/user/.password-store")
            with pytest.raises(RuntimeError) as exc_info:
                store.show("test")
            assert "Failed to decrypt password file for entry 'test'" in str(exc_info.value)
            assert "decryption failed" in str(exc_info.value)

    def test_password_store_dir_used_in_file_path(self) -> None:
        """Test that PASSWORD_STORE_DIR is correctly used in file path."""
        mock_decrypted = MagicMock()
        mock_decrypted.ok = True
        mock_decrypted.data = b"password"

        mock_gpg = MagicMock()
        mock_gpg.decrypt_file.return_value = mock_decrypted

        with (
            patch("passwordstore_reader.core.gnupg.GPG", return_value=mock_gpg),
            patch("builtins.open", mock_open(read_data=b"encrypted_data")) as m,
            patch("getpass.getpass", return_value="dummy_pass"),
            patch("os.path.isdir", return_value=True),
        ):
            store = PasswordStore(password_store_dir="/custom/store/path")
            store.show("test")
            m.assert_called_once_with("/custom/store/path/test.gpg", "rb")

    def test_show_uses_cached_passphrase_without_prompting(self) -> None:
        """Test that a passphrase cached by gpg-agent is used without prompting."""
        mock_decrypted = MagicMock()
        mock_decrypted.ok = True
        mock_decrypted.data = b"cached_secret"

        mock_gpg = MagicMock()
        mock_gpg.decrypt_file.return_value = mock_decrypted

        with (
            patch("passwordstore_reader.core.gnupg.GPG", return_value=mock_gpg),
            patch("builtins.open", mock_open(read_data=b"encrypted_data")),
            patch("getpass.getpass", return_value="dummy_pass") as mock_getpass,
            patch("os.path.isdir", return_value=True),
        ):
            store = PasswordStore(password_store_dir="/home/user/.password-store")
            assert store.show("test") == "cached_secret"
            mock_getpass.assert_not_called()
            mock_gpg.decrypt_file.assert_called_once()
            assert mock_gpg.decrypt_file.call_args.kwargs.get("passphrase") is None

    def test_show_prompts_when_passphrase_not_cached(self) -> None:
        """Test that the passphrase is prompted for once when gpg-agent has none cached."""
        not_cached = MagicMock()
        not_cached.ok = False
        not_cached.status = "decryption failed"
        decrypted = MagicMock()
        decrypted.ok = True
        decrypted.data = b"my_secret_password"

        mock_gpg = MagicMock()
        mock_gpg.decrypt_file.side_effect = [not_cached, decrypted]

        with (
            patch("passwordstore_reader.core.gnupg.GPG", return_value=mock_gpg),
            patch("builtins.open", mock_open(read_data=b"encrypted_data")),
            patch("getpass.getpass", return_value="dummy_pass") as mock_getpass,
            patch("os.path.isdir", return_value=True),
        ):
            store = PasswordStore(password_store_dir="/home/user/.password-store")
            assert store.show("test") == "my_secret_password"
            mock_getpass.assert_called_once()
            first, second = mock_gpg.decrypt_file.call_args_list
            assert first.kwargs.get("passphrase") is None
            assert second.kwargs["passphrase"] == "dummy_pass"

    def test_show_raises_when_decryption_fails_with_and_without_passphrase(self) -> None:
        """Test that RuntimeError is raised after both decryption attempts fail."""
        mock_decrypted = MagicMock()
        mock_decrypted.ok = False
        mock_decrypted.status = "bad passphrase"

        mock_gpg = MagicMock()
        mock_gpg.decrypt_file.return_value = mock_decrypted

        with (
            patch("passwordstore_reader.core.gnupg.GPG", return_value=mock_gpg),
            patch("builtins.open", mock_open(read_data=b"encrypted_data")),
            patch("getpass.getpass", return_value="dummy_pass") as mock_getpass,
            patch("os.path.isdir", return_value=True),
        ):
            store = PasswordStore(password_store_dir="/home/user/.password-store")
            with pytest.raises(RuntimeError) as exc_info:
                store.show("test")
            assert "bad passphrase" in str(exc_info.value)
            mock_getpass.assert_called_once()
            assert mock_gpg.decrypt_file.call_count == 2

    def test_show_drops_gnupg_warnings_from_attempt_without_passphrase(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Test that the expected failure of the cache probe logs no gnupg warnings."""
        not_cached = MagicMock()
        not_cached.ok = False
        decrypted = MagicMock()
        decrypted.ok = True
        decrypted.data = b"my_secret_password"

        def decrypt_file(fh: Any, passphrase: str | None = None) -> MagicMock:
            if passphrase is None:
                logging.getLogger("gnupg").warning("potential problem: ERROR: pkdecrypt_failed")
                return not_cached
            return decrypted

        mock_gpg = MagicMock()
        mock_gpg.decrypt_file.side_effect = decrypt_file

        with (
            patch("passwordstore_reader.core.gnupg.GPG", return_value=mock_gpg),
            patch("builtins.open", mock_open(read_data=b"encrypted_data")),
            patch("getpass.getpass", return_value="dummy_pass"),
            patch("os.path.isdir", return_value=True),
            caplog.at_level(logging.WARNING, logger="gnupg"),
        ):
            store = PasswordStore(password_store_dir="/home/user/.password-store")
            assert store.show("test") == "my_secret_password"
        assert [r for r in caplog.records if r.name == "gnupg"] == []

    def test_show_keeps_gnupg_warnings_from_attempt_with_passphrase(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Test that gnupg warnings from the attempt with a passphrase are still logged."""
        failed = MagicMock()
        failed.ok = False
        failed.status = "bad passphrase"

        def decrypt_file(fh: Any, passphrase: str | None = None) -> MagicMock:
            if passphrase is not None:
                logging.getLogger("gnupg").warning("potential problem: bad passphrase")
            return failed

        mock_gpg = MagicMock()
        mock_gpg.decrypt_file.side_effect = decrypt_file

        with (
            patch("passwordstore_reader.core.gnupg.GPG", return_value=mock_gpg),
            patch("builtins.open", mock_open(read_data=b"encrypted_data")),
            patch("getpass.getpass", return_value="dummy_pass"),
            patch("os.path.isdir", return_value=True),
            caplog.at_level(logging.WARNING, logger="gnupg"),
        ):
            store = PasswordStore(password_store_dir="/home/user/.password-store")
            with pytest.raises(RuntimeError):
                store.show("test")
        assert [r.getMessage() for r in caplog.records if r.name == "gnupg"] == [
            "potential problem: bad passphrase"
        ]

    @pytest.mark.parametrize(
        "stderr",
        [NO_SECRET_KEY_STDERR, NO_SECRET_KEY_STDERR_GPG24],
        ids=["gpg-2.2", "gpg-2.4"],
    )
    def test_show_raises_without_prompting_when_secret_key_missing(self, stderr: str) -> None:
        """Test that a missing secret key is reported as such, without a pointless prompt."""
        no_seckey = MagicMock()
        no_seckey.ok = False
        no_seckey.status = "no secret key"
        no_seckey.stderr = stderr

        mock_gpg = MagicMock()
        mock_gpg.decrypt_file.return_value = no_seckey

        with (
            patch("passwordstore_reader.core.gnupg.GPG", return_value=mock_gpg),
            patch("builtins.open", mock_open(read_data=b"encrypted_data")),
            patch("getpass.getpass", return_value="dummy_pass") as mock_getpass,
            patch("os.path.isdir", return_value=True),
        ):
            store = PasswordStore(password_store_dir="/home/user/.password-store")
            with pytest.raises(RuntimeError) as exc_info:
                store.show("test")
            mock_getpass.assert_not_called()
            mock_gpg.decrypt_file.assert_called_once()
        message = str(exc_info.value)
        assert "entry 'test'" in message
        assert "secret key" in message
        assert "keyring" in message

    def test_show_prompts_again_after_wrong_passphrase(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Test that a wrong passphrase is reported and the prompt is shown again."""
        not_cached = MagicMock()
        not_cached.ok = False
        not_cached.status = "no secret key"
        not_cached.stderr = NOT_CACHED_STDERR
        wrong = MagicMock()
        wrong.ok = False
        wrong.status = "no secret key"
        wrong.stderr = WRONG_PASSPHRASE_STDERR
        decrypted = MagicMock()
        decrypted.ok = True
        decrypted.data = b"my_secret_password"

        mock_gpg = MagicMock()
        mock_gpg.decrypt_file.side_effect = [not_cached, wrong, decrypted]

        with (
            patch("passwordstore_reader.core.gnupg.GPG", return_value=mock_gpg),
            patch("builtins.open", mock_open(read_data=b"encrypted_data")),
            patch("getpass.getpass", side_effect=["typo", "right"]) as mock_getpass,
            patch("os.path.isdir", return_value=True),
        ):
            store = PasswordStore(password_store_dir="/home/user/.password-store")
            assert store.show("test") == "my_secret_password"
            assert mock_getpass.call_count == 2
            passphrases = [c.kwargs.get("passphrase") for c in mock_gpg.decrypt_file.call_args_list]
            assert passphrases == [None, "typo", "right"]
        assert "Wrong passphrase" in capsys.readouterr().err

    def test_show_raises_after_three_wrong_passphrases(self) -> None:
        """Test that prompting stops after three wrong passphrases with a clear error."""
        not_cached = MagicMock()
        not_cached.ok = False
        not_cached.status = "no secret key"
        not_cached.stderr = NOT_CACHED_STDERR
        wrong = MagicMock()
        wrong.ok = False
        wrong.status = "no secret key"
        wrong.stderr = WRONG_PASSPHRASE_STDERR

        mock_gpg = MagicMock()
        mock_gpg.decrypt_file.side_effect = [not_cached, wrong, wrong, wrong]

        with (
            patch("passwordstore_reader.core.gnupg.GPG", return_value=mock_gpg),
            patch("builtins.open", mock_open(read_data=b"encrypted_data")),
            patch("getpass.getpass", return_value="typo") as mock_getpass,
            patch("os.path.isdir", return_value=True),
        ):
            store = PasswordStore(password_store_dir="/home/user/.password-store")
            with pytest.raises(RuntimeError) as exc_info:
                store.show("test")
            assert mock_getpass.call_count == 3
            assert mock_gpg.decrypt_file.call_count == 4
        assert "entry 'test'" in str(exc_info.value)
        assert "wrong passphrase" in str(exc_info.value)

    @pytest.mark.parametrize(
        "stderr",
        [NOT_CACHED_STDERR, NOT_CACHED_STDERR_GPG24],
        ids=["gpg-2.2", "gpg-2.4"],
    )
    def test_show_prompts_when_secret_key_present_but_not_cached(self, stderr: str) -> None:
        """Test that NO_SECKEY lines do not stop the prompt while the own key needs a passphrase."""
        not_cached = MagicMock()
        not_cached.ok = False
        not_cached.status = "no secret key"
        not_cached.stderr = stderr
        decrypted = MagicMock()
        decrypted.ok = True
        decrypted.data = b"my_secret_password"

        mock_gpg = MagicMock()
        mock_gpg.decrypt_file.side_effect = [not_cached, decrypted]

        with (
            patch("passwordstore_reader.core.gnupg.GPG", return_value=mock_gpg),
            patch("builtins.open", mock_open(read_data=b"encrypted_data")),
            patch("getpass.getpass", return_value="dummy_pass") as mock_getpass,
            patch("os.path.isdir", return_value=True),
        ):
            store = PasswordStore(password_store_dir="/home/user/.password-store")
            assert store.show("test") == "my_secret_password"
            mock_getpass.assert_called_once()


def _passphrase_file(tmp_path: Path, mode: int = 0o600, content: str = "file_pass\n") -> Path:
    path = tmp_path / "passphrase"
    path.write_text(content)
    path.chmod(mode)
    return path


class TestPassphraseFile:
    """Tests for decrypting with a passphrase file instead of a prompt."""

    @staticmethod
    def _not_cached() -> MagicMock:
        result = MagicMock()
        result.ok = False
        result.status = "no secret key"
        result.stderr = NOT_CACHED_STDERR
        return result

    @staticmethod
    def _decrypted() -> MagicMock:
        result = MagicMock()
        result.ok = True
        result.data = b"my_secret_password"
        return result

    @staticmethod
    def _wrong_passphrase() -> MagicMock:
        result = MagicMock()
        result.ok = False
        result.status = "no secret key"
        result.stderr = WRONG_PASSPHRASE_STDERR
        return result

    @pytest.mark.parametrize("mode", [0o600, 0o400])
    def test_show_uses_passphrase_file_without_prompting(self, tmp_path: Path, mode: int) -> None:
        """Test that the passphrase file is used, without its trailing newline and no prompt."""
        passphrase_file = _passphrase_file(tmp_path, mode)
        mock_gpg = MagicMock()
        mock_gpg.decrypt_file.side_effect = [self._not_cached(), self._decrypted()]

        with (
            patch("passwordstore_reader.core.gnupg.GPG", return_value=mock_gpg),
            patch("builtins.open", mock_open(read_data=b"encrypted_data")),
            patch("getpass.getpass", return_value="dummy_pass") as mock_getpass,
            patch("os.path.isdir", return_value=True),
        ):
            store = PasswordStore(
                "/home/user/.password-store", passphrase_file=str(passphrase_file)
            )
            assert store.show("test") == "my_secret_password"
            mock_getpass.assert_not_called()
            first, second = mock_gpg.decrypt_file.call_args_list
            assert first.kwargs.get("passphrase") is None
            assert second.kwargs["passphrase"] == "file_pass"

    def test_passphrase_file_from_environment(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Test that PASSWORD_STORE_PASSPHRASE_FILE sets the passphrase file."""
        passphrase_file = _passphrase_file(tmp_path)
        monkeypatch.setenv("PASSWORD_STORE_PASSPHRASE_FILE", str(passphrase_file))
        with patch("os.path.isdir", return_value=True):
            store = PasswordStore("/home/user/.password-store")
        assert store.passphrase_file == str(passphrase_file)

    def test_passphrase_file_argument_overrides_environment(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Test that the passphrase_file argument takes precedence over the environment."""
        monkeypatch.setenv("PASSWORD_STORE_PASSPHRASE_FILE", "/env/passphrase")
        with patch("os.path.isdir", return_value=True):
            store = PasswordStore("/home/user/.password-store", passphrase_file="/arg/passphrase")
        assert store.passphrase_file == "/arg/passphrase"

    def test_no_passphrase_file_by_default(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Test that without argument and environment variable no passphrase file is set."""
        monkeypatch.delenv("PASSWORD_STORE_PASSPHRASE_FILE", raising=False)
        with patch("os.path.isdir", return_value=True):
            store = PasswordStore("/home/user/.password-store")
        assert store.passphrase_file is None

    @pytest.mark.parametrize("mode", [0o640, 0o604, 0o660, 0o644, 0o620])
    def test_show_refuses_passphrase_file_accessible_by_others(
        self, tmp_path: Path, mode: int
    ) -> None:
        """Test that a passphrase file with group or other permissions is refused unread."""
        passphrase_file = _passphrase_file(tmp_path, mode)
        mock_gpg = MagicMock()
        mock_gpg.decrypt_file.side_effect = [self._not_cached(), self._decrypted()]

        with (
            patch("passwordstore_reader.core.gnupg.GPG", return_value=mock_gpg),
            patch("builtins.open", mock_open(read_data=b"encrypted_data")),
            patch("getpass.getpass", return_value="dummy_pass") as mock_getpass,
            patch("os.path.isdir", return_value=True),
        ):
            store = PasswordStore(
                "/home/user/.password-store", passphrase_file=str(passphrase_file)
            )
            with pytest.raises(RuntimeError) as exc_info:
                store.show("test")
            mock_getpass.assert_not_called()
            mock_gpg.decrypt_file.assert_called_once()
        message = str(exc_info.value)
        assert str(passphrase_file) in message
        assert oct(mode)[2:] in message

    def test_show_raises_on_wrong_passphrase_in_file(self, tmp_path: Path) -> None:
        """Test that a wrong passphrase in the file raises at once, without retry or prompt."""
        passphrase_file = _passphrase_file(tmp_path)
        mock_gpg = MagicMock()
        mock_gpg.decrypt_file.side_effect = [
            self._not_cached(),
            self._wrong_passphrase(),
            self._decrypted(),
        ]

        with (
            patch("passwordstore_reader.core.gnupg.GPG", return_value=mock_gpg),
            patch("builtins.open", mock_open(read_data=b"encrypted_data")),
            patch("getpass.getpass", return_value="dummy_pass") as mock_getpass,
            patch("os.path.isdir", return_value=True),
        ):
            store = PasswordStore(
                "/home/user/.password-store", passphrase_file=str(passphrase_file)
            )
            with pytest.raises(RuntimeError) as exc_info:
                store.show("test")
            mock_getpass.assert_not_called()
            assert mock_gpg.decrypt_file.call_count == 2
        message = str(exc_info.value)
        assert "wrong passphrase" in message
        assert str(passphrase_file) in message

    def test_show_never_prompts_when_passphrase_file_attempt_fails_otherwise(
        self, tmp_path: Path
    ) -> None:
        """Test that any other failure with the passphrase file raises, without a prompt."""
        passphrase_file = _passphrase_file(tmp_path)
        failed = MagicMock()
        failed.ok = False
        failed.status = "decryption failed"
        failed.stderr = ""
        mock_gpg = MagicMock()
        mock_gpg.decrypt_file.side_effect = [self._not_cached(), failed, self._decrypted()]

        with (
            patch("passwordstore_reader.core.gnupg.GPG", return_value=mock_gpg),
            patch("builtins.open", mock_open(read_data=b"encrypted_data")),
            patch("getpass.getpass", return_value="dummy_pass") as mock_getpass,
            patch("os.path.isdir", return_value=True),
        ):
            store = PasswordStore(
                "/home/user/.password-store", passphrase_file=str(passphrase_file)
            )
            with pytest.raises(RuntimeError) as exc_info:
                store.show("test")
            mock_getpass.assert_not_called()
            assert mock_gpg.decrypt_file.call_count == 2
        assert "decryption failed" in str(exc_info.value)
