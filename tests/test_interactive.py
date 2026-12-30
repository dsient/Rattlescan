"""Interactive shell hardening and menu workflow tests."""

from __future__ import annotations

import io
import sys
from pathlib import Path

import rattlescan.interactive as interactive
from rattlescan.cli import main
from rattlescan.interactive import safe_text


class FakeStdin(io.StringIO):
    def isatty(self) -> bool:
        return True


def test_safe_text_strips_terminal_controls_and_bidi() -> None:
    cleaned = safe_text("ok\x1b[31mred\x07\u202eevil\n")
    assert "\x1b" not in cleaned
    assert "\x07" not in cleaned
    assert "\u202e" not in cleaned
    assert "ok" in cleaned and "evil" in cleaned


def test_interactive_refuses_non_tty(monkeypatch, capsys) -> None:
    monkeypatch.setattr(interactive, "_stdin_is_tty", lambda: False)
    assert main(["interactive"]) == 2
    assert "terminal (TTY)" in capsys.readouterr().err


def test_interactive_menu_doctor_and_quit(monkeypatch, capsys) -> None:
    monkeypatch.setattr(interactive, "_stdin_is_tty", lambda: True)
    monkeypatch.setattr(sys, "stdin", FakeStdin("\n10\n14\n"))
    code = main(["interactive", "--no-color"])
    assert code == 0
    out = capsys.readouterr().out
    assert "Rattlescan Environment" in out
    assert "Goodbye." in out


def test_interactive_unknown_action_reprompts(monkeypatch, capsys) -> None:
    monkeypatch.setattr(interactive, "_stdin_is_tty", lambda: True)
    monkeypatch.setattr(sys, "stdin", FakeStdin("\nnot-a-command\n14\n"))
    assert main(["interactive", "--no-color"]) == 0
    assert "Unknown action" in capsys.readouterr().out


def test_interactive_wipe_requires_literal_confirmation(
    monkeypatch, tmp_path: Path, capsys
) -> None:
    target = tmp_path / "secret.txt"
    target.write_bytes(b"keep me")
    monkeypatch.setattr(interactive, "_stdin_is_tty", lambda: True)
    # Accept target/method/defaults, decline dry-run-only, confirm, then fail typed WIPE.
    monkeypatch.setattr(
        sys,
        "stdin",
        FakeStdin("\n9\n\n\n\n\nn\ny\nNO\n14\n"),
    )
    assert main(["interactive", str(target), "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "Confirmation did not match" in out
    assert target.read_bytes() == b"keep me"


def test_interactive_strip_copy_flow(monkeypatch, tmp_path: Path, capsys) -> None:
    from conftest import make_jpeg

    src = make_jpeg(tmp_path / "photo.jpg")
    dst = tmp_path / "photo.cleaned.jpg"
    monkeypatch.setattr(interactive, "_stdin_is_tty", lambda: True)
    # action, path, mode, keep-icc, keep-orientation, strip-embedded, destination, quit
    monkeypatch.setattr(sys, "stdin", FakeStdin("2\n\n\n\n\n\n\n14\n"))
    assert main(["interactive", str(src), "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "OK:" in out
    assert dst.is_file()
    assert src.read_bytes()[:2] == b"\xff\xd8"


def test_interactive_edit_filesystem_flow(monkeypatch, tmp_path: Path, capsys) -> None:
    target = tmp_path / "note.txt"
    target.write_text("hello", encoding="utf-8")
    monkeypatch.setattr(interactive, "_stdin_is_tty", lambda: True)
    # action, path, kind, mtime, atime, chmod, xattr blank, remove-xattr blank, quit
    monkeypatch.setattr(sys, "stdin", FakeStdin("3\n\n\n@1600000000\n\n0600\n\n\n14\n"))
    assert main(["interactive", str(target), "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "Updated" in out
    assert int(target.stat().st_mtime) == 1_600_000_000
    assert target.stat().st_mode & 0o777 == 0o600
