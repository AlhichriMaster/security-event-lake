"""Only mask commands may expose email-like tfvars values to the runner."""

import io

from tools.mask_tfvars_emails import main, mask_commands


def test_masks_all_matches_once_without_echoing_tfvars():
    assert mask_commands(
        'ops = ["person@example.com", "first.last+ops@example.com"]\n'
        '# person@example.com\nowner = "another@example.com"\n'
        'private_value = "DO_NOT_PRINT"'
    ) == [
        "::add-mask::person@example.com",
        "::add-mask::first.last+ops@example.com",
        "::add-mask::another@example.com",
    ]


def test_workflow_command_percent_escaping():
    assert mask_commands('ops = "person%0A@example.com"') == ["::add-mask::person%250A@example.com"]


def test_no_emails():
    assert mask_commands('region = "us-east-1"\n') == []


def test_stdin_entrypoint(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO('ops = "person@example.com"\n'))
    main()
    captured = capsys.readouterr()
    assert captured.out == "::add-mask::person@example.com\n"
    assert captured.err == ""
