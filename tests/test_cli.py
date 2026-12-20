import sys
import pytest
from aws_iam_security_auditor.cli import parse_arguments
from aws_iam_security_auditor.exceptions import InvalidOutputPath
from pathlib import Path

def test_parse_arguments(monkeypatch, tmp_path):
    #Arrange
    monkeypatch.setattr(sys, "argv", ["cli.py", "--profile", "default", "--output", str(tmp_path / "findings.json")])

    #Act
    result = parse_arguments()

    #Assert
    assert result == {"profile": "default", "output": tmp_path / "findings.json"}

def test_parse_arguments_with_bad_output_path(monkeypatch, capsys):
    #Arrange
    monkeypatch.setattr(sys, "argv", ["cli.py", "--profile", "default", "--output", "./doesnotexist/findings.json"])

    #Act
    with pytest.raises(InvalidOutputPath) as exc_output:
        parse_arguments()

    error_msg = str(exc_output.value)

    #Assert
    assert error_msg == "All directories in the --output path must already exist, you provided ./doesnotexist/findings.json"


def test_parse_aruguments_without_output(monkeypatch):
    #Arrange
    monkeypatch.setattr(sys, "argv", ["cli.py", "--profile", "default"])

    #Act
    result = parse_arguments()

    #Assert
    assert result == {"profile": "default", "output":Path("./reports/findings.json")}