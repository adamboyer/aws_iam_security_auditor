from aws_iam_security_auditor.reporting import *
from aws_iam_security_auditor.models import SecurityFinding
from pathlib import Path
import pytest

def test_build_high_risk_iam_findings():
    #Arrange
    mock_role_name = "PaymentProcessingRole"
    mock_policy_name = "CustomPaymentPolicy"
    mock_matches = [
        (1, "iam:PassRole"),
        (2, "iam:CreateAccessKey")
    ]

    expected_result = [
        SecurityFinding(
            rule_id="IAM-004",
            severity="REVIEW",
            role_name="PaymentProcessingRole",
            policy_name="CustomPaymentPolicy",
            statement_number=1,
            description="Can pass privileged IAM roles to AWS services",
            action="iam:PassRole"
        ),
        SecurityFinding(
            rule_id="IAM-004",
            severity="REVIEW",
            role_name="PaymentProcessingRole",
            policy_name="CustomPaymentPolicy",
            statement_number=2,
            description="Can create long-lived IAM user credentials.",
            action="iam:CreateAccessKey"
        ),
    ]

    #Act
    result = build_high_risk_iam_findings(mock_role_name, mock_policy_name, mock_matches)

    #Assert
    assert result == expected_result


def test_build_full_admin_findings_with_one_match():
    #Arrange
    mock_role_name = "AdminRole"
    mock_policy_name = "CustomPolicy"
    mock_matches = [1]

    expected_result = [
        SecurityFinding(
            rule_id="IAM-001",
            severity="HIGH",
            role_name=mock_role_name,
            policy_name=mock_policy_name,
            statement_number=1,
            description="Policy statement allows all actions on all resources.",
            action=None
        )
    ]

    #Act
    result = build_full_admin_findings(mock_role_name, mock_policy_name, mock_matches)

    #Assert
    assert result == expected_result

def test_build_full_admin_findings_with_multiple_matches():
    #Arrange
    mock_role_name = "AdminRole"
    mock_policy_name = "CustomPolicy"
    mock_matches = [1,3]

    expected_result = [
        SecurityFinding(
            rule_id="IAM-001",
            severity="HIGH",
            role_name=mock_role_name,
            policy_name=mock_policy_name,
            statement_number=1,
            description="Policy statement allows all actions on all resources.",
            action=None
        ),
        SecurityFinding(
            rule_id="IAM-001",
            severity="HIGH",
            role_name=mock_role_name,
            policy_name=mock_policy_name,
            statement_number=3,
            description="Policy statement allows all actions on all resources.",
            action=None
        )
    ]

    #Act
    result = build_full_admin_findings(mock_role_name, mock_policy_name, mock_matches)

    #Assert
    assert result == expected_result

def test_build_full_admin_findings_with_no_matches():
    #Arrange
    mock_role_name = "AdminRole"
    mock_policy_name = "CustomPolicy"
    mock_matches = []

    expected_result = []

    #Act
    result = build_full_admin_findings(mock_role_name, mock_policy_name, mock_matches)

    #Assert
    assert result == expected_result


def test_build_service_wildcard_findings_with_one_match():
    #Arrange
    mock_role_name = "PaymentProccessingRole"
    mock_policy_name = "CustomPaymentPolicy"
    mock_matches = [
        (1, "iam:*")
    ]

    expected_result = [
        SecurityFinding(
            rule_id="IAM-002",
            severity="REVIEW",
            role_name=mock_role_name,
            policy_name=mock_policy_name,
            statement_number=1,
            description="Policy statement allows all actions for an AWS service.",
            action="iam:*"
        )
    ]

    #Act
    result = build_service_wildcard_findings(mock_role_name, mock_policy_name, mock_matches)

    #Assert
    assert result == expected_result

def test_build_service_wildcard_findings_with_multiple_matches():
    #Arrange
    mock_role_name = "AppRole"
    mock_policy_name = "ApplicationRole"
    mock_matches = [
        (1, "s3:*"),
        (3, "kms:*")
    ]

    expected_result = [
        SecurityFinding(
            rule_id="IAM-002",
            severity="REVIEW",
            role_name=mock_role_name,
            policy_name=mock_policy_name,
            statement_number=1,
            description="Policy statement allows all actions for an AWS service.",
            action="s3:*"
        ),
        SecurityFinding(
            rule_id="IAM-002",
            severity="REVIEW",
            role_name=mock_role_name,
            policy_name=mock_policy_name,
            statement_number=3,
            description="Policy statement allows all actions for an AWS service.",
            action="kms:*"
        )
    ]

    #Act
    result = build_service_wildcard_findings(mock_role_name, mock_policy_name, mock_matches)

    #Assert
    assert result == expected_result

def test_build_service_wildcard_findings_with_no_matches():
    #Arrange
    mock_role_name = "AppRole"
    mock_policy_name = "ApplicationPolicy"
    mock_matches = []

    expected_result = []

    #Act
    result = build_service_wildcard_findings(mock_role_name, mock_policy_name, mock_matches)

    #Assert
    assert result == expected_result

def test_build_broad_resource_findings_with_one_match():
    #Arrange
    mock_role_name = "MockRole"
    mock_policy_name = "MockPolicy"
    mock_matches = [1]

    expected_result = [
        SecurityFinding(
            rule_id="IAM-003",
            severity="REVIEW",
            role_name=mock_role_name,
            policy_name=mock_policy_name,
            statement_number=1,
            description="Policy statement allows access to all resources.",
            action=None
        )
    ]

    #Act
    result = build_broad_resource_findings(mock_role_name, mock_policy_name, mock_matches)

    #Assert
    assert result == expected_result

def test_build_broad_resource_findings_with_multiple_matches():
    #Arrange
    mock_role_name = "MockRole"
    mock_policy_name = "MockPolicy"
    mock_matches = [1,5,9]

    expected_result = [
        SecurityFinding(
            rule_id="IAM-003",
            severity="REVIEW",
            role_name=mock_role_name,
            policy_name=mock_policy_name,
            statement_number=1,
            description="Policy statement allows access to all resources.",
            action=None
        ),
        SecurityFinding(
            rule_id="IAM-003",
            severity="REVIEW",
            role_name=mock_role_name,
            policy_name=mock_policy_name,
            statement_number=5,
            description="Policy statement allows access to all resources.",
            action=None
        ),
        SecurityFinding(
            rule_id="IAM-003",
            severity="REVIEW",
            role_name=mock_role_name,
            policy_name=mock_policy_name,
            statement_number=9,
            description="Policy statement allows access to all resources.",
            action=None
        )
    ]

    #Act
    result = build_broad_resource_findings(mock_role_name, mock_policy_name, mock_matches)

    #Assert
    assert result == expected_result

def test_build_broad_resource_findings_with_no_matches():
    #Arrange
    mock_role_name = "MockRole"
    mock_policy_name = "MockPolicy"
    mock_matches = []

    expected_result = []

    #Act
    result = build_broad_resource_findings(mock_role_name, mock_policy_name, mock_matches)

    #Assert
    assert result == expected_result

def test_build_wildcard_principal_findings():
    #Arrange
    mock_role_name = "MockRole"
    mock_matches = [
        (1, "STS:ASSUMEROLE"),
        (2, "sts:ASSUMEROLE"),
        (6, "sts:AssumeRole")
    ]
    expected_result = [
        SecurityFinding(
            rule_id="IAM-005",
            severity="HIGH",
            role_name=mock_role_name,
            policy_name="AssumeRolePolicy",
            statement_number=1,
            description="Wildcard principal permits sts:AssumeRole",
            action="STS:ASSUMEROLE"
        ),
        SecurityFinding(
            rule_id="IAM-005",
            severity="HIGH",
            role_name=mock_role_name,
            policy_name="AssumeRolePolicy",
            statement_number=2,
            description="Wildcard principal permits sts:AssumeRole",
            action="sts:ASSUMEROLE"
        ),
        SecurityFinding(
            rule_id="IAM-005",
            severity="HIGH",
            role_name=mock_role_name,
            policy_name="AssumeRolePolicy",
            statement_number=6,
            description="Wildcard principal permits sts:AssumeRole",
            action="sts:AssumeRole"
        ),
    ]

    #Act
    result = build_wildcard_principal_findings(mock_role_name, mock_matches)

    #Assert
    assert False == True
    assert result == expected_result

def test_build_cross_account_trust_findings():
    #Arrange
    mock_role_name = "MockRole"
    mock_matches = [
        (1, "arn:aws:iam::555666777888:role/ExternalRole", "555666777888", "STS:AssumeRole"),
        (2, "arn:aws:iam::555666777888:role/ExternalRole", "555666777888", "sts:AssumeRole"),
        (3, "arn:aws:iam::555666777888:role/ExternalRole", "555666777888", "STS:ASSUMEROLE"),
    ]
    expected_result = [
        SecurityFinding(
            rule_id="IAM-006",
            severity="REVIEW",
            role_name=mock_role_name,
            policy_name="AssumeRolePolicy",
            statement_number=1,
            description=(
                "Role trusts principal arn:aws:iam::555666777888:role/ExternalRole "
                "from external AWS account 555666777888"
            ),
            action="STS:AssumeRole"
        ),
        SecurityFinding(
            rule_id="IAM-006",
            severity="REVIEW",
            role_name=mock_role_name,
            policy_name="AssumeRolePolicy",
            statement_number=2,
            description=(
                "Role trusts principal arn:aws:iam::555666777888:role/ExternalRole "
                "from external AWS account 555666777888"
            ),
            action="sts:AssumeRole"
        ),
        SecurityFinding(
            rule_id="IAM-006",
            severity="REVIEW",
            role_name=mock_role_name,
            policy_name="AssumeRolePolicy",
            statement_number=3,
            description=(
                "Role trusts principal arn:aws:iam::555666777888:role/ExternalRole "
                "from external AWS account 555666777888"
            ),
            action="STS:ASSUMEROLE"
        ),
    ]

    #Act
    result = build_cross_account_trust_findings(mock_role_name, mock_matches)

    #Assert
    assert result == expected_result

def test_analyze_policy_with_full_admin():
    #Arrange
    mock_role_name = "MockRole"
    mock_policy_name = "MockPolicy"
    mock_policy_doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
            "Effect": "Allow",
            "Action": "*",
            "Resource": ["s3:getobject","*"]
            }
        ]

    }
    expected_result = [
        SecurityFinding(
            rule_id="IAM-001",
            severity="HIGH",
            role_name=mock_role_name,
            policy_name=mock_policy_name,
            statement_number=1,
            description="Policy statement allows all actions on all resources.",
            action=None
        ),
        SecurityFinding(
            rule_id="IAM-003",
            severity="REVIEW",
            role_name=mock_role_name,
            policy_name=mock_policy_name,
            statement_number=1,
            description="Policy statement allows access to all resources.",
            action=None
        ),
    ]

    #Act
    result = analyze_policy(mock_role_name, mock_policy_name, mock_policy_doc)

    #Assert
    assert result == expected_result

def test_analyze_policy_with_iam_wildcard():
    #Arrange
    mock_role_name = "MockRole"
    mock_policy_name = "MockPolicy"
    mock_policy_doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
            "Effect": "Allow",
            "Action": "iam:*",
            "Resource": "*"
            }
        ]

    }
    expected_result = [
        SecurityFinding(
            rule_id="IAM-002",
            severity="REVIEW",
            role_name=mock_role_name,
            policy_name=mock_policy_name,
            statement_number=1,
            description="Policy statement allows all actions for an AWS service.",
            action="iam:*"
        ),
        SecurityFinding(
            rule_id="IAM-003",
            severity="REVIEW",
            role_name=mock_role_name,
            policy_name=mock_policy_name,
            statement_number=1,
            description="Policy statement allows access to all resources.",
            action=None
        ),
    ]

    #Act
    result = analyze_policy(mock_role_name, mock_policy_name, mock_policy_doc)

    #Assert
    assert result == expected_result

def test_analyze_policy_with_high_risk_iam_action():
    #Arrange
    mock_role_name = "MockRole"
    mock_policy_name = "MockPolicy"
    mock_policy_doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
            "Effect": "Allow",
            "Action": "IAM:PUTROLEPOLICY",
            "Resource": "arn:aws:s3:::example-bucket/cat.png"
            }
        ]

    }
    expected_result = [
        SecurityFinding(
            rule_id="IAM-004",
            severity="REVIEW",
            role_name=mock_role_name,
            policy_name=mock_policy_name,
            statement_number=1,
            description="Can add or modify inline role permissions.",
            action="IAM:PUTROLEPOLICY"
        )
    ]

    #Act
    result = analyze_policy(mock_role_name, mock_policy_name, mock_policy_doc)

    #Assert
    assert result == expected_result

def test_analyze_policy_no_matching_permissions():
    #Arrange
    mock_role_name = "MockRole"
    mock_policy_name = "MockPolicy"
    mock_policy_doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
            "Effect": "Deny",
            "Action": "IAM:PUTROLEPOLICY",
            "Resource": "*"
            }
        ]

    }
    expected_result = []

    #Act
    result = analyze_policy(mock_role_name, mock_policy_name, mock_policy_doc)

    #Assert
    assert result == expected_result

def test_export_findings_to_json_with_nonexistent_dir(tmp_path):
    #Arrange
    mock_role_name = "MockRule"
    mock_policy_name = "MockPolicy"
    mock_findings = [
        SecurityFinding(
            rule_id="IAM-004",
            severity="REVIEW",
            role_name=mock_role_name,
            policy_name=mock_policy_name,
            statement_number=1,
            description="Can add or modify inline role permissions.",
            action="IAM:PUTROLEPOLICY"
        )
    ]

    mock_file_path = tmp_path / "fake_dir" / "findings.json"

    #Act/Assert
    with pytest.raises(FileNotFoundError):
        export_findings_to_json(mock_findings, mock_file_path)


    

def test_export_findings_to_json(tmp_path):
    #Arrange
    mock_role_name = "MockRule"
    mock_policy_name = "MockPolicy"
    mock_findings = [
        SecurityFinding(
            rule_id="IAM-004",
            severity="REVIEW",
            role_name=mock_role_name,
            policy_name=mock_policy_name,
            statement_number=1,
            description="Can add or modify inline role permissions.",
            action="IAM:PUTROLEPOLICY"
        ),
        SecurityFinding(
            rule_id="IAM-002",
            severity="REVIEW",
            role_name=mock_role_name,
            policy_name=mock_policy_name,
            statement_number=1,
            description="Policy statement allows all actions for an AWS service.",
            action="iam:*"
        ),
        SecurityFinding(
            rule_id="IAM-003",
            severity="REVIEW",
            role_name=mock_role_name,
            policy_name=mock_policy_name,
            statement_number=1,
            description="Policy statement allows access to all resources.",
            action=None
        ),
        SecurityFinding(
            rule_id="IAM-004",
            severity="REVIEW",
            role_name="PaymentProcessingRole",
            policy_name="CustomPaymentPolicy",
            statement_number=1,
            description="Can pass privileged IAM roles to AWS services",
            action="iam:PassRole"
        ),
        SecurityFinding(
            rule_id="IAM-004",
            severity="REVIEW",
            role_name="PaymentProcessingRole",
            policy_name="CustomPaymentPolicy",
            statement_number=2,
            description="Can create long-lived IAM user credentials.",
            action="iam:CreateAccessKey"
        )
    ]


    expected_json_file_path = tmp_path / "findings.json"

    expected_json_from_file = [
        {
            "rule_id": "IAM-004",
            "severity": "REVIEW",
            "role_name": mock_role_name,
            "policy_name": mock_policy_name,
            "statement_number": 1,
            "description": "Can add or modify inline role permissions.",
            "action": "IAM:PUTROLEPOLICY"
        },
        {
            "rule_id": "IAM-002",
            "severity": "REVIEW",
            "role_name": mock_role_name,
            "policy_name": mock_policy_name,
            "statement_number": 1,
            "description":"Policy statement allows all actions for an AWS service.",
            "action":"iam:*"
        },
        {
            "rule_id": "IAM-003",
            "severity":"REVIEW",
            "role_name":mock_role_name,
            "policy_name":mock_policy_name,
            "statement_number":1,
            "description":"Policy statement allows access to all resources.",
            "action":None
        },
        {
            "rule_id": "IAM-004",
            "severity":"REVIEW",
            "role_name":"PaymentProcessingRole",
            "policy_name":"CustomPaymentPolicy",
            "statement_number":1,
            "description":"Can pass privileged IAM roles to AWS services",
            "action":"iam:PassRole"
        },
        {
            "rule_id": "IAM-004",
            "severity":"REVIEW",
            "role_name":"PaymentProcessingRole",
            "policy_name":"CustomPaymentPolicy",
            "statement_number":2,
            "description":"Can create long-lived IAM user credentials.",
            "action":"iam:CreateAccessKey"
        }
    ]

    #Act
    result = export_findings_to_json(mock_findings, expected_json_file_path)

    #Assert
    assert result == expected_json_file_path

    with open(result, "r") as f:
        data = json.load(f)

    assert data == expected_json_from_file