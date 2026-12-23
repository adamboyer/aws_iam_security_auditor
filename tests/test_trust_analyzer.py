from textwrap import dedent

from aws_iam_security_auditor.trust_analyzer import *

def test_extract_trust_statements_from_role():
    #Arrange
    mock_role = {
        "AssumeRolePolicyDocument" : {
            "Statement": {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sts:AssumeRole"
            }
        }
    }

    #Act
    result = extract_trust_statements_from_role(mock_role)

    #Assert
    assert result == [
        {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sts:AssumeRole"
        }
    ]

def test_analyze_role_trust(capsys):
    #Arrange
    mock_role = {
        "RoleName": "TestRole",
        "AssumeRolePolicyDocument" : {
            "Statement": {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sts:AssumeRole"
            }
        }
    }

    #Act
    analyze_role_trust(mock_role)

    #Assert
    captured = capsys.readouterr()

    assert captured.out == dedent("""\
        IAM Role: TestRole
        --------------------------------
        Trust Statement 1
        \tEffect: Allow
        \tPrincipal: *
        \tAction: sts:AssumeRole
        \tCondition: None

    """)

def test_detect_wildcard_principal():
    #Arrange
    mock_roles = [
        {
            "RoleName": "FakeRole1",
            "AssumeRolePolicyDocument": {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "sts:AssumeRole"
                    }
                ]
            }
        },
        {
            "RoleName": "FakeRole2",
            "AssumeRolePolicyDocument": {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "*"},
                        "Action": "STS:ASSUMEROLE"
                    }
                ]
            }
        },
        {
            "RoleName": "FakeRole3",
            "AssumeRolePolicyDocument": {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": ["qwerqwerqwer", "*"]},
                        "Action": ["sts:TagSession", "sts:AssumeRole"]
                    }
                ]
            }
        },
        {
            "RoleName": "FakeRole4",
            "AssumeRolePolicyDocument": {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "sts:TagSession"
                    }
                ]
            }
        },
        {
            "RoleName": "FakeRole5",
            "AssumeRolePolicyDocument": {
                "Statement": [
                    {
                        "Effect": "Deny",
                        "Principal": "*",
                        "Action": "sts:AssumeRole"
                    }
                ]
            }
        },
        {
            "RoleName": "FakeRole5",
            "AssumeRolePolicyDocument": {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "lambda.amazonaws.com"},
                        "Action": "sts:AssumeRole"
                    }
                ]
            }
        }
    ]

    expected_result = [
        [(1, 'sts:AssumeRole')],
        [(1, 'STS:ASSUMEROLE')],
        [(1, 'sts:AssumeRole')],
        [],
        [],
        []
    ]

    #Act
    result = []
    for role in mock_roles:
        result.append(detect_wildcard_principal(role))

    #Assert
    assert result == expected_result

def test_detect_cross_account_trust():
    mock_account_id = "111222333444" 
    mock_roles = [
        {
            "RoleName": "FakeRole1",
            "AssumeRolePolicyDocument": {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {
                            "AWS": "111222333444"
                        },
                        "Action": "sts:ASSUMEROLE"
                    }
                ]
            }
        },
        {
            "RoleName": "FakeRole2",
            "AssumeRolePolicyDocument": {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {
                            "AWS": "555666777888"
                        },
                        "Action": "STS:AssumeRole"
                    }
                ]
            }
        },
        {
            "RoleName": "FakeRole3",
            "AssumeRolePolicyDocument": {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {
                            "AWS": "arn:aws:iam::555666777888:role/ExternalRole"
                        },
                        "Action": "sts:assumerole"
                    }
                ]
            }
        },
        {
            "RoleName": "FakeRole4",
            "AssumeRolePolicyDocument": {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {
                            "AWS": "arn:aws:iam::111222333444:role/InternalRole"
                        },
                        "Action": "sts:AssumeRole"
                    }
                ]
            }
        },
        {
            "RoleName": "FakeRole5",
            "AssumeRolePolicyDocument": {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {
                            "AWS": [
                                "arn:aws:iam::111222333444:role/InternalRole",
                                "arn:aws:iam::555666777888:role/ExternalRole",
                                "arn:aws:iam::555666777888:user/ExternalUser",
                            ]
                        },
                        "Action": "sts:AssumeRole"
                    }
                ]
            }
        }
    ]
    expected_result = [
        [],
        [(1, '555666777888', '555666777888', "STS:AssumeRole")],
        [(1, 'arn:aws:iam::555666777888:role/ExternalRole', '555666777888', "sts:assumerole")],
        [],
        [
            (1, 'arn:aws:iam::555666777888:role/ExternalRole', '555666777888', "sts:AssumeRole"),
            (1, 'arn:aws:iam::555666777888:user/ExternalUser', '555666777888', "sts:AssumeRole")
        ]
    ]

    #Act
    result = []
    for role in mock_roles:
        result.append(detect_cross_account_trust(role, mock_account_id))

    #Assert
    assert result == expected_result
    


    
