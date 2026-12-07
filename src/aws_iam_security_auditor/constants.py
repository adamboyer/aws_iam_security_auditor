HIGH_RISK_IAM_ACTIONS = {
    "iam:passrole": "Can pass privileged IAM roles to AWS services",
    "iam:createaccesskey": "Can create long-lived IAM user credentials.",
    "iam:attacherolepolicy": "Can attach additional managed policies to roles.",
    "iam:putrolepolicy": "Can add or modify inline role permissions.",
    "iam:updateassumerolepolicy": "Can modify which principlas can assume a role.",
    "iam:createpolicyversion": "Can create new versions of managed policies.",
    "iam:setdefaultpolicyversion": "Can activate an existing managed policy version."
}

IAM_004 = "IAM-004"

REVIEW = "REVIEW"