package driftwatch.severity_test

import data.driftwatch.severity

test_critical_s3_block_public_acls_removed {
    severity.severity == "critical" with input as {
        "resource_type": "s3",
        "attribute": "block_public_acls",
        "actual": "False",
        "expected": "True",
    }
}

test_critical_s3_block_public_policy_removed {
    severity.severity == "critical" with input as {
        "resource_type": "s3",
        "attribute": "block_public_policy",
        "actual": "False",
        "expected": "True",
    }
}

test_not_critical_s3_when_still_blocked {
    severity.severity != "critical" with input as {
        "resource_type": "s3",
        "attribute": "block_public_acls",
        "actual": "True",
        "expected": "False",
    }
}

test_critical_sg_ingress_count_increased {
    severity.severity == "critical" with input as {
        "resource_type": "security_group",
        "attribute": "ingress_rule_count",
        "actual": "3",
        "expected": "1",
    }
}

test_not_critical_sg_ingress_count_decreased {
    severity.severity != "critical" with input as {
        "resource_type": "security_group",
        "attribute": "ingress_rule_count",
        "actual": "1",
        "expected": "3",
    }
}

test_high_rds_publicly_accessible {
    severity.severity == "high" with input as {
        "resource_type": "rds",
        "attribute": "publicly_accessible",
        "actual": "True",
        "expected": "False",
    }
}

test_not_high_rds_set_to_private {
    severity.severity != "high" with input as {
        "resource_type": "rds",
        "attribute": "publicly_accessible",
        "actual": "False",
        "expected": "True",
    }
}

test_high_instance_type {
    severity.severity == "high" with input as {
        "resource_type": "ec2",
        "attribute": "instance_type",
        "actual": "t3.large",
        "expected": "t3.micro",
    }
}

test_high_ami {
    severity.severity == "high" with input as {
        "resource_type": "ec2",
        "attribute": "ami",
        "actual": "ami-new",
        "expected": "ami-old",
    }
}

test_high_egress_rule_count {
    severity.severity == "high" with input as {
        "resource_type": "security_group",
        "attribute": "egress_rule_count",
        "actual": "5",
        "expected": "1",
    }
}

test_low_tags {
    severity.severity == "low" with input as {
        "resource_type": "ec2",
        "attribute": "tags",
        "actual": "{\"env\":\"staging\"}",
        "expected": "{\"env\":\"prod\"}",
    }
}

test_low_description {
    severity.severity == "low" with input as {
        "resource_type": "security_group",
        "attribute": "description",
        "actual": "updated desc",
        "expected": "original desc",
    }
}

test_medium_default {
    severity.severity == "medium" with input as {
        "resource_type": "ec2",
        "attribute": "subnet_id",
        "actual": "subnet-new",
        "expected": "subnet-old",
    }
}
