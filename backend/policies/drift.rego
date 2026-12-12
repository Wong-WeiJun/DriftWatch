package driftwatch.severity

default severity := "medium"

_low_attrs := {"tags", "name", "description", "key_name", "path", "state"}

# S3: public access block removed
severity := "critical" {
    input.resource_type == "s3"
    input.attribute == "block_public_acls"
    input.actual == "False"
}

severity := "critical" {
    input.resource_type == "s3"
    input.attribute == "block_public_policy"
    input.actual == "False"
}

# Security group: more ingress rules than Terraform expects
severity := "critical" {
    input.resource_type == "security_group"
    input.attribute == "ingress_rule_count"
    to_number(input.actual) > to_number(input.expected)
}

# RDS made publicly accessible
severity := "high" {
    input.resource_type == "rds"
    input.attribute == "publicly_accessible"
    input.actual == "True"
}

# Instance sizing or image changes — capacity, cost, or security impact
severity := "high" {
    input.attribute == "instance_type"
}

severity := "high" {
    input.attribute == "instance_class"
}

severity := "high" {
    input.attribute == "ami"
}

severity := "high" {
    input.attribute == "egress_rule_count"
}

# Cosmetic or operational-noise attributes
severity := "low" {
    _low_attrs[input.attribute]
}
