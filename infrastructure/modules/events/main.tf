locals {
  trail_name = "${var.name}-trail"
  rule_name  = "${var.name}-drift-events"

  # Pre-computed ARNs avoid circular dependencies between the bucket policy,
  # queue policy, and the resources that reference them.
  trail_arn = "arn:aws:cloudtrail:${var.aws_region}:${var.account_id}:trail/${local.trail_name}"
  rule_arn  = "arn:aws:events:${var.aws_region}:${var.account_id}:rule/${local.rule_name}"
}

# ── CloudTrail log bucket ────────────────────────────────────────────────────

resource "aws_s3_bucket" "trail" {
  bucket        = "${var.name}-cloudtrail-${var.account_id}"
  force_destroy = true
  tags          = var.tags
}

resource "aws_s3_bucket_public_access_block" "trail" {
  bucket                  = aws_s3_bucket.trail.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "trail" {
  bucket = aws_s3_bucket.trail.id

  rule {
    id     = "expire-logs"
    status = "Enabled"
    filter {}
    expiration { days = 90 }
  }
}

resource "aws_s3_bucket_policy" "trail" {
  bucket = aws_s3_bucket.trail.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AWSCloudTrailAclCheck"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = "arn:aws:s3:::${aws_s3_bucket.trail.id}"
        Condition = {
          StringEquals = { "aws:SourceArn" = local.trail_arn }
        }
      },
      {
        Sid       = "AWSCloudTrailWrite"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "arn:aws:s3:::${aws_s3_bucket.trail.id}/AWSLogs/${var.account_id}/*"
        Condition = {
          StringEquals = {
            "s3:x-amz-acl"  = "bucket-owner-full-control"
            "aws:SourceArn" = local.trail_arn
          }
        }
      }
    ]
  })
}

# ── CloudTrail trail ─────────────────────────────────────────────────────────
# Management-events-only, single-region trail. The first copy of management
# events is free under the CloudTrail free tier.

resource "aws_cloudtrail" "main" {
  name                          = local.trail_name
  s3_bucket_name                = aws_s3_bucket.trail.id
  include_global_service_events = false
  is_multi_region_trail         = false
  enable_log_file_validation    = true

  event_selector {
    read_write_type           = "WriteOnly"
    include_management_events = true
  }

  depends_on = [aws_s3_bucket_policy.trail]
  tags       = var.tags
}

# ── SQS DLQ ──────────────────────────────────────────────────────────────────

resource "aws_sqs_queue" "dlq" {
  name                      = "${var.name}-drift-events-dlq"
  message_retention_seconds = 1209600
  tags                      = var.tags
}

# ── SQS events queue ─────────────────────────────────────────────────────────
# Visibility timeout is 300 s — enough for a worker to scan one resource and
# write to DynamoDB before the message becomes visible again to another worker.

resource "aws_sqs_queue" "events" {
  name                       = "${var.name}-drift-events"
  visibility_timeout_seconds = 300
  message_retention_seconds  = 1209600

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.dlq.arn
    maxReceiveCount     = 3
  })

  tags = var.tags
}

resource "aws_sqs_queue_policy" "events" {
  queue_url = aws_sqs_queue.events.url

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AllowEventBridgeSend"
        Effect    = "Allow"
        Principal = { Service = "events.amazonaws.com" }
        Action    = "sqs:SendMessage"
        Resource  = aws_sqs_queue.events.arn
        Condition = {
          ArnEquals = { "aws:SourceArn" = local.rule_arn }
        }
      }
    ]
  })
}

# ── EventBridge rule ─────────────────────────────────────────────────────────
# CloudTrail management events flow to EventBridge automatically once a trail
# exists. This rule filters to the specific API calls we care about.

resource "aws_cloudwatch_event_rule" "drift_events" {
  name        = local.rule_name
  description = "Route security-group and S3 write events to DriftWatch SQS"

  event_pattern = jsonencode({
    source        = ["aws.ec2", "aws.s3"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventName = [
        "AuthorizeSecurityGroupIngress",
        "AuthorizeSecurityGroupEgress",
        "RevokeSecurityGroupIngress",
        "RevokeSecurityGroupEgress",
        "CreateSecurityGroup",
        "DeleteSecurityGroup",
        "PutBucketPolicy",
        "DeleteBucketPolicy",
        "PutBucketAcl",
        "DeleteBucketPublicAccessBlock",
        "PutPublicAccessBlock",
      ]
    }
  })

  tags = var.tags
}

resource "aws_cloudwatch_event_target" "sqs" {
  rule      = aws_cloudwatch_event_rule.drift_events.name
  target_id = "DriftWatchSQS"
  arn       = aws_sqs_queue.events.arn
}
