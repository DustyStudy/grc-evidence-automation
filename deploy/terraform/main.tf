data "aws_caller_identity" "current" {}
data "aws_region" "current" {}
data "aws_partition" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  region     = data.aws_region.current.region
  bucket     = "${var.name}-${local.account_id}-${local.region}"

  s3_sink = {
    type       = "s3"
    bucket     = aws_s3_bucket.evidence.id
    prefix     = "evidence"
    kms_key_id = aws_kms_key.evidence.arn
  }

  grc_config = merge(
    var.collector_config,
    {
      use_fips_endpoint = var.use_fips_endpoint
      sinks             = concat([local.s3_sink], var.extra_sinks)
    },
    # Omit the key entirely when signing is off: the app rejects a null signing block.
    var.enable_signing ? { signing = { kms_key_id = one(aws_kms_key.signing[*].arn) } } : {},
  )
  grc_config_json = jsonencode(local.grc_config)
}

# --------------------------------------------------------------------------- KMS
data "aws_iam_policy_document" "kms" {
  #checkov:skip=CKV_AWS_109:Key policy root statement delegates key administration to IAM; resource "*" means this key in a key policy
  #checkov:skip=CKV_AWS_111:Key policy root statement delegates key administration to IAM; resource "*" means this key in a key policy
  #checkov:skip=CKV_AWS_356:In a KMS key policy, resource "*" refers only to the key the policy is attached to
  statement {
    sid       = "AccountAdministration"
    actions   = ["kms:*"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${local.account_id}:root"]
    }
  }

  statement {
    sid       = "AllowCloudWatchLogs"
    actions   = ["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["logs.${local.region}.amazonaws.com"]
    }

    condition {
      test     = "ArnLike"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = ["arn:${local.partition}:logs:${local.region}:${local.account_id}:log-group:/aws/lambda/${var.name}"]
    }
  }

  # Auditors read evidence through S3 only; the key also encrypts the logs and GRC_CONFIG.
  dynamic "statement" {
    for_each = length(var.auditor_principal_arns) > 0 ? [1] : []

    content {
      sid       = "AuditorDecryptEvidence"
      actions   = ["kms:Decrypt"]
      resources = ["*"]

      principals {
        type        = "AWS"
        identifiers = var.auditor_principal_arns
      }

      condition {
        test     = "StringEquals"
        variable = "kms:ViaService"
        values   = ["s3.${local.region}.amazonaws.com"]
      }
    }
  }
}

resource "aws_kms_key" "evidence" {
  description             = "${var.name} evidence bucket and log encryption"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.kms.json
  tags                    = var.tags

  # Losing this key makes the evidence unreadable or unverifiable. To destroy it on purpose,
  # remove this lifecycle block first.
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_kms_alias" "evidence" {
  name          = "alias/${var.name}"
  target_key_id = aws_kms_key.evidence.key_id
}

# ---------------------------------------------------------------------------- S3
resource "aws_s3_bucket" "evidence" {
  #checkov:skip=CKV2_AWS_62:Nothing consumes object events; delivery failures raise the Lambda error alarm instead
  #checkov:skip=CKV_AWS_144:Cross-region replication is a deployment choice (cost, data residency); versioning and Object Lock protect the evidence in-region
  bucket              = local.bucket
  object_lock_enabled = var.object_lock_days > 0
  tags                = var.tags
}

resource "aws_s3_bucket_ownership_controls" "evidence" {
  bucket = aws_s3_bucket.evidence.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "evidence" {
  bucket                  = aws_s3_bucket.evidence.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "evidence" {
  bucket = aws_s3_bucket.evidence.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "evidence" {
  bucket = aws_s3_bucket.evidence.id

  rule {
    bucket_key_enabled = true

    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.evidence.arn
    }
  }
}

resource "aws_s3_bucket_object_lock_configuration" "evidence" {
  count  = var.object_lock_days > 0 ? 1 : 0
  bucket = aws_s3_bucket.evidence.id

  rule {
    default_retention {
      mode = var.object_lock_mode
      days = var.object_lock_days
    }
  }

  depends_on = [aws_s3_bucket_versioning.evidence]
}

resource "aws_s3_bucket_lifecycle_configuration" "evidence" {
  bucket = aws_s3_bucket.evidence.id

  rule {
    id     = "expire-evidence"
    status = "Enabled"

    filter {}

    expiration {
      days = var.evidence_expiration_days
    }

    noncurrent_version_expiration {
      noncurrent_days = var.evidence_expiration_days
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  depends_on = [aws_s3_bucket_versioning.evidence]

  lifecycle {
    precondition {
      condition     = var.object_lock_days == 0 || var.evidence_expiration_days >= var.object_lock_days
      error_message = "evidence_expiration_days is shorter than object_lock_days: lifecycle rules cannot remove locked object versions, so the configured expiry would be a false promise. Raise evidence_expiration_days or lower object_lock_days."
    }
  }
}

data "aws_iam_policy_document" "bucket" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.evidence.arn, "${aws_s3_bucket.evidence.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }

  statement {
    sid       = "DenyUnencryptedUploads"
    effect    = "Deny"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.evidence.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "StringNotEquals"
      variable = "s3:x-amz-server-side-encryption"
      values   = ["aws:kms"]
    }
  }

  # aws:kms alone would let S3 fall back to the AWS-managed aws/s3 key. A missing key-id header
  # also fails StringNotEquals, so every upload must name the CMK by ARN (an alias is denied).
  statement {
    sid       = "DenyWrongKmsKey"
    effect    = "Deny"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.evidence.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "StringNotEquals"
      variable = "s3:x-amz-server-side-encryption-aws-kms-key-id"
      values   = [aws_kms_key.evidence.arn]
    }
  }

  # "Never overwrite" enforced by S3, not only by the sink's IfNoneMatch: an object-creating
  # PutObject, CompleteMultipartUpload or CopyObject without If-None-Match is denied. This also
  # blocks CopyObject into evidence/ (S3 can't copy with a conditional header). See
  # https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes-enforce.html
  statement {
    sid       = "DenyUnconditionalEvidenceWrites"
    effect    = "Deny"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.evidence.arn}/evidence/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Null"
      variable = "s3:if-none-match"
      values   = ["true"]
    }

    # CreateMultipartUpload and UploadPart take no conditional header; they create no object.
    condition {
      test     = "Bool"
      variable = "s3:ObjectCreationOperation"
      values   = ["true"]
    }
  }

  dynamic "statement" {
    for_each = length(var.auditor_principal_arns) > 0 ? [1] : []

    content {
      sid       = "AuditorReadEvidence"
      actions   = ["s3:GetObject"]
      resources = ["${aws_s3_bucket.evidence.arn}/evidence/*"]

      principals {
        type        = "AWS"
        identifiers = var.auditor_principal_arns
      }
    }
  }

  dynamic "statement" {
    for_each = length(var.auditor_principal_arns) > 0 ? [1] : []

    content {
      sid       = "AuditorListEvidence"
      actions   = ["s3:ListBucket", "s3:ListBucketVersions"]
      resources = [aws_s3_bucket.evidence.arn]

      principals {
        type        = "AWS"
        identifiers = var.auditor_principal_arns
      }

      condition {
        test     = "StringLike"
        variable = "s3:prefix"
        values   = ["evidence/", "evidence/*"]
      }
    }
  }
}

resource "aws_s3_bucket_policy" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  policy = data.aws_iam_policy_document.bucket.json

  depends_on = [aws_s3_bucket_public_access_block.evidence]
}

# ------------------------------------------------------ S3 server access logs
# Who read or changed an evidence object is itself audit evidence. S3 server access logging
# cannot deliver to a bucket whose default encryption is SSE-KMS (an AWS platform restriction),
# so this terminal sink uses SSE-S3.
resource "aws_s3_bucket" "access_logs" {
  #checkov:skip=CKV_AWS_145:S3 server access logging cannot deliver to an SSE-KMS bucket; SSE-S3 is the only option for this sink
  #checkov:skip=CKV2_AWS_62:Terminal log sink; nothing consumes object events
  #checkov:skip=CKV_AWS_144:Cross-region replication is a deployment choice; the access logs follow the evidence bucket's residency
  bucket = "${local.bucket}-logs"
  tags   = var.tags
}

resource "aws_s3_bucket_ownership_controls" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "access_logs" {
  bucket                  = aws_s3_bucket.access_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Versioned so a delete or overwrite of an access-log record (by anyone with s3:PutObject/
# DeleteObject on this bucket) is recoverable rather than silently destroying the audit trail
# of who read or changed evidence objects.
resource "aws_s3_bucket_versioning" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id

  rule {
    id     = "expire-access-logs"
    status = "Enabled"

    filter {}

    expiration {
      days = var.evidence_expiration_days
    }

    # Versioning is on for this bucket (above); without this, superseded/deleted log
    # versions would be retained forever instead of aging out like the current version.
    noncurrent_version_expiration {
      noncurrent_days = var.evidence_expiration_days
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  depends_on = [aws_s3_bucket_versioning.access_logs]
}

data "aws_iam_policy_document" "access_logs" {
  statement {
    sid       = "S3ServerAccessLogsPolicy"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.access_logs.arn}/*"]

    principals {
      type        = "Service"
      identifiers = ["logging.s3.amazonaws.com"]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = [aws_s3_bucket.evidence.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }

  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.access_logs.arn, "${aws_s3_bucket.access_logs.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id
  policy = data.aws_iam_policy_document.access_logs.json

  depends_on = [aws_s3_bucket_public_access_block.access_logs]
}

resource "aws_s3_bucket_logging" "evidence" {
  bucket        = aws_s3_bucket.evidence.id
  target_bucket = aws_s3_bucket.access_logs.id
  target_prefix = "access/"

  depends_on = [aws_s3_bucket_policy.access_logs]
}

# ------------------------------------------------------------------------ Lambda
resource "aws_cloudwatch_log_group" "function" {
  name              = "/aws/lambda/${var.name}"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.evidence.arn
  tags              = var.tags

  depends_on = [aws_kms_key.evidence]
}

#trivy:ignore:AWS-0066 X-Ray off by design; see the CKV_AWS_50 skip below.
resource "aws_lambda_function" "collector" {
  #checkov:skip=CKV_AWS_117:Calls only AWS APIs and configured sinks over TLS; a VPC would add NAT cost with no data-path benefit
  #checkov:skip=CKV_AWS_116:Async retries are disabled (event invoke config below), so there is no retried event to dead-letter; a failed run raises the errors alarm and the next scheduled run collects again
  #checkov:skip=CKV_AWS_272:Deployed from a locally built zip; code signing needs a Signer profile the caller would have to own
  #checkov:skip=CKV_AWS_50:X-Ray adds cost and IAM scope for one scheduled function; CloudWatch Logs and the errors alarm cover diagnosis
  function_name                  = var.name
  role                           = aws_iam_role.function.arn
  runtime                        = "python3.12"
  handler                        = "grcevidence.lambda_handler.handler"
  filename                       = var.lambda_zip_path
  source_code_hash               = filebase64sha256(var.lambda_zip_path)
  timeout                        = 900
  memory_size                    = 512
  reserved_concurrent_executions = var.reserved_concurrent_executions # runs must not overlap: they would produce duplicate evidence
  kms_key_arn                    = aws_kms_key.evidence.arn           # encrypts GRC_CONFIG (accounts, role ARNs, sinks)
  tags                           = var.tags

  environment {
    variables = {
      GRC_CONFIG = local.grc_config_json
    }
  }

  depends_on = [aws_cloudwatch_log_group.function]

  lifecycle {
    precondition {
      # Byte count, not characters: base64 is 4 chars per 3 bytes, so 5460 chars = 4095 bytes.
      condition     = length(base64encode(local.grc_config_json)) <= 5460
      error_message = "GRC_CONFIG is 4096 bytes or more; Lambda rejects environment variables over 4 KB in total. Configure fewer accounts, or split the config across more than one deployment of this module."
    }
  }
}

# EventBridge invokes asynchronously; Lambda's default two retries would each write another full run.
resource "aws_lambda_function_event_invoke_config" "collector" {
  function_name          = aws_lambda_function.collector.function_name
  maximum_retry_attempts = 0
}

resource "aws_cloudwatch_event_rule" "schedule" {
  name                = "${var.name}-schedule"
  description         = "Scheduled evidence collection"
  schedule_expression = var.schedule_expression
  tags                = var.tags
}

resource "aws_cloudwatch_event_target" "schedule" {
  rule = aws_cloudwatch_event_rule.schedule.name
  arn  = aws_lambda_function.collector.arn
}

resource "aws_lambda_permission" "schedule" {
  statement_id  = "AllowEventBridgeInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.collector.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.schedule.arn
}

# A failed run is a gap in the evidence trail, so alarm on any error.
resource "aws_cloudwatch_metric_alarm" "errors" {
  alarm_name          = "${var.name}-errors"
  alarm_description   = "Evidence collection or delivery failed"
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  statistic           = "Sum"
  period              = 86400
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = var.alarm_actions
  tags                = var.tags

  dimensions = {
    FunctionName = aws_lambda_function.collector.function_name
  }
}

# A run that never starts emits no Errors datapoint, so alarm on 25 hours without invocations.
# Hourly buckets with FILL(m1, 0) turn empty hours into real zeros: a single day-long period
# stayed OK for 38.8 h in a live test, because CloudWatch's evaluation range still held the
# previous day's datapoint and ignored treat_missing_data. 25 h assumes a daily schedule
# (the schedule_expression default); a less frequent schedule would alarm between runs.
resource "aws_cloudwatch_metric_alarm" "missed_run" {
  alarm_name          = "${var.name}-missed-run"
  alarm_description   = "No evidence collection run started in the last 25 hours"
  threshold           = 1
  comparison_operator = "LessThanThreshold"
  evaluation_periods  = 25
  datapoints_to_alarm = 25
  treat_missing_data  = "breaching"
  alarm_actions       = var.alarm_actions
  tags                = var.tags

  metric_query {
    id          = "e1"
    expression  = "FILL(m1, 0)"
    label       = "Invocations per hour (missing hours as 0)"
    return_data = true
  }

  metric_query {
    id          = "m1"
    return_data = false

    metric {
      namespace   = "AWS/Lambda"
      metric_name = "Invocations"
      stat        = "Sum"
      period      = 3600

      dimensions = {
        FunctionName = aws_lambda_function.collector.function_name
      }
    }
  }
}
