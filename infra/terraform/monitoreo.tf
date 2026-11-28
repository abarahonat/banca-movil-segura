# Operaciones: registros cifrados, CloudTrail multirregión, GuardDuty y alarma sobre bloqueos del WAF.
resource "aws_cloudwatch_log_group" "api" {
  name              = "/atitlan/api-banca"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.datos.arn
}

resource "aws_cloudwatch_log_group" "waf" {
  name              = "aws-waf-logs-atitlan"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.datos.arn
}

resource "aws_cloudwatch_log_group" "flujos" {
  name              = "/atitlan/vpc-flow-logs"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.datos.arn
}

data "aws_iam_policy_document" "confianza_flujos" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["vpc-flow-logs.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "flujos" {
  name               = "atitlan-flow-logs"
  assume_role_policy = data.aws_iam_policy_document.confianza_flujos.json
}

resource "aws_iam_role_policy" "flujos" {
  name = "escritura-flow-logs"
  role = aws_iam_role.flujos.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"], Resource = "${aws_cloudwatch_log_group.flujos.arn}:*" }]
  })
}

data "aws_iam_policy_document" "confianza_rds" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["monitoring.rds.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "monitoreo_rds" {
  name               = "atitlan-monitoreo-rds"
  assume_role_policy = data.aws_iam_policy_document.confianza_rds.json
}

resource "aws_iam_role_policy_attachment" "monitoreo_rds" {
  role       = aws_iam_role.monitoreo_rds.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonRDSEnhancedMonitoringRole"
}

resource "aws_cloudtrail" "auditoria" {
  name                          = "atitlan-auditoria"
  s3_bucket_name                = aws_s3_bucket.registros.id
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
  kms_key_id                    = aws_kms_key.datos.arn
  sns_topic_name                = aws_sns_topic.alertas.name
  cloud_watch_logs_group_arn    = "${aws_cloudwatch_log_group.cloudtrail.arn}:*"
  cloud_watch_logs_role_arn     = aws_iam_role.cloudtrail.arn
}

resource "aws_cloudwatch_log_group" "cloudtrail" {
  name              = "/atitlan/cloudtrail"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.datos.arn
}

data "aws_iam_policy_document" "confianza_cloudtrail" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "cloudtrail" {
  name               = "atitlan-cloudtrail"
  assume_role_policy = data.aws_iam_policy_document.confianza_cloudtrail.json
}

resource "aws_iam_role_policy" "cloudtrail" {
  name = "entrega-a-cloudwatch"
  role = aws_iam_role.cloudtrail.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${aws_cloudwatch_log_group.cloudtrail.arn}:*" }]
  })
}

# Canal de alertas de seguridad (SOC): CloudTrail, alarmas del WAF y hallazgos de GuardDuty.
resource "aws_sns_topic" "alertas" {
  name              = "atitlan-alertas-seguridad"
  kms_master_key_id = aws_kms_key.datos.arn
}

resource "aws_guardduty_detector" "principal" {
  enable = true
}

resource "aws_cloudwatch_metric_alarm" "bloqueos_waf" {
  alarm_name          = "atitlan-waf-bloqueos-elevados"
  namespace           = "AWS/WAFV2"
  metric_name         = "BlockedRequests"
  dimensions          = { WebACL = aws_wafv2_web_acl.api.name, Region = var.region, Rule = "ALL" }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 100
  comparison_operator = "GreaterThanThreshold"
  alarm_description   = "Mas de 100 solicitudes bloqueadas por el WAF en 5 minutos"
  alarm_actions       = [aws_sns_topic.alertas.arn]
}
