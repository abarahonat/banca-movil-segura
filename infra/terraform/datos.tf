# Capa 1 — Datos: RDS PostgreSQL cifrado con KMS (AES-256), TLS obligatorio, multi-AZ, sin acceso público.
resource "aws_kms_key" "datos" {
  description             = "Cifrado de datos de clientes (RDS, secretos, registros)"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AdministracionDeLaCuenta"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.actual.account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "RegistrosCloudWatch"
        Effect    = "Allow"
        Principal = { Service = "logs.${var.region}.amazonaws.com" }
        Action    = ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey*", "kms:DescribeKey"]
        Resource  = "*"
      }
    ]
  })
}

resource "aws_db_subnet_group" "datos" {
  name       = "atitlan-datos"
  subnet_ids = aws_subnet.datos[*].id
}

resource "aws_db_parameter_group" "postgres" {
  name   = "atitlan-pg16"
  family = "postgres16"
  parameter {
    name  = "rds.force_ssl"
    value = "1"
  }
  parameter {
    name  = "log_connections"
    value = "1"
  }
  parameter {
    name  = "log_disconnections"
    value = "1"
  }
}

resource "aws_db_instance" "banca" {
  identifier                          = "atitlan-banca"
  engine                              = "postgres"
  engine_version                      = "16.4"
  instance_class                      = "db.m6g.large"
  allocated_storage                   = 100
  storage_encrypted                   = true
  kms_key_id                          = aws_kms_key.datos.arn
  db_subnet_group_name                = aws_db_subnet_group.datos.name
  vpc_security_group_ids              = [aws_security_group.bd.id]
  parameter_group_name                = aws_db_parameter_group.postgres.name
  publicly_accessible                 = false
  multi_az                            = true
  username                            = "banca_admin"
  manage_master_user_password         = true
  master_user_secret_kms_key_id       = aws_kms_key.datos.arn
  iam_database_authentication_enabled = true
  backup_retention_period             = 35
  deletion_protection                 = true
  copy_tags_to_snapshot               = true
  auto_minor_version_upgrade          = true
  monitoring_interval                 = 60
  monitoring_role_arn                 = aws_iam_role.monitoreo_rds.arn
  performance_insights_enabled        = true
  performance_insights_kms_key_id     = aws_kms_key.datos.arn
  enabled_cloudwatch_logs_exports     = ["postgresql", "upgrade"]
  skip_final_snapshot                 = false
  final_snapshot_identifier           = "atitlan-banca-final"
}

# Registros centralizados (ALB, CloudTrail): bucket privado, cifrado, versionado y con retención.
resource "aws_s3_bucket" "registros" {
  bucket = "atitlan-registros-${data.aws_caller_identity.actual.account_id}"
}

resource "aws_s3_bucket_public_access_block" "registros" {
  bucket                  = aws_s3_bucket.registros.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "registros" {
  bucket = aws_s3_bucket.registros.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.datos.arn
    }
  }
}

resource "aws_s3_bucket_versioning" "registros" {
  bucket = aws_s3_bucket.registros.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_lifecycle_configuration" "registros" {
  bucket = aws_s3_bucket.registros.id
  rule {
    id     = "retencion"
    status = "Enabled"
    filter {}
    transition {
      days          = 90
      storage_class = "GLACIER"
    }
    expiration { days = 1825 }
    abort_incomplete_multipart_upload { days_after_initiation = 7 }
  }
}
