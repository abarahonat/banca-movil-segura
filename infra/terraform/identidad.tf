# Identidad: IdP administrado (Amazon Cognito) con el mismo contrato OIDC que Keycloak en el laboratorio.
resource "aws_cognito_user_pool" "clientes" {
  name                = "atitlan-clientes"
  deletion_protection = "ACTIVE"
  mfa_configuration   = "ON"
  software_token_mfa_configuration { enabled = true }
  password_policy {
    minimum_length                   = 12
    require_lowercase                = true
    require_uppercase                = true
    require_numbers                  = true
    require_symbols                  = true
    temporary_password_validity_days = 1
  }
  user_pool_add_ons { advanced_security_mode = "ENFORCED" }
  admin_create_user_config { allow_admin_create_user_only = true }
  account_recovery_setting {
    recovery_mechanism {
      name     = "verified_email"
      priority = 1
    }
  }
}

resource "aws_cognito_resource_server" "api" {
  user_pool_id = aws_cognito_user_pool.clientes.id
  identifier   = "api-banca"
  name         = "API Banca Atitlán"
  scope {
    scope_name        = "cuentas"
    scope_description = "Consulta y transferencias del titular"
  }
}

# Cliente público de la app móvil: sin secreto, solo Authorization Code (+PKCE obligatorio en Cognito para clientes públicos).
resource "aws_cognito_user_pool_client" "movil" {
  name                                 = "atitlan-movil"
  user_pool_id                         = aws_cognito_user_pool.clientes.id
  generate_secret                      = false
  allowed_oauth_flows_user_pool_client = true
  allowed_oauth_flows                  = ["code"]
  allowed_oauth_scopes                 = ["openid", "api-banca/cuentas"]
  callback_urls                        = ["gt.atitlan.movil:/oauth2redirect"]
  supported_identity_providers         = ["COGNITO"]
  explicit_auth_flows                  = ["ALLOW_REFRESH_TOKEN_AUTH"]
  prevent_user_existence_errors        = "ENABLED"
  enable_token_revocation              = true
  access_token_validity                = 5
  id_token_validity                    = 5
  refresh_token_validity               = 8
  token_validity_units {
    access_token  = "minutes"
    id_token      = "minutes"
    refresh_token = "hours"
  }
}

# IAM con mínimo privilegio: cada rol solo puede lo que su función necesita.
data "aws_iam_policy_document" "confianza_ecs" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "ejecucion_ecs" {
  name               = "atitlan-ejecucion-ecs"
  assume_role_policy = data.aws_iam_policy_document.confianza_ecs.json
}

resource "aws_iam_role_policy" "ejecucion_ecs" {
  name = "descarga-imagen-y-secreto"
  role = aws_iam_role.ejecucion_ecs.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["ecr:GetAuthorizationToken"], Resource = "*" },
      { Effect = "Allow", Action = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"], Resource = aws_ecr_repository.api.arn },
      { Effect = "Allow", Action = ["secretsmanager:GetSecretValue"], Resource = aws_db_instance.banca.master_user_secret[0].secret_arn },
      { Effect = "Allow", Action = ["kms:Decrypt"], Resource = aws_kms_key.datos.arn },
      { Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${aws_cloudwatch_log_group.api.arn}:*" }
    ]
  })
}

resource "aws_iam_role" "tarea_api" {
  name               = "atitlan-tarea-api"
  assume_role_policy = data.aws_iam_policy_document.confianza_ecs.json
}

resource "aws_iam_role_policy" "tarea_api" {
  name = "conexion-iam-rds"
  role = aws_iam_role.tarea_api.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["rds-db:connect"]
      Resource = "arn:aws:rds-db:${var.region}:${data.aws_caller_identity.actual.account_id}:dbuser:${aws_db_instance.banca.resource_id}/api_banca"
    }]
  })
}
