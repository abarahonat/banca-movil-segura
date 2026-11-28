# Capa 4/5 — Red interna y perímetro: VPC con subredes públicas (solo ALB) y privadas (cómputo y datos).
resource "aws_vpc" "principal" {
  cidr_block           = "10.40.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = "atitlan-vpc" }
}

resource "aws_default_security_group" "predeterminado" {
  vpc_id = aws_vpc.principal.id # sin reglas: el grupo por defecto no permite tráfico
}

resource "aws_subnet" "publica" {
  count             = 2
  vpc_id            = aws_vpc.principal.id
  cidr_block        = cidrsubnet(aws_vpc.principal.cidr_block, 8, count.index)
  availability_zone = data.aws_availability_zones.zonas.names[count.index]
  tags              = { Name = "atitlan-publica-${count.index}" }
}

resource "aws_subnet" "aplicacion" {
  count             = 2
  vpc_id            = aws_vpc.principal.id
  cidr_block        = cidrsubnet(aws_vpc.principal.cidr_block, 8, 10 + count.index)
  availability_zone = data.aws_availability_zones.zonas.names[count.index]
  tags              = { Name = "atitlan-aplicacion-${count.index}" }
}

resource "aws_subnet" "datos" {
  count             = 2
  vpc_id            = aws_vpc.principal.id
  cidr_block        = cidrsubnet(aws_vpc.principal.cidr_block, 8, 20 + count.index)
  availability_zone = data.aws_availability_zones.zonas.names[count.index]
  tags              = { Name = "atitlan-datos-${count.index}" }
}

resource "aws_flow_log" "vpc" {
  vpc_id               = aws_vpc.principal.id
  traffic_type         = "ALL"
  log_destination_type = "cloud-watch-logs"
  log_destination      = aws_cloudwatch_log_group.flujos.arn
  iam_role_arn         = aws_iam_role.flujos.arn
}

# Grupos de seguridad: cadena ALB → API → base de datos; sin SSH ni administración expuesta.
resource "aws_security_group" "alb" {
  name        = "atitlan-alb"
  description = "Entrada publica HTTPS al API Gateway"
  vpc_id      = aws_vpc.principal.id
}

resource "aws_vpc_security_group_ingress_rule" "alb_https" {
  security_group_id = aws_security_group.alb.id
  description       = "HTTPS desde Internet (filtrado por AWS WAF)"
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "alb_a_api" {
  security_group_id            = aws_security_group.alb.id
  description                  = "Solo hacia los contenedores de la API"
  referenced_security_group_id = aws_security_group.api.id
  from_port                    = 8000
  to_port                      = 8000
  ip_protocol                  = "tcp"
}

resource "aws_security_group" "api" {
  name        = "atitlan-api"
  description = "Microservicio api-banca: solo desde el ALB"
  vpc_id      = aws_vpc.principal.id
}

resource "aws_vpc_security_group_ingress_rule" "api_desde_alb" {
  security_group_id            = aws_security_group.api.id
  description                  = "Trafico de la API desde el ALB"
  referenced_security_group_id = aws_security_group.alb.id
  from_port                    = 8000
  to_port                      = 8000
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "api_a_bd" {
  security_group_id            = aws_security_group.api.id
  description                  = "PostgreSQL hacia la base de datos"
  referenced_security_group_id = aws_security_group.bd.id
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "api_a_endpoints" {
  security_group_id = aws_security_group.api.id
  description       = "HTTPS hacia endpoints privados de AWS (ECR, Secrets Manager, KMS, Logs)"
  cidr_ipv4         = aws_vpc.principal.cidr_block
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

resource "aws_security_group" "bd" {
  name        = "atitlan-bd"
  description = "RDS PostgreSQL: solo desde la API"
  vpc_id      = aws_vpc.principal.id
}

resource "aws_vpc_security_group_ingress_rule" "bd_desde_api" {
  security_group_id            = aws_security_group.bd.id
  description                  = "PostgreSQL desde api-banca"
  referenced_security_group_id = aws_security_group.api.id
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
}
