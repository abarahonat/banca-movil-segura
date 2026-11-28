# Capa 2/3 — Aplicación y host: ECS Fargate (sin servidores que administrar), contenedor no root y de solo lectura.
resource "aws_ecs_cluster" "banca" {
  name = "atitlan"
  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

resource "aws_ecs_task_definition" "api" {
  family                   = "api-banca"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = "512"
  memory                   = "1024"
  execution_role_arn       = aws_iam_role.ejecucion_ecs.arn
  task_role_arn            = aws_iam_role.tarea_api.arn
  container_definitions = jsonencode([{
    name                   = "api-banca"
    image                  = var.imagen_api
    essential              = true
    readonlyRootFilesystem = true
    user                   = "10001:10001"
    privileged             = false
    portMappings           = [{ containerPort = 8000, protocol = "tcp" }]
    linuxParameters        = { capabilities = { drop = ["ALL"] }, initProcessEnabled = true }
    environment = [
      { name = "OIDC_ISSUER", value = aws_cognito_user_pool.clientes.endpoint },
      { name = "OIDC_AUDIENCE", value = "api-banca" }
    ]
    secrets = [{ name = "DB_CREDENCIALES", valueFrom = aws_db_instance.banca.master_user_secret[0].secret_arn }]
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = aws_cloudwatch_log_group.api.name
        awslogs-region        = var.region
        awslogs-stream-prefix = "api"
      }
    }
  }])
}

resource "aws_ecs_service" "api" {
  name            = "api-banca"
  cluster         = aws_ecs_cluster.banca.id
  task_definition = aws_ecs_task_definition.api.arn
  desired_count   = 2
  launch_type     = "FARGATE"
  network_configuration {
    subnets          = aws_subnet.aplicacion[*].id
    security_groups  = [aws_security_group.api.id]
    assign_public_ip = false
  }
  load_balancer {
    target_group_arn = aws_lb_target_group.api.arn
    container_name   = "api-banca"
    container_port   = 8000
  }
}

resource "aws_ecr_repository" "api" {
  name                 = "atitlan/api-banca"
  image_tag_mutability = "IMMUTABLE"
  image_scanning_configuration { scan_on_push = true }
  encryption_configuration {
    encryption_type = "KMS"
    kms_key         = aws_kms_key.datos.arn
  }
}
