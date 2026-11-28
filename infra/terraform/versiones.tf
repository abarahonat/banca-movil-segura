# Arquitectura cloud objetivo de Banca Atitlán en AWS (análisis estático con Checkov/OPA; no se aprovisiona en el laboratorio).
terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.80" }
  }
}

provider "aws" {
  region = var.region
  default_tags {
    tags = { sistema = "banca-movil", ambiente = var.ambiente, clasificacion = "confidencial" }
  }
}

variable "region" {
  type    = string
  default = "us-east-1"
}
variable "ambiente" {
  type    = string
  default = "prod"
}
variable "certificado_acm_arn" {
  type        = string
  description = "Certificado TLS público del dominio api.atitlan.example (ACM)"
}
variable "imagen_api" {
  type        = string
  description = "Imagen de api-banca referenciada por digest (repositorio ECR)@sha256:..."
}

data "aws_caller_identity" "actual" {}
data "aws_availability_zones" "zonas" { state = "available" }
