terraform { required_version = ">= 1.6"; required_providers { aws = { source = "hashicorp/aws", version = "~> 5.0" } } }
provider "aws" { region = var.aws_region }
resource "aws_vpc" "risk_gateway" { cidr_block = var.vpc_cidr; enable_dns_hostnames = true }
resource "aws_cloudwatch_log_group" "server" { name = "/risk-gateway/server"; retention_in_days = 30 }
resource "aws_secretsmanager_secret" "server" { name = "risk-gateway/server" }
# ECS/Fargate, ALB, RDS and ElastiCache are intentionally parameterized from this root module.
# Teams supply private subnets, an image URI, and an external ClickHouse endpoint through variables.
