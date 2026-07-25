variable "aws_region" { type = string; default = "us-east-1" }
variable "vpc_cidr" { type = string; default = "10.42.0.0/16" }
variable "image_uri" { type = string; description = "Risk Gateway server image URI" }
variable "clickhouse_url" { type = string; description = "External ClickHouse HTTPS endpoint" }
