variable "aws_region" {
  type    = string
  default = "us-east-1"
}

variable "vpc_cidr" {
  type    = string
  default = "10.42.0.0/16"
}

variable "allowed_cidrs" {
  type    = list(string)
  default = ["0.0.0.0/0"]
}

variable "image_uri" {
  type        = string
  description = "Immutable Risk Gateway server image URI"
}

variable "clickhouse_url" {
  type        = string
  description = "External ClickHouse HTTPS endpoint"
  sensitive   = true
}

variable "ip_hash_secret" {
  type      = string
  sensitive = true
}

variable "db_instance_class" {
  type    = string
  default = "db.t4g.micro"
}

variable "redis_node_type" {
  type    = string
  default = "cache.t4g.micro"
}

variable "desired_count" {
  type    = number
  default = 2
}

variable "skip_final_snapshot" {
  type    = bool
  default = false
}
