# AWS deployment

This Terraform root establishes the VPC, log group, and secret boundary for an ECS/Fargate deployment. Provide an image URI and managed ClickHouse endpoint through variables; keep credentials in Secrets Manager and remote Terraform state outside this repository.

## ECS deployment

Use a remote encrypted Terraform state backend (S3 with DynamoDB locking) outside this module. Supply `image_uri`, `clickhouse_url`, and `ip_hash_secret` through CI variables; never commit tfvars with credentials. Run `terraform init`, `terraform fmt -check`, `terraform validate`, then a reviewed plan/apply. Deployments use the ALB `/health` check; roll back by selecting the preceding ECS task definition revision.
