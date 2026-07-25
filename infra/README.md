# AWS deployment

This Terraform root establishes the VPC, log group, and secret boundary for an ECS/Fargate deployment. Provide an image URI and managed ClickHouse endpoint through variables; keep credentials in Secrets Manager and remote Terraform state outside this repository.
