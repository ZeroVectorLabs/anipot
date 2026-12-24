locals {
  prefix = "acme-${var.env}"
}

module "web" {
  source          = "./modules/web"
  name            = "${local.prefix}-web"
  open_ssh        = var.env == "prod"
  deploy_role_arn = aws_iam_role.deploy.arn
}

module "vpc" {
  source = "terraform-aws-modules/vpc/aws"
}

resource "aws_s3_bucket" "data" {
  for_each = toset(var.buckets)
  bucket   = "${local.prefix}-${each.key}"
  acl      = each.key == "backups" ? "public-read" : "private"
  tags     = { Env = var.env, Data = each.key == "customer-data" ? "pii" : "none" }
}

resource "aws_iam_role" "deploy" {
  name = "${local.prefix}-deploy-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = module.web.role_arn } }]
  })
}

resource "aws_iam_role_policy_attachment" "deploy_admin" {
  count      = var.env == "prod" ? 1 : 0
  role       = aws_iam_role.deploy.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

resource "aws_db_instance" "main" {
  count               = var.create_db ? 1 : 0
  identifier          = "${local.prefix}-db"
  engine              = "postgres"
  publicly_accessible = true
  storage_encrypted   = false
}
