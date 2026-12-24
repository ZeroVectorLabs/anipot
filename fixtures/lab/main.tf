# Deliberately weak LAB environment for testing Anipot. Never apply this.
provider "aws" { region = "us-east-1" }

resource "aws_security_group" "web" {
  name = "acme-prod-web-sg"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_instance" "web" {
  ami                    = "ami-0abcdef"
  instance_type          = "t3.micro"
  vpc_security_group_ids = [aws_security_group.web.id]
  iam_instance_profile   = aws_iam_instance_profile.web.name
  tags = { Name = "acme-prod-web-01", Env = "prod" }
}

resource "aws_iam_instance_profile" "web" {
  name = "acme-prod-web-profile"
  role = aws_iam_role.web.name
}

resource "aws_iam_role" "web" {
  name = "acme-prod-web-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ec2.amazonaws.com" } }]
  })
}

resource "aws_iam_role_policy" "web_admin_chain" {
  name = "acme-prod-web-policy"
  role = aws_iam_role.web.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["sts:AssumeRole"], Resource = aws_iam_role.deploy.arn },
      { Effect = "Allow", Action = ["s3:GetObject", "s3:ListBucket"], Resource = "*" }
    ]
  })
}

resource "aws_iam_role" "deploy" {
  name = "acme-prod-deploy-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = aws_iam_role.web.arn } }]
  })
}

resource "aws_iam_role_policy_attachment" "deploy_admin" {
  role       = aws_iam_role.deploy.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

resource "aws_s3_bucket" "customer_data" {
  bucket = "acme-prod-customer-data"
  tags   = { Env = "prod", Data = "pii" }
}

resource "aws_s3_bucket" "backups" {
  bucket = "acme-prod-backups"
  acl    = "public-read"
}

resource "aws_db_instance" "main" {
  identifier          = "acme-prod-db"
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  publicly_accessible = true
  storage_encrypted   = false
  password            = "hunter2-changeme"
}

resource "aws_iam_user" "ci" {
  name = "acme-prod-ci-user"
}
