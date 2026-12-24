resource "aws_security_group" "web" {
  name = "${var.name}-sg"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = var.open_ssh ? ["0.0.0.0/0"] : ["10.0.0.0/8"]
  }
}

resource "aws_iam_role" "web" {
  name = "${var.name}-role"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ec2.amazonaws.com" } }]
  })
}

resource "aws_iam_role_policy" "web" {
  name = "${var.name}-policy"
  role = aws_iam_role.web.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["sts:AssumeRole"], Resource = var.deploy_role_arn },
      { Effect = "Allow", Action = ["s3:GetObject", "s3:ListBucket"], Resource = "*" }
    ]
  })
}

resource "aws_iam_instance_profile" "web" {
  name = "${var.name}-profile"
  role = aws_iam_role.web.name
}

resource "aws_instance" "web" {
  count                  = 2
  ami                    = "ami-0abcdef"
  instance_type          = "t3.micro"
  vpc_security_group_ids = [aws_security_group.web.id]
  iam_instance_profile   = aws_iam_instance_profile.web.name
  tags                   = { Name = "${var.name}-${count.index}" }
}
