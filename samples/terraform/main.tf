resource "aws_s3_bucket" "sample_assets" {
  bucket = "gramfuzz-sample-nonprod"
  acl    = "public-read"
}

resource "aws_security_group_rule" "sample_admin" {
  type        = "ingress"
  from_port   = 22
  to_port     = 22
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}

resource "aws_instance" "sample_node" {
  ami           = "ami-00000000000000000"
  instance_type = "t3.micro"

  metadata_options {
    http_tokens = "optional"
  }
}

resource "aws_db_instance" "sample_db" {
  engine            = "postgres"
  storage_encrypted = false
}

resource "aws_iam_policy" "sample_policy" {
  name   = "sample-broad"
  policy = "{\"Statement\":[{\"Action\":\"*\",\"Resource\":\"*\"}]}"
}
