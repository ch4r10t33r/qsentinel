resource "aws_instance" "web" {
  user_data = <<EOF
#!/bin/bash
cp /opt/certs/* /etc/ssl/
EOF
}

resource "aws_kms_key" "signing" {
  customer_master_key_spec = "RSA_2048"
  key_usage                = "SIGN_VERIFY"
}
