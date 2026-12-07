terraform {
  required_version = ">= 1.10.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }

  # Partial configuration: run `terraform init -backend-config=backend.hcl`.
  # backend.hcl is git-ignored; copy backend.hcl.example and fill it in.
  backend "s3" {}
}
