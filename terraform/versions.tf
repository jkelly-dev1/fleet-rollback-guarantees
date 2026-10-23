terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.60"
    }
    # DECLARED BECAUSE IT IS USED. modules/cluster reads
    # `data "tls_certificate" "oidc"` to get the thumbprint for the cluster's
    # OIDC provider, so terraform resolves hashicorp/tls whether or not this
    # block names it -- and an undeclared provider is one whose version is
    # decided by whatever the resolver picks on the day, which is the property
    # `.terraform.lock.hcl` exists to remove. The lock pinned 4.4.0 with no
    # `constraints` line beside it, which is what an undeclared dependency
    # looks like in that file.
    tls = {
      source  = "hashicorp/tls"
      version = "~> 4.0"
    }
  }
}

provider "aws" {
  region = var.region

  default_tags {
    tags = {
      Project   = "fleet-rollback-guarantees"
      ManagedBy = "terraform"
      Ephemeral = "true"
    }
  }
}
