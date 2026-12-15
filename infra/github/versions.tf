terraform {
  required_version = ">= 1.6"
  required_providers {
    github = {
      source  = "integrations/github"
      version = "~> 6.13"
    }
  }
}

# Token comes from GITHUB_TOKEN in Erika's host shell. Never in this repo or the sandbox.
provider "github" {
  owner = var.owner
}
