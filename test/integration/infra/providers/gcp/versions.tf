terraform {
  required_version = ">=1.4"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 4.64"
    }
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.20"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}
