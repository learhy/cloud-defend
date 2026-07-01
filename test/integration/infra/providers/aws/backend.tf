terraform {
  backend "gcs" {
    bucket = "linux-platform-terraform"
    prefix = "prod/ci/aws"
  }
}
