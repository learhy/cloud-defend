variable "create_gcr_secret" {
  type = bool
  default = false
  description = "Create the registry secret to access GCR (required for non-GKE clusters)"
}

variable "registry_password" {
  type = string
  description = "Registry password, the base64 encoded json key of the gcr_sa service account"
  default = ""
}
