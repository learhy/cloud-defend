terraform {
  required_providers {
    kubernetes = {
      source = "hashicorp/kubernetes"
      version = ">= 2.20"
    }
  }
}

resource "kubernetes_service_account_v1" "sa" {
  metadata {
    name = "cni-ci-sa"
  }
}

resource "kubernetes_cluster_role_v1" "cluster_role" {
  metadata {
    name = "cni-ci-clusterrole"
  }

  rule {
    api_groups = [""]
    resources = ["nodes", "namespaces", "pods", "pods/exec", "pods/log", "services", "configmaps", "serviceaccounts"]
    verbs = ["*"]
  }

  rule {
    api_groups = ["apps", "apps/v1", "extensions"]
    resources = ["deployments", "deployments/scale"]
    verbs = ["*"]
  }

  rule {
    api_groups = [ "batch", "batch/v1" ]
    resources = ["jobs", "cronjobs"]
    verbs = [ "*" ]
  }

  rule {
    api_groups = ["rbac.authorization.k8s.io"]
    resources =["clusterrolebindings", "clusterroles", "rolebindings", "roles"]
    verbs = ["*"]
  }
}

resource "kubernetes_cluster_role_binding_v1" "cluster_role_binding" {
  metadata {
    name = "cni-ci-crb"
  }

  subject {
    kind = "ServiceAccount"
    name = "cni-ci-sa"
    namespace = "default"
  }

  role_ref {
    kind = "ClusterRole"
    name = "cni-ci-clusterrole"
    api_group = "rbac.authorization.k8s.io"
  }
}

resource "kubernetes_secret_v1" "sa_secret" {
  type = "kubernetes.io/service-account-token"
  metadata {
    name = "cni-ci-secret"

    annotations = {
      "kubernetes.io/service-account.name" = "cni-ci-sa"
    }
  }
}

resource "kubernetes_secret_v1" "gcr_secret" {
  count = var.create_gcr_secret ? 1 : 0

  metadata {
    name = "gcr-json-key"
  }

  type = "kubernetes.io/dockerconfigjson"

  data = {
    ".dockerconfigjson" = jsonencode({
      auths = {
        "gcr.io" = {
          "username" = "_json_key"
          "password" = base64decode(var.registry_password)
        }
      }
    })
  }
}
