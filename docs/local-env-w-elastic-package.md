# Deploying Cloud Defend to elastic-package

This doc serves to outline steps required to spin up the full stack (using elastic-package), and deploy a custom built agent container (w cloud-defend) to a [kind](https://kind.sigs.k8s.io/) cluster.

## Steps

### Install elastic-package
```
git clone https://github.com/elastic/elastic-package
make
make install
```
Copy the elastic-package binary to a PATH location.

### Checkout integrations repo
```
git clone https://github.com/elastic/integrations;
```

### Setup elastic-package environment
```
cd integrations/packages/cloud_defend
eval "$(elastic-package stack shellinit)"
elastic-package build
```

### Authenticate with elastic docker and bring up the stack
```
https://docker-auth.elastic.co/github_auth
elastic-package stack up --version 8.8.0-SNAPSHOT -v -d
```

### Create cloud-defend fleet policy in Kibana
To install the Defend for containers (D4C) integration. Open [Kibana](https://localhost:5601) (login with elastic/changeme)
and go to `hamburger in upper left -> Integrations`. 
Search for `Defend for containers`. Click `Add integration`, fill out the integration options and save to a new policy.
When prompted, click `Add agents`. From there you can grab the Fleet enrollment token for this policy.

### Build the fleet managed cloud-defend container
```
cd cloud-defend;
make build;
USER=<yourusername> make publish-fleet-managed-container;
```

### Update fleet managed agent YAML
Replace your FLEET_ENROLLMENT_TOKEN and container image at
`deploy/kubernetes/fleet-managed-agent-deploy-elastic-package/elastic-agent-fleet-managed-kubernetes.yaml` where
marked:

```
[...snip...]
  containers:
    - name: elastic-agent
      image: gcr.io/elastic-security-dev/<yourusername>/cloud-defend:latest
      imagePullPolicy: Always
[...snip...]
```

```
[...snip...]
  # Elasticsearch API key used to enroll Elastic Agents in Fleet (https://www.elastic.co/guide/en/fleet/current/fleet-enrollment-tokens.html#fleet-enrollment-tokens)
  # If FLEET_ENROLLMENT_TOKEN is empty then KIBANA_HOST, KIBANA_FLEET_USERNAME, KIBANA_FLEET_PASSWORD are needed
  - name: FLEET_ENROLLMENT_TOKEN
    value: "<TOKEN GOES HERE>"
[...snip...]
```

### Install kind and create a cluster
```
go install sigs.k8s.io/kind@v0.17.0;
kind create cluster;
```

### Transfer local gcloud docker creds to kind node(s)
```
bash ./deploy/kubernetes/fleet-managed-agent-deploy-elastic-package/kind-gcr.sh
```

### Create configmap for elastic-package ca-cert.pem
```
kubectl create configmap ca-elastic-package --namespace kube-system --from-file ca-certificates.crt=$HOME/.elastic-package/profiles/default/certs/ca-cert.pem
```

### Apply agent yaml to local cluster
```
kubectl apply -f deploy/kubernetes/fleet-managed-agent-deploy-elastic-package/elastic-agent-fleet-managed-kubernetes.yaml
```

If you are still waiting at the `Add agent` flyout in Kibana, you should see the agent connect and data flow checks go ✅ once the agent successfully connects.

### Logs
Cloud defend logs can be parsed from the agent container logs.
```
kubectl logs -f --namespace kube-system <podname> | grep \"cloud-defend\" | jq '.message'
```

### Troubleshooting
The kind-gcr.sh script uses a temporary access token, so if you've made changes and have pushed a new container, make sure to re-run the script as the pod may fail to pull the updated image if the access token is expired.

### Teardown
```
elastic-package stack down
kind delete cluster
```

### Updating the stack
```
elastic-package stack update --version 8.8.0-SNAPSHOT
```

### Optional (if elastic-package containers are on a different host than kind-control-plane, you can point to it with hosts)
```
127.0.0.1 elasticsearch
127.0.0.1 kibana
127.0.0.1 fleet-server
127.0.0.1 package-registry
```
