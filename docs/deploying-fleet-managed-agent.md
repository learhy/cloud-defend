# Deploying Cloud Defend With Agent Fleet-Managed Mode

These steps assume that you have the following setup:
- A kubernetes cluster you can access with `kubectl`
- A >=8.8 deployment of the Elastic stack 

## Build And Push The Agent Container

The Agent container ships with many of the integrations baked-into the image as
a large layer (~2GB). To have it know about and be able to run Cloud Defend,
the Containerfile provided simply copies the Cloud Defend binary into the same
directory as the other integrations at
`/usr/share/elastic-agent/data/elastic-agent-<identifier>/components`. Also
copied into that directory is the "spec" YAML file, which tells Agent how to
launch Cloud Defend and what to provide it upon launch (Elasticsearch creds,
etc.).

```
make
make build-fleet-managed-container
CONTAINER_IMAGE=example.com/library/cloud-defend:latest make push-fleet-managed-container
```

### Create The cloud-defend Integration Policy in Kibana 

To install the Defend for containers (D4C) integration: 

1) Open Kibana
2) Navigate to `(hamburger in upper left) -> Integrations`
3) Search for `Defend for Containers`
4) Click `Add integration`, fill out the integration options and save to a new policy.
5) When prompted, click `Add agents`. From there you can grab the Fleet enrollment token for this policy.

### Update Fleet Managed Agent YAML

Replace your `FLEET_URL`, `FLEET_ENROLLMENT_TOKEN` and container image at
`deploy/kubernetes/fleet-managed-agent-deploy/elastic-agent-fleet-managed-kubernetes.yaml`
where marked:

```yaml
# ...snip
  # FLEET_URL can be found in Kibana, go to Management > Fleet > Settings
    - name: FLEET_URL
      value: "<URL GOES HERE>" 
  # Elasticsearch API key used to enroll Elastic Agents in Fleet (https://www.elastic.co/guide/en/fleet/current/fleet-enrollment-tokens.html#fleet-enrollment-tokens)
  # If FLEET_ENROLLMENT_TOKEN is empty then KIBANA_HOST, KIBANA_FLEET_USERNAME, KIBANA_FLEET_PASSWORD are needed
  - name: FLEET_ENROLLMENT_TOKEN
    value: "<TOKEN GOES HERE>"
    ...
# ...snip
```

```yaml
# ...snip
  containers:
    - name: elastic-agent
      image: gcr.io/elastic-security-dev/<yourusername>/cloud-defend:latest
      imagePullPolicy: Always
# ...snip
```

### Apply Agent YAML to Your Cluster 
```
kubectl apply -f deploy/kubernetes/fleet-managed-agent-deploy/elastic-agent-fleet-managed-kubernetes.yaml
```

If you are still waiting at the `Add agent` flyout in Kibana, you should see
the agent connect and data flow checks go ✅ once the agent successfully
connects.

### Logs

Cloud defend logs can be parsed from the agent container logs.
```
kubectl logs -f --namespace kube-system <podname> | grep \"cloud-defend\" | jq '.message'
```

### Teardown
```
kubectl delete -f deploy/kubernetes/fleet-managed-agent-deploy/elastic-agent-fleet-managed-kubernetes.yaml
```
