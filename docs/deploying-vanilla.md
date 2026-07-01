# Deploying Cloud Defend In Isolation ("Vanilla")

If what you want to develop/test doesn't require any interaction with Agent
(e.g. you just want to test/iterate on the BPF probes), you can deploy Cloud
Defend by itself ("vanilla mode") for a simpler setup that allows for fast
iteration.

These steps assume you have the following setup:

- A Kubernetes cluster you can access with `kubectl`
- A running Elasticsearch instance 

## Edit the config

Edit `example-config.yaml`, adding your Elasticsearch API key and hostname and
modifying the policy as you wish.

## Build and Push The Vanilla Cloud Defend Image

```
make
make build-vanilla-container
CONTAINER_IMAGE=example.com/library/cloud-defend:latest make push-vanilla-container
```

## Deploy The Cloud Defend Daemonset

Replace the placeholder in `deploy/kubernetes/vanilla-deploy/cloud-defend.yaml`
with your image name:

```yaml
# ...snip
containers:
  - name: cloud-defend
    image: YOUR IMAGE HERE
# ...snip
```

Now deploy it:

```
kubectl apply -f deploy/kubernetes/vanilla-deploy/cloud-defend.yaml
```

The entrypoint for the container will be the built `cloud-defend` binary with
the passed config being `example-config.yaml` (which was copied into the
container image).
