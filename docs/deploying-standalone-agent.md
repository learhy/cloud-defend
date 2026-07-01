# Deploying Cloud Defend With Agent in Standalone Mode

A [standalone
agent](https://www.elastic.co/guide/en/fleet/current/install-standalone-elastic-agent.html)
is an agent that isn't managed by a fleet server (meaning no automatic
upgrades, etc.). If you need to test some facet of Cloud Defend's interactions
with agent, a standalone agent is what you're after. All the files needed to do
this are located in the `deploy/` directory.

These steps assume that you have the following setup:
- A kubernetes cluster you can access with `kubectl`
- A >=8.8 deployment of the Elastic stack 

## Build And Push The Standalone Agent Container 

The Agent container ships with many of the integrations baked-into the image as
a large layer (~2GB). To have it know about and be able to run Cloud Defend, the
Containerfile provided simply copies the Cloud Defend binary into the same directory
as the other integrations at
`/usr/share/elastic-agent/data/elastic-agent-<identifier>/components`. Also
copied into that directory is the "spec" YAML file, which tells Agent how to
launch Cloud Defend and what to provide it upon launch (Elasticsearch creds, etc.).

```
make
make build-standalone-container
CONTAINER_IMAGE=example.com/library/cloud-defend:latest make push-standalone-container
```

### Deploy The Agent Configuration ConfigMap

A fleet-managed agent receives its config (describing which integrations to
launch, etc.) from a fleet server, a standalone agent takes its config as a
YAML file on disk passed via the `-c` flag. A ConfigMap that does this for us
is provided at
`deploy/kubernetes/standalone-agent-deploy/elastic-agent-config.yaml`.

One of the things Agent receives in its config (and thus via our ConfigMap) is
the Elasticsearch URL and API key to use. Before deploying the ConfigMap,
you'll need to update these in the ConfigMap YAML.

Note that the Elasticsearch URL is NOT the fleet server URL (they look very
similar in Elastic Cloud). This is a standalone agent and thus has no
communication with a fleet server.

To get the URL of the Elasticsearch instance in your deployment:
1) Open Kibana
2) Navigate to `(hamburger in upper left) -> Fleet -> Settings -> Outputs -> default -> pencil icon -> hosts`
3) The URL displayed is your Elasticsearch host

To get an Elasticsearch API key, you'll need to generate it yourself ([see the
official docs here
](https://www.elastic.co/guide/en/fleet/current/grant-access-to-elasticsearch.html)).

To do this: 
1) Open Kibana
2) Navigate to `(hamburger in upper left) -> Stack Management -> API Keys -> Create API Key`. 
3) Fill in any name and hit create. 
4) The API key created will be base64 encoded. Agent expects it decoded in its config, so decode it, e.g.:

```
$ echo a1luY0NZVUJBWWlKM3VKYk5DZVo6XzNrN1d3WTZTQi1vUy1SazJTTnZQUQ== | base64 -d
kYncCYUBAYiJ3uJbNCeZ:_3k7WwY6SB-oS-Rk2SNvPQ
```

Now put your Elasticsearch URL and new API key in the ConfigMap YAML at
`deploy/kubernetes/standalone-agent-deploy/elastic-agent-config.yaml` where
marked:

```yaml
# ...snip
 outputs:
       default:
         type: elasticsearch
         hosts: [ "ELASTICSEARCH_URL" ]
         api_key: "API_KEY"
# ...snip
```

And finally, deploy it:

```
$ kubectl apply -f deploy/kubernetes/standalone-agent-deploy/elastic-agent-config.yaml
```

## Deploy The Agent Image

Replace the image in the agent YAML at
`deploy/kubernetes/standalone-agent-deploy/elastic-agent-standalone-kubernetes.yaml`
with your image:

```yaml
# ...snip
containers:
  - name: elastic-agent-standalone
    image: IMAGE
    imagePullPolicy: Always
# ...snip
```

The Agent container exposes the YAML in the ConfigMap at
`/etc/elastic-agent/agent`. With the ConfigMap in place, Agent should now work.

```
kubectl apply -f deploy/kubernetes/standalone-agent-deploy/elastic-agent-standalone-kubernetes.yaml
```
