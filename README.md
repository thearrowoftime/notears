# notears

Safe chaos engineering + detection validation for homelab k3s / Prometheus. Default is dry-run. Required: Python 3.

```bash
pip install -e ".[dev]"
cp config.example.yaml config.yaml
notears -c config.yaml doctor
notears -c config.yaml chaos once
```

Live mutations:

```bash
notears -c config.yaml --live --confirm "I UNDERSTAND THIS WILL BREAK THINGS" chaos once -a restart_service -t worker1:k3s-agent
```

Pairs with [small-homelab-boi](https://github.com/thearrowoftime/small-homelab-boi).
