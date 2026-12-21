# KubeShield

KubeShield is a personal project I built while learning Kubernetes and cybersecurity.

It started as a small Python API for managing security incidents. As I learned more about Kubernetes, I added a database, network policies, security checks, monitoring and automated testing.

I used this project to practice working with infrastructure and understand how different security controls behave in a real environment.

## Stack

- Python 3.12
- FastAPI
- PostgreSQL
- Docker
- Kubernetes
- Minikube
- Calico
- Prometheus
- Grafana
- GitHub Actions
- Trivy
- Bandit
- Pytest

## Architecture

```text
                    Client
                       |
                Kubernetes Service
                       |
                 FastAPI Backend
                       |
                   PostgreSQL
                       |
                Persistent Storage

              Runtime Security Tool
                       |
                Metrics Exporter
                       |
                  Prometheus
                       |
                    Grafana
```

The API and database run in Kubernetes. PostgreSQL uses persistent storage and a separate application database role with limited permissions.

Network Policies control access to the API and database. The monitoring stack runs separately through Docker Compose.

## Features

- Security incident management API
- PostgreSQL database with persistent storage
- Kubernetes deployments and services
- Health and readiness probes
- RBAC and service accounts
- Container security configurations
- Network isolation
- Database access control
- Kubernetes configuration auditing
- Runtime security detection
- Prometheus metrics and alert rules
- Grafana dashboards
- Automated security scanning
- CycloneDX SBOM generation

## Project structure

```text
KubeShield/
├── .github/workflows/
├── kubernetes/
├── monitoring/
├── scripts/
├── security/
├── examples/
├── reports/
├── tests/
├── Dockerfile
├── compose.monitoring.yaml
└── requirements.txt
```

Most of the Kubernetes configuration is in `kubernetes/`. The Python tools and PowerShell scripts are in `scripts/`.

## Getting started

I developed and tested the project on Windows using PowerShell, Docker Desktop and Minikube.

Requirements:

- Python 3.12
- Docker Desktop
- Minikube
- kubectl
- Git
- PowerShell

Clone the repository:

```powershell
git clone https://github.com/dmytrooliinyk-cyber/kubeshield.git
cd kubeshield
```

Install the Python dependencies:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
```

Start Docker Desktop and run:

```powershell
.\scripts\start-lab.ps1
```

The script creates a local Minikube profile, builds the backend image, configures the database and deploys the application.

On Windows, Calico v3.32.2 may fail to start because of a securityfs mount issue. I encountered this during development and used a temporary workaround in my local lab.

See [Calico issue #13681](https://github.com/projectcalico/calico/issues/13681) for details. A fresh installation using the affected version may require this additional fix.

To access the API:

```powershell
kubectl --context kubeshield-stage15 port-forward svc/kubeshield-service 18080:80 -n kubeshield
```

Open the API documentation at:

http://localhost:18080/docs

## API

The API supports creating, reading, updating and deleting security incidents.

Some available endpoints:

| Method | Endpoint |
|--------|----------|
| GET | /health |
| GET | /ready |
| GET | /info |
| GET | /version |
| GET | /database/health |
| GET | /incidents |
| POST | /incidents |
| GET | /incidents/{id} |
| PATCH | /incidents/{id} |
| DELETE | /incidents/{id} |
| GET | /incidents/stats |

## Network security

I used Calico to test Kubernetes Network Policies.

There are two test clients in the cluster. One is allowed to access the backend, while the other is restricted.

| Connection | Before policies | After policies |
|------------|-----------------|----------------|
| Trusted client to backend | Allowed | Allowed |
| Trusted client to database | Allowed | Denied |
| Untrusted client to backend | Allowed | Denied |
| Untrusted client to database | Allowed | Denied |
| Backend to database | Allowed | Allowed |
| DNS resolution | Allowed | Allowed |

Run the network isolation tests:

```powershell
.\scripts\check-network.ps1
```

This script temporarily removes and restores Network Policies in the local test cluster. It should not be used in a production environment.

The test reports are stored in `reports/network_before.json` and `reports/network_after.json`.

## Security tools

I wrote several small Python tools during the project.

| Script | Purpose |
|--------|---------|
| security_audit.py | Checks Kubernetes security configurations |
| rbac_audit.py | Reviews Kubernetes permissions |
| network_isolation_test.py | Tests network connectivity and isolation |
| runtime_security.py | Looks for suspicious events and pod configurations |
| runtime_metrics.py | Exposes runtime security metrics |
| vulnerability_register.py | Processes Trivy reports |

For example, to scan the Kubernetes manifests:

```powershell
python scripts/security_audit.py --path kubernetes
```

To review RBAC configurations:

```powershell
python scripts/rbac_audit.py
```

To run the runtime detector on sample data:

```powershell
python scripts/runtime_security.py --input examples/runtime-sample.json
```

## Monitoring

Start the monitoring stack:

```powershell
$env:KUBESHIELD_GRAFANA_PASSWORD = Read-Host "Grafana password" -MaskInput
docker compose -f compose.monitoring.yaml up -d --build
```

Local addresses:

| Service | Address |
|---------|---------|
| Grafana | http://localhost:3000 |
| Prometheus | http://localhost:9090 |
| Metrics | http://localhost:9108/metrics |

The Docker Compose configuration uses sample runtime data. This makes it possible to test the exporter, dashboards and alert rules without connecting the monitoring stack to a live cluster.

The runtime detector itself also supports collecting data from Kubernetes.

## CI and security scanning

GitHub Actions runs the unit tests, validates the Kubernetes manifests and checks the Docker Compose configuration.

Bandit scans the Python source code, pip-audit checks Python dependencies, and Trivy scans the container images.

A separate workflow generates CycloneDX SBOMs and vulnerability registers for the backend and monitoring exporter.

The reports are available as artifacts in the GitHub Actions tab.

## Test results

Local verification on 21 December 2026:

| Check | Result |
|-------|--------|
| Python unit tests | 56/56 passed |
| API integration tests | 10/10 passed |
| Network tests before policies | 7/7 passed |
| Network tests after policies | 7/7 passed |
| Bandit high and medium findings | 0 |
| Bandit low findings | 5 |
| PostgreSQL | Working |
| Prometheus | Working |
| Grafana health check | Passed |
| Runtime exporter | Working |
| Prometheus alert rules | Loaded and evaluated |

Run the unit tests:

```powershell
python -m pytest tests/ -v
```

Run the API integration tests while the port-forward is active:

```powershell
python scripts/api_test.py --url http://127.0.0.1:18080
```

## Known issues

Trivy still reports vulnerabilities in the container images, including findings related to Debian packages without available fixes.

The pip and setuptools versions were updated during remediation. However, Trivy continued to report an older setuptools version than the one installed inside the containers. This also occurred during a separate root filesystem scan.

The discrepancy remains unresolved. The findings have not been excluded from the security scans.

The container vulnerability gate may still fail until these findings are addressed.

KubeShield is a local learning project. It does not currently include production authentication, high availability or a full live Kubernetes monitoring deployment.

## Author

Dmytro Oliinyk

Computer Science student interested in cybersecurity, networking and infrastructure.
