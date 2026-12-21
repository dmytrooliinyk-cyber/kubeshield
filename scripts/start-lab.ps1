$ErrorActionPreference = "Stop"
$LabProfile = "kubeshield-stage15"

Set-Location (Join-Path $PSScriptRoot "..")

function Invoke-Kube {
    kubectl --context $LabProfile @args

    if ($LASTEXITCODE -ne 0) {
        throw "Kubernetes command failed: $args"
    }
}

Write-Host "`n=== STARTING MINIKUBE ===" -ForegroundColor Cyan

minikube start -p $LabProfile --driver=docker --container-runtime=containerd --cni=calico --cpus=4 --memory=4096

if ($LASTEXITCODE -ne 0) {
    throw "Minikube startup failed"
}

minikube update-context -p $LabProfile

if ($LASTEXITCODE -ne 0) {
    throw "Context update failed"
}

kubectl config use-context $LabProfile

if ($LASTEXITCODE -ne 0) {
    throw "Context selection failed"
}

Write-Host "`n=== CLUSTER READINESS ===" -ForegroundColor Cyan

Invoke-Kube wait --for=condition=Ready node --all --timeout=180s
Invoke-Kube rollout status daemonset/calico-node -n kube-system --timeout=180s
Invoke-Kube rollout status deployment/coredns -n kube-system --timeout=180s

Write-Host "`n=== BUILDING BACKEND ===" -ForegroundColor Cyan

minikube image build -p $LabProfile -t kubeshield:v5 .

if ($LASTEXITCODE -ne 0) {
    throw "Image build failed"
}

Write-Host "`n=== NAMESPACE AND RBAC ===" -ForegroundColor Cyan

Invoke-Kube apply -f kubernetes/namespace.yaml
Invoke-Kube apply -f kubernetes/security/

Write-Host "`n=== DATABASE SECRETS ===" -ForegroundColor Cyan

function New-DatabaseSecret {
    param(
        [string]$Name,
        [string]$Username
    )

    $Existing = Invoke-Kube get secret $Name -n kubeshield --ignore-not-found -o name

    if (-not $Existing) {
        $Password = [guid]::NewGuid().ToString("N")

        Invoke-Kube create secret generic $Name `
            -n kubeshield `
            --from-literal="POSTGRES_USER=$Username" `
            --from-literal="POSTGRES_PASSWORD=$Password" `
            --from-literal="POSTGRES_DB=kubeshield"
    }
}

New-DatabaseSecret -Name postgres-secret -Username kubeshield_admin
New-DatabaseSecret -Name postgres-app-secret -Username kubeshield_app

Write-Host "`n=== NETWORK POLICIES ===" -ForegroundColor Cyan

Invoke-Kube apply -f kubernetes/network/allow-traffic.yaml
Invoke-Kube apply -f kubernetes/network/default-deny.yaml

Write-Host "`n=== POSTGRESQL ===" -ForegroundColor Cyan

Invoke-Kube apply -f kubernetes/database/postgres-service.yaml
Invoke-Kube apply -f kubernetes/database/postgres-statefulset.yaml
Invoke-Kube rollout status statefulset/postgres -n kubeshield --timeout=240s

Write-Host "`n=== DATABASE INITIALIZATION ===" -ForegroundColor Cyan

Invoke-Kube delete job database-init database-permissions -n kubeshield --ignore-not-found

Invoke-Kube apply -f kubernetes/database/database-init.yaml
Invoke-Kube wait --for=condition=complete job/database-init -n kubeshield --timeout=180s

Invoke-Kube apply -f kubernetes/database/database-permissions.yaml
Invoke-Kube wait --for=condition=complete job/database-permissions -n kubeshield --timeout=180s

Write-Host "`n=== BACKEND ===" -ForegroundColor Cyan

Invoke-Kube apply -f kubernetes/deployment.yaml
Invoke-Kube apply -f kubernetes/service.yaml
Invoke-Kube rollout restart deployment/kubeshield-api -n kubeshield
Invoke-Kube rollout status deployment/kubeshield-api -n kubeshield --timeout=180s

Write-Host "`n=== FINAL STATUS ===" -ForegroundColor Cyan

Invoke-Kube get "pods,svc,pvc,networkpolicy" -n kubeshield

Write-Host "`nKubeShield deployment completed." -ForegroundColor Green

