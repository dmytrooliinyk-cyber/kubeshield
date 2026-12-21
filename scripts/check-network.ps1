$ErrorActionPreference = "Stop"
$LabProfile = "kubeshield-stage15"

Set-Location (Join-Path $PSScriptRoot "..")

function Invoke-Kube {
    kubectl --context $LabProfile @args

    if ($LASTEXITCODE -ne 0) {
        throw "Kubernetes command failed: $args"
    }
}

kubectl config use-context $LabProfile

if ($LASTEXITCODE -ne 0) {
    throw "Context selection failed"
}

Write-Host "`n=== CHECKING APPLICATION ===" -ForegroundColor Cyan

Invoke-Kube rollout status statefulset/postgres -n kubeshield --timeout=180s
Invoke-Kube rollout status deployment/kubeshield-api -n kubeshield --timeout=180s

Write-Host "`n=== CREATING TEST CLIENTS ===" -ForegroundColor Cyan

Invoke-Kube delete -f examples/isolation-test-pods.yaml --ignore-not-found
Invoke-Kube apply -f examples/isolation-test-pods.yaml

Invoke-Kube wait --for=condition=Ready pod/trusted-client pod/untrusted-client -n kubeshield --timeout=180s

try {
    Write-Host "`n=== BASELINE TEST ===" -ForegroundColor Cyan

    Invoke-Kube delete -f kubernetes/network/default-deny.yaml --ignore-not-found
    Invoke-Kube delete -f kubernetes/network/allow-traffic.yaml --ignore-not-found

    Start-Sleep -Seconds 10

    python scripts/network_isolation_test.py --baseline --output reports/network_before.json

    $BaselineExit = $LASTEXITCODE
}
finally {
    Write-Host "`n=== RESTORING NETWORK POLICIES ===" -ForegroundColor Cyan

    Invoke-Kube apply -f kubernetes/network/allow-traffic.yaml
    Invoke-Kube apply -f kubernetes/network/default-deny.yaml
}

Start-Sleep -Seconds 10

Write-Host "`n=== PROTECTED TEST ===" -ForegroundColor Cyan

python scripts/network_isolation_test.py --output reports/network_after.json

$ProtectedExit = $LASTEXITCODE

if ($BaselineExit -ne 0 -or $ProtectedExit -ne 0) {
    throw "Network isolation verification failed"
}

Write-Host "`nNetwork isolation verified successfully." -ForegroundColor Green
