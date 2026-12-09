# Windows equivalent of the Makefile (NFR3). Run from the project folder:
#   .\lab.ps1 up | down | reset | versions | scan-baseline | scan-full | test | coverage
# If PowerShell blocks scripts: Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
param([Parameter(Mandatory = $true)][string]$Task)

$ErrorActionPreference = "Stop"
$compose = @("compose", "-f", "lab/docker-compose.yml")

switch ($Task) {
    "up" {
        docker @compose up -d
        Write-Host "Juice Shop: http://127.0.0.1:3000"
    }
    "down" { docker @compose down }
    "reset" {
        docker @compose down
        docker @compose up -d
    }
    "versions" {
        foreach ($img in (docker @compose --profile scan config --images)) {
            docker image inspect --format '{{index .RepoTags 0}}  {{index .RepoDigests 0}}' $img
        }
    }
    "scan-baseline" { docker @compose run --rm zap zap.sh -cmd -autorun /zap/plans/baseline.yaml }
    "scan-full" { docker @compose run --rm zap zap.sh -cmd -autorun /zap/plans/full.yaml }
    "test" { pytest }
    "coverage" { pytest --cov=triage --cov-report=term-missing }
    default { Write-Error "unknown task '$Task'" }
}
