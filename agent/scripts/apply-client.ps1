<#
.SYNOPSIS
  Create or update the agent and its sandbox in ONE client's Anthropic workspace.

.DESCRIPTION
  Uses the Anthropic CLI (`ant apply`) with that client's own login profile, so
  it can only touch that client's workspace. The ids it creates are recorded in
  clients/<name>.claude-lock.json (commit that file).

  Without -Apply it only previews the plan. With -Apply, `ant` shows the plan
  again and asks you yes/no before changing anything.

.EXAMPLE
  .\scripts\apply-client.ps1 -Client demo-dev
  .\scripts\apply-client.ps1 -Client demo-dev -Apply
#>
param(
    [Parameter(Mandatory)] [ValidatePattern('^[a-z0-9][a-z0-9-]{1,30}$')] [string] $Client,
    [switch] $Apply
)
$ErrorActionPreference = "Stop"

$root = Split-Path $PSScriptRoot -Parent
$clientFile = Join-Path $root "clients\$Client.yaml"
if (-not (Test-Path $clientFile)) { throw "No $clientFile. Run .\scripts\new-client.ps1 -Name $Client first." }
$m = [regex]::Match((Get-Content $clientFile -Raw), "(?m)^profile:\s*(\S+)")
if (-not $m.Success) { throw "$clientFile has no 'profile:' line." }
$profileName = $m.Groups[1].Value

if (-not (Get-Command ant -ErrorAction SilentlyContinue)) {
    throw "The Anthropic CLI 'ant' is not installed. See README -> One-time setup."
}
# A key or token in the environment overrides the profile and would apply into the wrong workspace.
foreach ($var in "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN") {
    if (Test-Path "Env:$var") { throw "$var is set in this shell. Run: Remove-Item Env:$var" }
}

$antArgs = @("--profile", $profileName, "apply",
    "--lock-file", "clients/$Client.claude-lock.json",
    "agents/operations-agent.md", "environments/sandbox.yaml")
if (-not $Apply) { $antArgs += @("--dry-run", "-v") }

Push-Location $root
try {
    Write-Host "Workspace profile: $profileName"
    & ant @antArgs
    if ($LASTEXITCODE -ne 0) { throw "ant apply failed (exit code $LASTEXITCODE)." }
} finally {
    Pop-Location
}
if (-not $Apply) { Write-Host "`nPreview only. Re-run with -Apply to make these changes." }
