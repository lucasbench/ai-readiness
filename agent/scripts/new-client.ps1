<#
.SYNOPSIS
  Onboard a signed client: writes clients/<name>.yaml.

.DESCRIPTION
  Each client gets its own Anthropic workspace (own spend limit, own resources,
  own history). This script only writes the small client file and prints the
  steps you do in the Anthropic Console and your terminal.

.EXAMPLE
  .\scripts\new-client.ps1 -Name gamma -TaskBudgetUsd 5
#>
param(
    [Parameter(Mandatory)] [ValidatePattern('^[a-z0-9][a-z0-9-]{1,30}$')] [string] $Name,
    [ValidateRange(0.01, 1000)] [double] $TaskBudgetUsd = 5
)
$ErrorActionPreference = "Stop"

$root = Split-Path $PSScriptRoot -Parent
$target = Join-Path $root "clients\$Name.yaml"
if (Test-Path $target) { throw "$target already exists - edit it instead." }
$profileName = "client-$Name"

@"
# Client "$Name". Created $(Get-Date -Format 'yyyy-MM-dd').
# Anthropic workspace for this client: create it in the Console (Settings ->
# Workspaces), set its spend limit there, then log in with the profile below:
#   ant auth login --profile $profileName --workspace-id <wrkspc_...>
name: $Name
profile: $profileName
# Hard cap for a single task, in US dollars (enforced by Anthropic per session).
task_budget_usd: $TaskBudgetUsd
# Optional: the workspace id, only used to print a link to each session.
# workspace_id: wrkspc_...
"@ | Set-Content -Path $target -Encoding utf8

Write-Host "Created $target"
Write-Host ""
Write-Host "Next:"
Write-Host "  1. Anthropic Console -> Settings -> Workspaces -> create '$Name', set a monthly spend limit."
Write-Host "  2. ant auth login --profile $profileName --workspace-id <that workspace id>"
Write-Host "  3. .\scripts\apply-client.ps1 -Client $Name           (preview)"
Write-Host "     .\scripts\apply-client.ps1 -Client $Name -Apply    (create the agent there)"
Write-Host "  4. Commit clients\$Name.yaml and clients\$Name.claude-lock.json."
