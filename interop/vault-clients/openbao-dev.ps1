# Starts a local OpenBao (or, with -Bao <path to vault.exe>, HashiCorp Vault) dev server as the reference for the Vault client interop scripts and the response diff.
# Test tool only. The dev server is in-memory, unsealed and listens on loopback; its root token is generated here.
#
# Usage:  . interop\vault-clients\openbao-dev.ps1 [-Port 8210]
# Sets, in the calling session: KG_OPENBAO_ADDR, KG_OPENBAO_TOKEN, KG_OPENBAO_SCOPED_TOKEN, KG_OPENBAO_PID.
# Stop it with: Stop-Process -Id $env:KG_OPENBAO_PID

param(
    [int] $Port = 8210,
    [string] $Bao = $(if ($env:KEYSGATEWAY_BAO) { $env:KEYSGATEWAY_BAO } else { "$env:LOCALAPPDATA\Programs\openbao\bao.exe" })
)

$ErrorActionPreference = 'Stop'
if (-not (Test-Path $Bao)) { throw "bao CLI not found at $Bao (set KEYSGATEWAY_BAO)" }

$root = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(16)).ToLowerInvariant()
$addr = "http://127.0.0.1:$Port"
$log = Join-Path ([IO.Path]::GetTempPath()) "kg-openbao-dev-$Port.log"
$proc = Start-Process -FilePath $Bao -ArgumentList @('server', '-dev', "-dev-listen-address=127.0.0.1:$Port", "-dev-root-token-id=$root", '-log-level=warn') `
    -RedirectStandardOutput $log -RedirectStandardError "$log.err" -PassThru -WindowStyle Hidden

$env:BAO_ADDR = $addr; $env:VAULT_ADDR = $addr
$env:BAO_TOKEN = $root; $env:VAULT_TOKEN = $root
for ($i = 0; $i -lt 50; $i++) {
    Start-Sleep -Milliseconds 200
    & $Bao status *> $null
    if ($LASTEXITCODE -eq 0) { break }
}
if ($LASTEXITCODE -ne 0) { Stop-Process -Id $proc.Id; throw "Dev server did not start; see $log" }

# The dev server already mounts secret/ as KV v2. Add tde/ (KV v2), transit/ (Transit) and a token that may use only tde/.
& $Bao secrets enable -path=tde -version=2 kv | Out-Null
& $Bao secrets enable transit | Out-Null
'path "tde/*" { capabilities = ["create", "read", "update", "delete", "list"] }' | & $Bao policy write kg-scoped - | Out-Null
$scoped = (& $Bao token create -policy=kg-scoped -format=json | ConvertFrom-Json).auth.client_token
Remove-Item Env:BAO_TOKEN, Env:VAULT_TOKEN

$env:KG_OPENBAO_ADDR = $addr
$env:KG_OPENBAO_TOKEN = $root
$env:KG_OPENBAO_SCOPED_TOKEN = $scoped
$env:KG_OPENBAO_PID = $proc.Id
Write-Host "Dev server ($(Split-Path $Bao -Leaf)) at $addr (pid $($proc.Id)); tokens are in KG_OPENBAO_TOKEN / KG_OPENBAO_SCOPED_TOKEN."
