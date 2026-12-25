param(
  [Parameter(Mandatory = $true)][string]$Target
)

$ErrorActionPreference = 'Stop'

cargo build --locked --release --target $Target
exit $LASTEXITCODE
