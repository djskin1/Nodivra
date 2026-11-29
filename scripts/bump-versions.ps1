
param(
    [Parameter(Mandatory = $true)]
    [string]$BaseSha,

    [Parameter(Mandatory = $true)]
    [string]$HeadSha
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$root = Split-Path -Parent $PSScriptRoot
$propsPath = Join-Path $root "Directory.Build.props"

Set-Location $root

if (-not (Test-Path $propsPath)) {
    throw "Directory.Build.props ontbreekt."
}

# ==============================================
# FILE CHANGES
# ==============================================

$changes = @(
    git diff --name-status --find-renames `
        $BaseSha $HeadSha --
)

if ($LASTEXITCODE -ne 0) {
    throw "Git diff is mislukt."
}

$levels = @{
    Agent = 0
    Api   = 0
    Web   = 0
}

function Set-Bump {
    param(
        [string]$Component,
        [int]$Level
    )

    if ($Level -gt $levels[$Component]) {
        $levels[$Component] = $Level
    }
}

foreach ($line in $changes) {
    if ([string]::IsNullOrWhiteSpace($line)) {
        continue
    }

    $parts = $line -split "`t"

    if ($parts.Count -lt 2) {
        continue
    }

    $status = $parts[0]

    # For renames the last column is the new path.
    $path = $parts[-1].Replace("\", "/")

    # Ignore deleted files for bump classification.
    # Deletion-only changes are treated as patches below.
    $deleted = $status.StartsWith("D")

    # Generated files, documentation and tooling
    # do not change a product version.
    if ($path -match '(^|/)(bin|obj)/' -or
        $path -match '\.(md|mdx)$' -or
        $path -match '^\.github/' -or
        $path -match '^scripts/' -or
        $path -eq 'Directory.Build.props') {
        continue
    }

    # Added functional source files count as minor.
    # All other changes count as patch.
    $newFeatureFile =
        $status.StartsWith("A") -and
        $path -match '\.(cs|razor|js)$'

    $level = if ($newFeatureFile) { 2 } else { 1 }

    if ($path.StartsWith("Nodivra.Agent/")) {
        Set-Bump "Agent" $level
    }
    elseif ($path.StartsWith("Nodivra.Api/")) {
        Set-Bump "Api" $level
    }
    elseif ($path.StartsWith("Nodivra.Web/")) {
        Set-Bump "Web" $level
    }
    elseif ($path.StartsWith("Nodivra.Infrastructure/")) {
        Set-Bump "Api" $level
        Set-Bump "Web" $level
    }
    elseif ($path.StartsWith("Nodivra.Shared/")) {
        Set-Bump "Agent" $level
        Set-Bump "Api" $level
        Set-Bump "Web" $level
    }
}

# ==============================================
# OPTIONAL EXPLICIT MAJOR CHANGE
#
# Commit message markers:
# [major:agent]
# [major:api]
# [major:web]
# ==============================================

$commitMessage = (
    git log -1 --format=%B $HeadSha
) -join "`n"

if ($LASTEXITCODE -ne 0) {
    throw "Git commitbericht ophalen mislukt."
}

foreach ($component in @("Agent", "Api", "Web")) {
    $marker = "[major:$($component.ToLowerInvariant())]"

    if ($commitMessage.Contains(
        $marker,
        [StringComparison]::OrdinalIgnoreCase)) {
        Set-Bump $component 3
    }
}

# ==============================================
# VERSION CALCULATION
# ==============================================

function Get-NextVersion {
    param(
        [string]$Version,
        [int]$Level
    )

    $parts = $Version.Split(".")

    if ($parts.Count -ne 3) {
        throw "Ongeldige versie: $Version"
    }

    [int]$major = $parts[0]
    [int]$minor = $parts[1]
    [int]$patch = $parts[2]

    if ($Level -eq 3) {
        $major++
        $minor = 0
        $patch = 0
    }
    elseif ($Level -eq 2) {
        $minor++
        $patch = 0
    }
    elseif ($Level -eq 1) {
        $patch++
    }

    if ($patch -gt 99) {
        $patch = 0
        $minor++
    }

    if ($minor -gt 99) {
        $minor = 0
        $patch = 0
        $major++
    }

    return "$major.$minor.$patch"
}

$xmlText = Get-Content `
    -LiteralPath $propsPath -Raw -Encoding UTF8

$names = @{
    Agent = "NodivraAgentVersion"
    Api   = "NodivraApiVersion"
    Web   = "NodivraWebVersion"
}

$modified = $false

foreach ($component in @("Agent", "Api", "Web")) {
    $level = $levels[$component]

    if ($level -eq 0) {
        continue
    }

    $element = $names[$component]

    $pattern =
        "(?<=<$element>)\d+\.\d+\.\d+(?=</$element>)"

    $match = [regex]::Match(
        $xmlText,
        $pattern
    )

    if (-not $match.Success) {
        throw "Versie ontbreekt: $element"
    }

    $current = $match.Value

    $next = Get-NextVersion `
        -Version $current `
        -Level $level

    $xmlText = [regex]::Replace(
        $xmlText,
        $pattern,
        $next
    )

    Write-Host "$component : $current -> $next"

    $modified = $true
}

if (-not $modified) {
    Write-Host "Geen productversiewijzigingen."
    exit 0
}

Set-Content `
    -LiteralPath $propsPath `
    -Value $xmlText `
    -Encoding UTF8 `
    -NoNewline

Write-Host "Centrale versies bijgewerkt."
