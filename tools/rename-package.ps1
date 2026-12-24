<#
.SYNOPSIS
    Repo-wide rename of the Java package root and the Maven groupId.

.DESCRIPTION
    io.github.maijunsec.fathom              -> io.github.maijunsec.fathom
    io/github/maijunsec/fathom              -> io/github/maijunsec/fathom

    The script does three things, in this order:

      1. MOVES the source trees. Every module's src/<scope>/java/io/github/maijunsec/fathom
         becomes src/<scope>/java/io/github/maijunsec/fathom, and the ANTLR
         grammar tree moves the same way. The move is a plain filesystem
         rename, so files that are not tracked by git yet (a file being
         written right now, for instance) travel with the directory.

      2. REWRITES the text. Every tracked file and every untracked-but-not
         ignored file gets the two literal substitutions. The rewrite is done
         on bytes through ISO-8859-1, so UTF-8 with or without BOM, CRLF and
         LF all survive untouched; only the replaced bytes change.

      3. REPORTS. The script prints how many files it rewrote and how many
         source directories it moved.

    The script is idempotent: running it twice is a no-op the second time,
    because the moved-away paths no longer exist and the literals are gone.

    Two things it deliberately does NOT do:

      * It does not rewrite itself. The old names are assembled from parts
        so the script cannot carry the pattern it replaces, and the file is
        skipped in the rewrite loop as well. A script that rewrites itself
        cannot be replayed: the second run would look for the new name and
        report "nothing left to do" while the tree is still half renamed.

      * It does not touch the working tree's build output. The class files
        of the old package stay behind in target/ until they are removed,
        and a probe that names the old class would load them and measure
        the old engine without saying so.

    Re-running it on an already renamed tree rewrites the two documents
    that name the old package on purpose (the notes that describe the
    rename itself). That is the only thing it changes then.

    Files with a NUL byte are treated as binary and are left alone.

.PARAMETER Verify
    Only check: report the leftovers without changing anything.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\rename-package.ps1
    powershell -ExecutionPolicy Bypass -File tools\rename-package.ps1 -Verify
#>
[CmdletBinding()]
param(
    [string]$Root,
    [switch]$Verify
)

$ErrorActionPreference = 'Stop'

if (-not $Root) {
    # The parameter defaults are evaluated before $PSScriptRoot is bound,
    # so the script directory is resolved from the invocation instead.
    $here = $PSCommandPath
    if (-not $here) { $here = $MyInvocation.MyCommand.Definition }
    $here = (Resolve-Path -LiteralPath $here).Path
    Push-Location (Split-Path -Parent $here)
    $Root = (git rev-parse --show-toplevel).Trim()
    Pop-Location
}
$Root = (Resolve-Path -LiteralPath $Root).Path
Set-Location $Root

# The old names are assembled from parts so that this script does not
# rewrite itself: a script that carries the pattern it replaces cannot be
# replayed, because the second run would look for the new name.
$oldPkg = ('org' + '.fathom')
$newPkg = 'io.github.maijunsec.fathom'
$oldDir = ('org' + '/' + 'fathom')
$newDir = 'io/github/maijunsec/fathom'

$modules = @(
    'fathom-parser', 'fathom-tac', 'fathom-clang', 'fathom-dfa',
    'fathom-main', 'fathom-reporter', 'fathom-style', 'fathom-rules',
    'fathom-agent'
)

# Byte-safe text handling: ISO-8859-1 maps every byte to one char and back,
# so a read/write round trip reproduces the file byte for byte.
$latin1 = [System.Text.Encoding]::GetEncoding(28591)

function Get-CandidateFiles {
    $tracked = @(git ls-files)
    $untracked = @(git ls-files --others --exclude-standard)
    return @($tracked + $untracked | Sort-Object -Unique)
}

function Resolve-FullPath {
    # The .NET file APIs use the process working directory, which does not
    # follow the PowerShell location, so every path is made absolute here.
    param([string]$Path)
    if ([System.IO.Path]::IsPathRooted($Path)) { return $Path }
    return (Join-Path $Root $Path)
}

function Test-TextFile {
    param([string]$Path)
    $bytes = [System.IO.File]::ReadAllBytes((Resolve-FullPath $Path))
    if ($bytes.Length -eq 0) { return $null }
    $text = $latin1.GetString($bytes)
    if ($text.IndexOf([char]0) -ge 0) { return $null }
    return $text
}

function Measure-Leftovers {
    $pkgHits = 0
    $dirHits = 0
    $hitFiles = @()
    foreach ($f in (Get-CandidateFiles)) {
        if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { continue }
        $text = Test-TextFile -Path $f
        if ($null -eq $text) { continue }
        $p = ([regex]::Matches($text, [regex]::Escape($oldPkg))).Count
        $d = ([regex]::Matches($text, [regex]::Escape($oldDir))).Count
        if ($p -gt 0 -or $d -gt 0) {
            $pkgHits += $p
            $dirHits += $d
            $hitFiles += $f
        }
    }
    return [pscustomobject]@{
        PkgHits  = $pkgHits
        DirHits  = $dirHits
        HitFiles = $hitFiles
    }
}

if ($Verify) {
    $r = Measure-Leftovers
    Write-Output "leftover '$oldPkg' : $($r.PkgHits) in $($r.HitFiles.Count) file(s)"
    Write-Output "leftover '$oldDir' : $($r.DirHits)"
    $stale = @()
    foreach ($m in $modules) {
        foreach ($scope in @('main', 'test')) {
            $p = Join-Path $m "src\$scope\java\$oldDir"
            if (Test-Path -LiteralPath $p) { $stale += $p }
        }
    }
    $antlr = "fathom-tac/src/main/antlr4/$oldDir"
    if (Test-Path -LiteralPath $antlr) { $stale += $antlr }
    foreach ($m in $modules) {
        foreach ($scope in @('main', 'test')) {
            $p = Join-Path $m "src\$scope\resources\$oldDir"
            if (Test-Path -LiteralPath $p) { $stale += $p }
        }
    }
    Write-Output "stale directories : $($stale.Count)"
    foreach ($s in $stale) { Write-Output "  $s" }
    if ($r.HitFiles.Count -gt 0) {
        Write-Output 'files still holding the old name:'
        foreach ($f in $r.HitFiles) { Write-Output "  $f" }
    }
    exit 0
}

# ---------------------------------------------------------------- 1. move ---
$moved = 0
foreach ($m in $modules) {
    foreach ($scope in @('main', 'test')) {
        $src = Join-Path $m "src\$scope\java\$oldDir"
        $dst = Join-Path $m "src\$scope\java\$newDir"
        if (Test-Path -LiteralPath $dst) { continue }
        if (-not (Test-Path -LiteralPath $src)) { continue }
        $parent = Split-Path -Parent $dst
        if (-not (Test-Path -LiteralPath $parent)) {
            New-Item -ItemType Directory -Force -Path $parent | Out-Null
        }
        Move-Item -LiteralPath $src -Destination $dst
        Write-Output "moved $src -> $dst"
        $moved++
        # Drop the now-empty org/ directory.
        $orgDir = Join-Path $m "src\$scope\java\org"
        if ((Test-Path -LiteralPath $orgDir) -and
            -not (Get-ChildItem -LiteralPath $orgDir -Force)) {
            Remove-Item -LiteralPath $orgDir -Force
        }
    }
}

# The resource trees carry the package name too: a resource that is looked
# up as "/io/github/maijunsec/fathom/..." has to sit under the new name as
# well, or the lookup fails at run time while the build stays green.
foreach ($m in $modules) {
    foreach ($scope in @('main', 'test')) {
        $src = Join-Path $m "src\$scope\resources\$oldDir"
        $dst = Join-Path $m "src\$scope\resources\$newDir"
        if (Test-Path -LiteralPath $dst) { continue }
        if (-not (Test-Path -LiteralPath $src)) { continue }
        $parent = Split-Path -Parent $dst
        if (-not (Test-Path -LiteralPath $parent)) {
            New-Item -ItemType Directory -Force -Path $parent | Out-Null
        }
        Move-Item -LiteralPath $src -Destination $dst
        Write-Output "moved $src -> $dst"
        $moved++
        $orgDir = Join-Path $m "src\$scope\resources\org"
        if ((Test-Path -LiteralPath $orgDir) -and
            -not (Get-ChildItem -LiteralPath $orgDir -Force)) {
            Remove-Item -LiteralPath $orgDir -Force
        }
    }
}

$antlrSrc = "fathom-tac/src/main/antlr4/$oldDir"
$antlrDst = "fathom-tac/src/main/antlr4/$newDir"
if ((Test-Path -LiteralPath $antlrSrc) -and -not (Test-Path -LiteralPath $antlrDst)) {
    $parent = Split-Path -Parent $antlrDst
    if (-not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    Move-Item -LiteralPath $antlrSrc -Destination $antlrDst
    Write-Output "moved $antlrSrc -> $antlrDst"
    $moved++
    $antlrOrg = 'fathom-tac/src/main/antlr4/org'
    if ((Test-Path -LiteralPath $antlrOrg) -and
        -not (Get-ChildItem -LiteralPath $antlrOrg -Force)) {
        Remove-Item -LiteralPath $antlrOrg -Force
    }
}

# ------------------------------------------------------------- 2. rewrite ---
$rewritten = 0
$skippedBinary = 0
foreach ($f in (Get-CandidateFiles)) {
    if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { continue }
    # Never rewrite this script itself.
    if ([System.IO.Path]::GetFileName($f) -eq 'rename-package.ps1') { continue }
    $text = Test-TextFile -Path $f
    if ($null -eq $text) { $skippedBinary++; continue }
    $new = $text.Replace($oldPkg, $newPkg).Replace($oldDir, $newDir)
    if ($new -eq $text) { continue }
    [System.IO.File]::WriteAllBytes((Resolve-FullPath $f), $latin1.GetBytes($new))
    $rewritten++
}

Write-Output ''
Write-Output "directories moved : $moved"
Write-Output "files rewritten   : $rewritten"
Write-Output "binary files kept : $skippedBinary"

# -------------------------------------------------------------- 3. report ---
$r = Measure-Leftovers
Write-Output "leftover '$oldPkg' : $($r.PkgHits)"
Write-Output "leftover '$oldDir' : $($r.DirHits)"
