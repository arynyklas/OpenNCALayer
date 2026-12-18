<#
Safe local cleanup helper for an OpenNCALayer checkout (Windows PowerShell 5.1 compatible).

Default mode is dry-run: it prints what would be removed without deleting anything.
Pass -Apply to execute deletions. Pass -Docker to inspect (or with -Apply, prune) Docker build cache.

Usage:
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts/clean-local.ps1
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts/clean-local.ps1 -Apply
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts/clean-local.ps1 -Apply -Docker
#>
param(
    [switch]$Apply,
    [switch]$Docker
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-NormalizedPath {
    param([Parameter(Mandatory)][string]$Path)
    $full = [System.IO.Path]::GetFullPath($Path)
    $root = [System.IO.Path]::GetPathRoot($full)
    if ($full.Length -gt $root.Length) {
        return $full.TrimEnd([System.IO.Path]::DirectorySeparatorChar, [System.IO.Path]::AltDirectorySeparatorChar)
    }
    return $full
}

function Test-PathContains {
    param(
        [Parameter(Mandatory)][string]$ParentDir,
        [Parameter(Mandatory)][string]$ChildPath
    )
    $p = Get-NormalizedPath -Path $ParentDir
    $c = Get-NormalizedPath -Path $ChildPath
    if ([string]::Equals($p, $c, [System.StringComparison]::OrdinalIgnoreCase)) {
        return $true
    }
    $prefix = $p + [System.IO.Path]::DirectorySeparatorChar
    return $c.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)
}

function Find-ReparsePoint {
    param([Parameter(Mandatory)][string]$RootPath)
    $rootAttr = [System.IO.File]::GetAttributes($RootPath)
    if (($rootAttr -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        return $RootPath
    }
    if (($rootAttr -band [System.IO.FileAttributes]::Directory) -eq 0) {
        return $null
    }

    $stack = New-Object 'System.Collections.Generic.Stack[string]'
    $stack.Push($RootPath)
    while ($stack.Count -gt 0) {
        $currentDir = $stack.Pop()
        $dirInfo = New-Object System.IO.DirectoryInfo($currentDir)
        foreach ($entry in $dirInfo.EnumerateFileSystemInfos()) {
            if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                return $entry.FullName
            }
            if (($entry.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0) {
                $stack.Push($entry.FullName)
            }
        }
    }
    return $null
}

$origOutputEncoding = [Console]::OutputEncoding
$hadErrors = $false

try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8

    # Resolve repository root dynamically without hardcoding paths.
    $repoRootRaw = @(& git rev-parse --show-toplevel 2>$null)
    if ($LASTEXITCODE -ne 0 -or @($repoRootRaw).Count -eq 0 -or [string]::IsNullOrWhiteSpace($repoRootRaw[0])) {
        Write-Error 'Failed to resolve git repository root. Run this script inside the checkout.'
        exit 1
    }
    $repoRoot = Get-NormalizedPath -Path ($repoRootRaw[0].Trim())

    # Query registered git worktrees up front; abort if this fails so active worktrees are never deleted.
    $wtLines = @(& git -C $repoRoot worktree list --porcelain 2>$null)
    if ($LASTEXITCODE -ne 0) {
        Write-Error 'Failed to query git worktrees (git worktree list --porcelain). Aborting.'
        exit 1
    }
    $worktreePaths = @()
    $worktreeBranches = @{}
    foreach ($line in $wtLines) {
        if ($line -match '^worktree (.+)$') {
            $worktreePaths += Get-NormalizedPath -Path ($Matches[1].Trim())
        } elseif ($line -match '^branch refs/heads/(.+)$') {
            $worktreeBranches[$Matches[1].Trim()] = $true
        }
    }

    $modeLabel = if ($Apply) { 'APPLY' } else { 'DRY-RUN' }
    Write-Host "=== clean-local ($modeLabel) ==="
    Write-Host "Repository: $repoRoot"
    Write-Host ''

    # 1. Verify current branch and working tree cleanliness (never force-switch).
    Write-Host '[1/4] Branch check'
    $currentBranch = $null
    $isDetached = $false
    $symRefRaw = @(& git -C $repoRoot symbolic-ref --quiet HEAD 2>$null)
    if ($LASTEXITCODE -eq 0 -and @($symRefRaw).Count -gt 0 -and -not [string]::IsNullOrWhiteSpace($symRefRaw[0])) {
        $refText = $symRefRaw[0].Trim()
        if ($refText -match '^refs/heads/(.+)$') {
            $currentBranch = $Matches[1]
        } else {
            $currentBranch = $refText
        }
    } else {
        $null = @(& git -C $repoRoot rev-parse --verify --quiet HEAD 2>$null)
        if ($LASTEXITCODE -ne 0) {
            Write-Warning 'Failed to resolve HEAD.'
            $hadErrors = $true
        } else {
            $isDetached = $true
        }
    }

    $statusRaw = @(& git -C $repoRoot status --porcelain 2>$null)
    if ($LASTEXITCODE -ne 0) {
        Write-Warning 'Failed to read working tree status (git status --porcelain).'
        $hadErrors = $true
        $statusLines = @()
    } else {
        $statusLines = @($statusRaw | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    }
    $isDirty = (@($statusLines).Count -gt 0)

    if ($isDetached) {
        Write-Host '  Current branch: (detached HEAD)'
        Write-Warning "HEAD is detached (expected 'main'). Leaving HEAD unchanged."
    } elseif ($null -ne $currentBranch) {
        Write-Host "  Current branch: $currentBranch"
        if ($currentBranch -ne 'main') {
            Write-Warning "Current branch is '$currentBranch' (expected 'main'). Leaving current branch unchanged."
        }
    }
    if ($isDirty) {
        Write-Warning "Working tree has $(@($statusLines).Count) uncommitted change(s). No branch switch will be attempted."
    }
    Write-Host ''

    # 2. Local branches already merged into main (safe delete -d only).
    Write-Host '[2/4] Merged local branches'
    $baseRef = $null
    & git -C $repoRoot show-ref --verify --quiet refs/heads/main
    if ($LASTEXITCODE -eq 0) {
        $baseRef = 'refs/heads/main'
    } else {
        & git -C $repoRoot show-ref --verify --quiet refs/remotes/origin/main
        if ($LASTEXITCODE -eq 0) {
            $baseRef = 'refs/remotes/origin/main'
        }
    }

    $mergedBranches = @()
    if ($null -eq $baseRef) {
        Write-Warning "Neither 'refs/heads/main' nor 'refs/remotes/origin/main' exists; skipping merged branch check."
    } else {
        $rawBranches = @(& git -C $repoRoot for-each-ref --merged=$baseRef --format='%(refname:lstrip=2)' refs/heads/ 2>$null)
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "Failed to enumerate local branches merged into '$baseRef'."
            $hadErrors = $true
        } else {
            foreach ($b in $rawBranches) {
                $name = $b.Trim()
                if ([string]::IsNullOrWhiteSpace($name)) { continue }
                if ($name -eq 'main' -or $name -eq 'HEAD') { continue }
                if ($null -ne $currentBranch -and $name -eq $currentBranch) { continue }
                if ($worktreeBranches.ContainsKey($name)) { continue }
                $mergedBranches += $name
            }
        }
    }

    $deletedBranches = 0
    if (@($mergedBranches).Count -eq 0) {
        Write-Host '  None found.'
    } else {
        foreach ($branch in $mergedBranches) {
            if ($Apply) {
                & git -C $repoRoot branch -d -- $branch
                if ($LASTEXITCODE -eq 0) {
                    $deletedBranches++
                    Write-Host "  [REMOVED] Branch '$branch'"
                } else {
                    Write-Warning "Could not safely delete branch '$branch' with 'git branch -d'."
                    $hadErrors = $true
                }
            } else {
                Write-Host "  [DRY-RUN] Would delete merged branch: $branch (git branch -d)"
            }
        }
    }
    Write-Host ''

    # 3. Untracked top-level scratch directories (target-*, _work, .worktrees) and untracked root *.png files.
    Write-Host '[3/4] Scratch directories and root-level PNGs'
    $rootDirInfo = New-Object System.IO.DirectoryInfo($repoRoot)
    $candidateDirs = @(
        $rootDirInfo.EnumerateDirectories() |
            Where-Object { $_.Name -like 'target-*' -or $_.Name -eq '_work' -or $_.Name -eq '.worktrees' } |
            Sort-Object -Property Name
    )

    $eligibleDirs = @()
    foreach ($dirInfo in $candidateDirs) {
        $dirFullPath = Get-NormalizedPath -Path $dirInfo.FullName

        # Guard A: Never touch a directory containing or equal to any registered git worktree.
        $blockingWorktree = $null
        foreach ($wtPath in $worktreePaths) {
            if (Test-PathContains -ParentDir $dirFullPath -ChildPath $wtPath) {
                $blockingWorktree = $wtPath
                break
            }
        }
        if ($null -ne $blockingWorktree) {
            Write-Warning "Skipping '$($dirInfo.Name)': contains active git worktree '$blockingWorktree'. Use 'git worktree remove' or 'git worktree prune' instead."
            continue
        }

        # Guard B: Never remove a directory containing tracked or staged files.
        $trackedInDir = @(& git -C $repoRoot ls-files -- $dirInfo.Name 2>$null)
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "Failed to check git tracking status for directory '$($dirInfo.Name)'; skipping."
            $hadErrors = $true
            continue
        }
        if (@($trackedInDir | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }).Count -gt 0) {
            Write-Warning "Skipping '$($dirInfo.Name)': contains tracked/staged files in git."
            continue
        }

        # Guard C: Never follow or delete directories containing NTFS junctions/symlinks (reparse points).
        $reparseHit = $null
        try {
            $reparseHit = Find-ReparsePoint -RootPath $dirFullPath
        } catch {
            Write-Warning "Failed to inspect '$($dirInfo.Name)' for reparse points: $($_.Exception.Message)"
            $hadErrors = $true
            continue
        }
        if ($null -ne $reparseHit) {
            Write-Warning "Refusing to remove '$($dirInfo.Name)': contains reparse point '$reparseHit'."
            $hadErrors = $true
            continue
        }

        $eligibleDirs += [PSCustomObject]@{
            Name = $dirInfo.Name
            Path = $dirFullPath
        }
    }

    # Exact .png extension match at repo root (avoids Win32 wildcard matching e.g. *.png.bak).
    $candidatePngs = @(
        $rootDirInfo.EnumerateFiles() |
            Where-Object { $_.Extension -ieq '.png' } |
            Sort-Object -Property Name
    )

    $eligiblePngs = @()
    foreach ($png in $candidatePngs) {
        $trackedPng = @(& git -C $repoRoot ls-files -- $png.Name 2>$null)
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "Failed to check git tracking status for '$($png.Name)'; skipping."
            $hadErrors = $true
            continue
        }
        if (@($trackedPng | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }).Count -gt 0) {
            Write-Host "  [SKIP] Tracked/staged PNG: $($png.Name)"
            continue
        }
        if (($png.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Write-Warning "Refusing to remove '$($png.Name)': file is a reparse point."
            $hadErrors = $true
            continue
        }
        $eligiblePngs += $png
    }

    $removedDirs = 0
    $removedPngs = 0

    if (@($eligibleDirs).Count -eq 0 -and @($eligiblePngs).Count -eq 0) {
        Write-Host '  None eligible for removal.'
    } else {
        foreach ($item in $eligibleDirs) {
            if ($Apply) {
                try {
                    Remove-Item -LiteralPath $item.Path -Recurse -Force
                    $removedDirs++
                    Write-Host "  [REMOVED] Directory: $($item.Name)"
                } catch {
                    Write-Warning "Failed to remove directory '$($item.Name)': $($_.Exception.Message)"
                    $hadErrors = $true
                }
            } else {
                Write-Host "  [DRY-RUN] Would remove directory: $($item.Name)"
            }
        }
        foreach ($png in $eligiblePngs) {
            if ($Apply) {
                try {
                    Remove-Item -LiteralPath $png.FullName -Force
                    $removedPngs++
                    Write-Host "  [REMOVED] File: $($png.Name)"
                } catch {
                    Write-Warning "Failed to remove file '$($png.Name)': $($_.Exception.Message)"
                    $hadErrors = $true
                }
            } else {
                Write-Host "  [DRY-RUN] Would remove file: $($png.Name)"
            }
        }
    }
    Write-Host ''

    # 4. Optional Docker build cache cleanup.
    Write-Host '[4/4] Docker build cache'
    $dockerStatus = 'skipped (pass -Docker to include)'
    if ($Docker) {
        $dockerCmd = Get-Command docker -ErrorAction SilentlyContinue
        if ($null -eq $dockerCmd) {
            Write-Warning 'docker CLI not found in PATH.'
            $dockerStatus = 'failed (docker CLI not found)'
            $hadErrors = $true
        } else {
            Write-Host '  Current Docker disk usage:'
            & docker system df
            if ($LASTEXITCODE -ne 0) {
                Write-Warning "docker system df failed with exit code $LASTEXITCODE (is the Docker daemon running?)."
                $dockerStatus = "failed (docker system df exit code $LASTEXITCODE)"
                $hadErrors = $true
            } elseif ($Apply) {
                Write-Host '  Running: docker builder prune -f'
                & docker builder prune -f
                if ($LASTEXITCODE -eq 0) {
                    $dockerStatus = 'pruned (docker builder prune -f)'
                } else {
                    Write-Warning "docker builder prune -f exited with code $LASTEXITCODE."
                    $dockerStatus = "failed (exit code $LASTEXITCODE)"
                    $hadErrors = $true
                }
            } else {
                Write-Host '  [DRY-RUN] Would run: docker builder prune -f'
                $dockerStatus = 'dry-run (would run docker builder prune -f)'
            }
        }
    } else {
        Write-Host '  Skipped (pass -Docker to check or prune Docker build cache).'
    }
    Write-Host ''

    # Summary
    Write-Host "=== Summary ($modeLabel) ==="
    if ($Apply) {
        Write-Host "  Merged branches deleted : $deletedBranches / $(@($mergedBranches).Count)"
        Write-Host "  Scratch dirs removed    : $removedDirs / $(@($eligibleDirs).Count)"
        Write-Host "  Root PNGs removed       : $removedPngs / $(@($eligiblePngs).Count)"
        Write-Host "  Docker                  : $dockerStatus"
    } else {
        Write-Host "  Merged branches to delete : $(@($mergedBranches).Count)"
        Write-Host "  Scratch dirs to remove    : $(@($eligibleDirs).Count)"
        Write-Host "  Root PNGs to remove       : $(@($eligiblePngs).Count)"
        Write-Host "  Docker                    : $dockerStatus"
        $totalPending = @($mergedBranches).Count + @($eligibleDirs).Count + @($eligiblePngs).Count
        if ($totalPending -gt 0 -or $Docker) {
            Write-Host ''
            Write-Host 'Dry-run complete. Re-run with -Apply to apply these changes.'
        } else {
            Write-Host ''
            Write-Host 'Dry-run complete. Checkout is already clean.'
        }
    }

    if ($hadErrors) {
        Write-Warning 'Completed with one or more errors or refused items.'
    }
} finally {
    [Console]::OutputEncoding = $origOutputEncoding
}

if ($hadErrors) {
    exit 1
}
exit 0
