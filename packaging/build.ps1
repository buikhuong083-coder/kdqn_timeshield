<#
.SYNOPSIS
    Build script for KDQN-TimeShield installer package.

.DESCRIPTION
    This script orchestrates the build process using PyInstaller and Inno Setup Compiler (ISCC).
    It builds four PyInstaller specs from the packaging directory and then compiles the Inno Setup script.

.PARAMETER Clean
    If specified, cleans the build output directory before building.

.EXAMPLE
    .\build.ps1
    .\build.ps1 -Clean
#>
[CmdletBinding()]
param(
    [switch]
    $Clean
)

# Strict error handling
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

try {
    # Resolve repository root from script location
    $scriptPath = $MyInvocation.MyCommand.Definition
    $scriptDir = Split-Path -Parent $scriptPath
    $repoRoot = Split-Path -Parent $scriptDir
    $packagingDir = Join-Path $repoRoot 'packaging'
    $buildOutputDir = Join-Path $repoRoot 'build_output'
    $distDir = Join-Path $buildOutputDir 'dist'
    $workDir = Join-Path $buildOutputDir 'work'

    Write-Host "Repository root: $repoRoot"
    Write-Host "Packaging directory: $packagingDir"
    Write-Host "Build output directory: $buildOutputDir"

    # Clean build output if requested
    if ($Clean) {
        if (Test-Path $buildOutputDir) {
            Write-Host "Cleaning build output directory: $buildOutputDir"
            Remove-Item -Path $buildOutputDir -Recurse -Force
        }
    }

    # Ensure output directories exist
    New-Item -ItemType Directory -Path $distDir -Force | Out-Null
    New-Item -ItemType Directory -Path $workDir -Force | Out-Null

    # Check for pyinstaller command
    Write-Host "Checking for pyinstaller..."
    $pyinstallerPath = Get-Command pyinstaller -ErrorAction SilentlyContinue
    if (-not $pyinstallerPath) {
        $pyinstallerPath = Get-Command pyinstaller.exe -ErrorAction SilentlyContinue
    }
    if (-not $pyinstallerPath) {
        throw "pyinstaller command not found. Please ensure PyInstaller is installed and available in PATH."
    }
    $pyinstallerCommand = $pyinstallerPath.Source
    Write-Host "Found pyinstaller at: $pyinstallerCommand"

    # Check for iscc command (Inno Setup Compiler)
    Write-Host "Checking for iscc (Inno Setup Compiler)..."
    $isccPath = Get-Command iscc -ErrorAction SilentlyContinue
    if (-not $isccPath) {
        $isccPath = Get-Command iscc.exe -ErrorAction SilentlyContinue
    }
    if (-not $isccPath) {
        throw "iscc command not found. Please ensure Inno Setup Compiler is installed and available in PATH."
    }
    $isccCommand = $isccPath.Source
    Write-Host "Found iscc at: $isccCommand"

    # Define the four PyInstaller spec files
    $specFiles = @(
        'pyinstaller_admin.spec',
        'pyinstaller_guard.spec',
        'pyinstaller_install.spec',
        'pyinstaller_uninstall.spec'
    )

    # Build each spec with PyInstaller
    foreach ($specFile in $specFiles) {
        $specPath = Join-Path $packagingDir $specFile
        if (-not (Test-Path $specPath)) {
            throw "Spec file not found: $specPath"
        }

        Write-Host "Building $specFile with PyInstaller..."
        $pyinstallerArgs = @(
            '--clean',
            "--workpath=$workDir",
            "--distpath=$distDir",
            $specPath
        )
        & $pyinstallerCommand @pyinstallerArgs
        if ($LASTEXITCODE -ne 0) {
            throw "PyInstaller failed for $specFile with exit code $LASTEXITCODE"
        }
        Write-Host "Successfully built $specFile"
    }

    # Invoke ISCC on the Inno Setup script
    $issPath = Join-Path $packagingDir 'kdqn-timeshield.iss'
    if (-not (Test-Path $issPath)) {
        throw "Inno Setup script not found: $issPath"
    }

    Write-Host "Compiling installer with ISCC..."
    $isccArgs = @(
        $issPath
    )
    & $isccCommand @isccArgs
    if ($LASTEXITCODE -ne 0) {
        throw "ISCC failed with exit code $LASTEXITCODE"
    }

    # Inno writes to ../build_output/dist relative to packaging/.
    $expectedOutput = Join-Path $distDir 'KDQN-TimeShield-Setup.exe'
    Write-Host "Build completed successfully."
    Write-Host "Expected installer output: $expectedOutput"
    
    if (Test-Path $expectedOutput) {
        Write-Host "Installer found at: $expectedOutput"
    } else {
        throw "Expected installer not found at: $expectedOutput"
    }
}
catch {
    Write-Error "Build failed: $($_.Exception.Message)"
    exit 1
}