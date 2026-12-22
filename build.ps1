# Builds padlockgo.exe with the version stamped in.
#   .\build.ps1            -> version "dev"
#   .\build.ps1 v0.1.0     -> PadlockGo v0.1.0
param([string]$Version = "dev")
$ErrorActionPreference = "Stop"
$ldflags = "-s -w -X github.com/Aycan214/padlockgo/internal/version.Version=$Version"
go build -trimpath -ldflags $ldflags -o padlockgo.exe .
& .\padlockgo.exe --version
