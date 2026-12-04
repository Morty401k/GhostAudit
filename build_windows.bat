@echo off
setlocal
cd /d "%~dp0"

REM GhostAudit Rust - Windows build
REM Toolchain: stable-x86_64-pc-windows-gnu (does not require the MSVC linker).
REM If cargo is not on PATH, use %USERPROFILE%\.cargo\bin.

set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"

REM With the GNU toolchain, Rust's bundled linker is in
REM <sysroot>\lib\rustlib\x86_64-pc-windows-gnu\bin\self-contained.
for /f "delims=" %%i in ('rustc --print sysroot 2^>nul') do set "SYSROOT=%%i"
if defined SYSROOT (
    set "PATH=%SYSROOT%\lib\rustlib\x86_64-pc-windows-gnu\bin\self-contained;%PATH%"
)

where cargo >nul 2>nul
if errorlevel 1 (
    echo [ERROR] cargo not found. Install Rust from https://rustup.rs
    pause
    exit /b 1
)

REM ------------------------------------------------------------------
REM dlltool: some dependencies (windows-link / raw-dylib) require a working
REM GNU dlltool and a compatible as.exe in the same environment.
REM Rust's bundled dlltool may not be able to launch as.exe, so a complete
REM MinGW-w64 installation (winlibs / MSYS2) with msvcrt is preferred.
REM LLVM-MinGW's llvm-dlltool is used as a fallback, but may produce import
REM libraries that are incompatible with Rust's GNU linker.
REM Set GHOSTAUDIT_DLLTOOL to specify a custom path.
REM ------------------------------------------------------------------
set "DLLTOOL="
if defined GHOSTAUDIT_DLLTOOL (
    set "DLLTOOL=%GHOSTAUDIT_DLLTOOL%"
) else for /f "usebackq delims=" %%i in (`powershell -NoProfile -Command "$roots = @('C:\msys64','C:\mingw64','C:\tools','C:\Users\ciaoc\AppData\Local\Temp\opencode\winlibs'); foreach ($r in $roots) { $p = Get-ChildItem -Path $r -Recurse -Filter dlltool.exe -ErrorAction SilentlyContinue | Where-Object { $_.FullName -match 'mingw64[\\/]bin[\\/]dlltool.exe' } | Select-Object -First 1; if ($p) { $p.FullName; break } }"`) do set "DLLTOOL=%%i"
if not defined DLLTOOL (
    for /f "usebackq delims=" %%i in (`powershell -NoProfile -Command "$p = Get-ChildItem -Path $env:LOCALAPPDATA\Microsoft\WinGet\Packages -Recurse -Filter dlltool.exe -ErrorAction SilentlyContinue | Where-Object { $_.FullName -match 'LLVM-MinGW' } | Select-Object -First 1; if ($p) { $p.FullName }"`) do set "DLLTOOL=%%i"
)
if defined DLLTOOL (
    set "RUSTFLAGS=-C dlltool=%DLLTOOL%"
    echo [i] Using dlltool: %DLLTOOL%
) else (
    echo [!] dlltool not found; using the one bundled with Rust.
    echo     If the build fails with "dlltool could not create import library",
    echo     install a complete MinGW-w64 distribution (for example, winlibs) or
    echo     LLVM-MinGW: winget install MartinStorsjo.LLVM-MinGW.UCRT
)

echo [*] Active toolchain:
cargo --version
rustc --version

echo.
echo [*] Building release version...
cargo build --release
if errorlevel 1 (
    echo.
    echo [ERROR] Build failed.
    echo If the linker cannot be found, run:
    echo    rustup toolchain install stable-gnu
    echo    rustup default stable-gnu
    pause
    exit /b 1
)

copy /Y "target\release\ghostaudit_rust.exe" "GhostAudit Rust.exe" >nul
if errorlevel 1 (
    echo [ERROR] Could not copy the executable.
    pause
    exit /b 1
)

echo.
echo [OK] Executable created: "GhostAudit Rust.exe"
echo [i] config.json, oui.txt.gz, logs\ and reports\ are stored beside the executable.
pause
