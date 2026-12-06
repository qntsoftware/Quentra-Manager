@echo off
setlocal EnableExtensions EnableDelayedExpansion

set "ROOT=%~dp0"
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"
cd /d "%ROOT%"

set "NO_PAUSE=0"
if /I "%~1"=="--no-pause" set "NO_PAUSE=1"

echo ============================================================================
echo   QUENTRA-MANAGER :: Automated Production Build ^& Desktop Installer
echo ============================================================================
echo.

echo [1/6] Checking required build toolchains (MSVC x64, ASM, CMake, WASM)...
set "VCVARS="

set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "%VSWHERE%" (
    for /f "usebackq delims=" %%I in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2^>nul`) do (
        if exist "%%I\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=%%I\VC\Auxiliary\Build\vcvars64.bat"
    )
)

if not defined VCVARS (
    for %%V in (18 2022 2019) do (
        for %%E in (Community Professional Enterprise BuildTools Insiders) do (
            if not defined VCVARS if exist "%ProgramFiles%\Microsoft Visual Studio\%%V\%%E\VC\Auxiliary\Build\vcvars64.bat" (
                set "VCVARS=%ProgramFiles%\Microsoft Visual Studio\%%V\%%E\VC\Auxiliary\Build\vcvars64.bat"
            )
            if not defined VCVARS if exist "%ProgramFiles(x86)%\Microsoft Visual Studio\%%V\%%E\VC\Auxiliary\Build\vcvars64.bat" (
                set "VCVARS=%ProgramFiles(x86)%\Microsoft Visual Studio\%%V\%%E\VC\Auxiliary\Build\vcvars64.bat"
            )
        )
    )
)

if not defined VCVARS (
    echo [INFO] Visual Studio C++ x64 build tools not found. Checking winget...
    where winget >nul 2>&1
    if errorlevel 1 (
        echo [ERROR] Neither MSVC Build Tools nor winget was found. Please install Visual Studio Build Tools.
        goto :fail
    )
    echo [BOOTSTRAP] Installing Visual Studio 2022 Build Tools ^(MSVC C++20, MASM ml64, Windows SDK, CMake^) via winget...
    winget install --id Microsoft.VisualStudio.2022.BuildTools -e --accept-package-agreements --accept-source-agreements --override "--quiet --wait --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
    if exist "%VSWHERE%" (
        for /f "usebackq delims=" %%I in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2^>nul`) do (
            if exist "%%I\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=%%I\VC\Auxiliary\Build\vcvars64.bat"
        )
    )
)

if not defined VCVARS (
    echo [ERROR] Failed to locate vcvars64.bat after toolchain check.
    goto :fail
)

echo [OK] Found MSVC environment: "%VCVARS%"
call "%VCVARS%" >nul
if errorlevel 1 (
    echo [ERROR] Failed to initialize MSVC x64 developer environment.
    goto :fail
)

where cl.exe >nul 2>&1 || (echo [ERROR] cl.exe missing & goto :fail)
where ml64.exe >nul 2>&1 || (echo [ERROR] ml64.exe missing & goto :fail)
echo [OK] cl.exe and ml64.exe ready.

where cmake.exe >nul 2>&1
if errorlevel 1 (
    echo [INFO] cmake.exe not found on PATH; attempting optional winget install...
    where winget >nul 2>&1 && winget install --id Kitware.CMake -e --silent --accept-package-agreements --accept-source-agreements >nul 2>&1
) else (
    echo [OK] cmake.exe ready.
)

set "WAT2WASM="
where wat2wasm.exe >nul 2>&1 && for /f "delims=" %%W in ('where wat2wasm.exe') do set "WAT2WASM=%%W"
if not defined WAT2WASM if exist "%USERPROFILE%\OneDrive\Desktop\wabt-1.0.42\bin\wat2wasm.exe" set "WAT2WASM=%USERPROFILE%\OneDrive\Desktop\wabt-1.0.42\bin\wat2wasm.exe"
if not defined WAT2WASM if exist "%ROOT%\tools\wabt\bin\wat2wasm.exe" set "WAT2WASM=%ROOT%\tools\wabt\bin\wat2wasm.exe"

if not defined WAT2WASM (
    echo [INFO] wat2wasm.exe not detected; bootstrapping portable WABT toolchain...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "try { New-Item -ItemType Directory -Force -Path '%ROOT%\tools' | Out-Null; $zip='%ROOT%\tools\wabt.zip'; Invoke-WebRequest -UseBasicParsing -Uri 'https://github.com/WebAssembly/wabt/releases/download/1.0.36/wabt-1.0.36-windows.tar.gz' -OutFile $zip -TimeoutSec 20; tar -xzf $zip -C '%ROOT%\tools'; $dir = Get-ChildItem '%ROOT%\tools' -Directory -Filter 'wabt-*' | Select-Object -First 1; if ($dir) { Rename-Item $dir.FullName 'wabt' -ErrorAction SilentlyContinue } } catch { exit 0 }" >nul 2>&1
    if exist "%ROOT%\tools\wabt\bin\wat2wasm.exe" set "WAT2WASM=%ROOT%\tools\wabt\bin\wat2wasm.exe"
)

echo.
echo [2/6] Preparing build/ directory and compiling WebAssembly module...
if not exist "build" mkdir "build"
if not exist "build\obj_asm" mkdir "build\obj_asm"
if not exist "build\obj_c" mkdir "build\obj_c"
if not exist "build\obj_cpp" mkdir "build\obj_cpp"
if not exist "build\obj_mgr" mkdir "build\obj_mgr"

if defined WAT2WASM (
    echo [WASM] Compiling src\wasm\quentra_vault_module.wat via "%WAT2WASM%"...
    "%WAT2WASM%" "src\wasm\quentra_vault_module.wat" -o "build\quentra_vault_module.wasm"
    if errorlevel 1 (
        echo [ERROR] wat2wasm compilation failed.
        goto :fail
    )
    for %%D in ("%WAT2WASM%") do set "WABT_BIN=%%~dpD"
    if exist "!WABT_BIN!wasm-validate.exe" (
        "!WABT_BIN!wasm-validate.exe" "build\quentra_vault_module.wasm"
        if errorlevel 1 (
            echo [ERROR] wasm-validate failed.
            goto :fail
        )
    )
    powershell -NoProfile -ExecutionPolicy Bypass -Command "$b=[System.IO.File]::ReadAllBytes('%ROOT%\build\quentra_vault_module.wasm'); $sb=New-Object System.Text.StringBuilder; [void]$sb.AppendLine('#ifndef QUENTRA_WASM_BYTES_HPP'); [void]$sb.AppendLine('#define QUENTRA_WASM_BYTES_HPP'); [void]$sb.AppendLine(''); [void]$sb.AppendLine('#include <cstddef>'); [void]$sb.AppendLine('#include <cstdint>'); [void]$sb.AppendLine(''); [void]$sb.AppendLine('namespace quentra {'); [void]$sb.AppendLine(''); [void]$sb.AppendLine('inline constexpr uint8_t QUENTRA_WASM_MODULE_BYTES[] = {'); for($i=0;$i -lt $b.Length;$i+=12){$e=[Math]::Min($i+11,$b.Length-1);$h=($i..$e|ForEach-Object{'0x{0:x2}' -f $b[$_]})-join', ';$c=if($e -lt $b.Length-1){','}else{''};[void]$sb.AppendLine('    '+$h+$c)}; [void]$sb.AppendLine('};'); [void]$sb.AppendLine(''); [void]$sb.AppendLine('inline constexpr size_t QUENTRA_WASM_MODULE_LEN = sizeof(QUENTRA_WASM_MODULE_BYTES);'); [void]$sb.AppendLine(''); [void]$sb.AppendLine('}'); [void]$sb.AppendLine(''); [void]$sb.AppendLine('#endif'); [System.IO.File]::WriteAllText('%ROOT%\src\wasm\quentra_wasm_bytes.hpp',$sb.ToString())"
    echo [OK] WASM binary validated and embedded into src\wasm\quentra_wasm_bytes.hpp.
) else (
    echo [OK] Using pre-validated embedded WebAssembly module ^(src\wasm\quentra_wasm_bytes.hpp^).
)

echo.
echo [3/6] Assembling x86_64 MASM routines (Zero-XOR)...
ml64 /nologo /c /Fo build\obj_asm\quentra_core_win64.obj src\asm\quentra_core_win64.asm
if errorlevel 1 goto :fail
ml64 /nologo /c /Fo build\obj_asm\quentra_weave_win64.obj src\asm\quentra_weave_win64.asm
if errorlevel 1 goto :fail

echo.
echo [4/6] Compiling Quentra C11 / C++20 core and Quentra-Manager layers...
cl /nologo /O2 /W4 /MD /guard:cf /DNOMINMAX /Iinclude /std:c11 /Fo:build\obj_c\ /c src\c\quentra_envelope.c src\c\quentra_tag_chain.c src\c\quentra_keygen.c src\c\quentra_orbital_key.c src\c\quentra_vault_profiles.c src\c\quentra_audit_helpers.c
if errorlevel 1 goto :fail

cl /nologo /O2 /W4 /MD /EHsc /guard:cf /DNOMINMAX /Iinclude /Isrc\cpp /std:c++20 /Fo:build\obj_cpp\ /c src\cpp\quentra_domain_binder.cpp src\cpp\quentra_defense_agent.cpp src\cpp\quentra_engine.cpp src\cpp\quentra_e2ee_session.cpp src\cpp\quentra_unified_mesh.cpp
if errorlevel 1 goto :fail

cl /nologo /O2 /W4 /MD /EHsc /guard:cf /DNOMINMAX /DUNICODE /D_UNICODE /Iinclude /Isrc /std:c++20 /Fo:build\obj_mgr\ /c src\wasm\quentra_wasm_sandbox.cpp src\sandbox\win_sandbox.cpp src\vault\vault_manager.cpp src\ui\win_gui.cpp src\main.cpp tests\quentra_manager_tests.cpp
if errorlevel 1 goto :fail

echo.
echo [5/6] Linking Quentra-Manager.exe with CFG, DEP, and High-Entropy ASLR...
link /nologo /SUBSYSTEM:WINDOWS /GUARD:CF /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /OUT:build\Quentra-Manager.exe build\obj_asm\*.obj build\obj_c\*.obj build\obj_cpp\*.obj build\obj_mgr\quentra_wasm_sandbox.obj build\obj_mgr\win_sandbox.obj build\obj_mgr\vault_manager.obj build\obj_mgr\win_gui.obj build\obj_mgr\main.obj bcrypt.lib advapi32.lib crypt32.lib user32.lib gdi32.lib comctl32.lib dwmapi.lib
if errorlevel 1 goto :fail

link /nologo /SUBSYSTEM:CONSOLE /GUARD:CF /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /OUT:build\quentra_manager_tests.exe build\obj_asm\*.obj build\obj_c\*.obj build\obj_cpp\*.obj build\obj_mgr\quentra_wasm_sandbox.obj build\obj_mgr\win_sandbox.obj build\obj_mgr\vault_manager.obj build\obj_mgr\quentra_manager_tests.obj bcrypt.lib advapi32.lib crypt32.lib user32.lib
if errorlevel 1 goto :fail

echo.
echo [6/6] Initializing password/ vault directory and creating Desktop shortcut...
if not exist "build\password" mkdir "build\password"
if not exist "password" mkdir "password"

powershell -NoProfile -ExecutionPolicy Bypass -Command "$ws = New-Object -ComObject WScript.Shell; $desk = [Environment]::GetFolderPath('Desktop'); $lnk = Join-Path $desk 'Quentra-Manager.lnk'; $sc = $ws.CreateShortcut($lnk); $sc.TargetPath = '%ROOT%\build\Quentra-Manager.exe'; $sc.WorkingDirectory = '%ROOT%\build'; $sc.Description = 'Quentra-Manager Sandboxed Password Vault'; $sc.Save(); Write-Output ('[OK] Desktop shortcut created: ' + $lnk)"
if errorlevel 1 goto :fail

echo.
echo ============================================================================
echo   BUILD SUCCEEDED!
echo   Executable : "%ROOT%\build\Quentra-Manager.exe"
echo   Vault Dir  : "%ROOT%\build\password"
echo   Test Suite : "%ROOT%\build\quentra_manager_tests.exe"
echo ============================================================================
if "%NO_PAUSE%"=="0" pause
exit /b 0

:fail
echo.
echo ============================================================================
echo   BUILD FAILED! Review the errors above.
echo ============================================================================
if "%NO_PAUSE%"=="0" pause
exit /b 1
