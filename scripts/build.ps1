$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

$Vcvars = $null
foreach ($edition in @("Community","Professional","Enterprise","BuildTools","Insiders")) {
    $cand = "C:\Program Files\Microsoft Visual Studio\18\$edition\VC\Auxiliary\Build\vcvars64.bat"
    if (Test-Path $cand) { $Vcvars = $cand; break }
    $cand2 = "C:\Program Files (x86)\Microsoft Visual Studio\2022\$edition\VC\Auxiliary\Build\vcvars64.bat"
    if (Test-Path $cand2) { $Vcvars = $cand2; break }
    $cand3 = "C:\Program Files\Microsoft Visual Studio\2022\$edition\VC\Auxiliary\Build\vcvars64.bat"
    if (Test-Path $cand3) { $Vcvars = $cand3; break }
}
if (-not $Vcvars) { throw "vcvars64.bat not found" }

New-Item -ItemType Directory -Force -Path "build\obj_c","build\obj_cpp","build\obj_asm","build\obj_mgr","password" | Out-Null

$cmd = @"
call "$Vcvars" >nul
ml64 /nologo /c /Fo build\obj_asm\quentra_core_win64.obj src\asm\quentra_core_win64.asm || exit /b 1
ml64 /nologo /c /Fo build\obj_asm\quentra_weave_win64.obj src\asm\quentra_weave_win64.asm || exit /b 1
cl /nologo /O2 /W4 /MD /guard:cf /DNOMINMAX /Iinclude /std:c11 /Fo:build\obj_c\ /c src\c\quentra_envelope.c src\c\quentra_tag_chain.c src\c\quentra_keygen.c src\c\quentra_orbital_key.c src\c\quentra_vault_profiles.c src\c\quentra_audit_helpers.c || exit /b 1
cl /nologo /O2 /W4 /MD /EHsc /guard:cf /DNOMINMAX /Iinclude /Isrc\cpp /std:c++20 /Fo:build\obj_cpp\ /c src\cpp\quentra_domain_binder.cpp src\cpp\quentra_defense_agent.cpp src\cpp\quentra_engine.cpp src\cpp\quentra_e2ee_session.cpp src\cpp\quentra_unified_mesh.cpp || exit /b 1
cl /nologo /O2 /W4 /MD /EHsc /guard:cf /DNOMINMAX /DUNICODE /D_UNICODE /Iinclude /Isrc /std:c++20 /Fo:build\obj_mgr\ /c src\wasm\quentra_wasm_sandbox.cpp src\sandbox\win_sandbox.cpp src\vault\vault_manager.cpp src\ui\win_gui.cpp src\main.cpp tests\quentra_manager_tests.cpp || exit /b 1
link /nologo /SUBSYSTEM:WINDOWS /GUARD:CF /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /OUT:build\Quentra-Manager.exe build\obj_asm\*.obj build\obj_c\*.obj build\obj_cpp\*.obj build\obj_mgr\quentra_wasm_sandbox.obj build\obj_mgr\win_sandbox.obj build\obj_mgr\vault_manager.obj build\obj_mgr\win_gui.obj build\obj_mgr\main.obj bcrypt.lib advapi32.lib crypt32.lib user32.lib gdi32.lib comctl32.lib dwmapi.lib || exit /b 1
link /nologo /SUBSYSTEM:CONSOLE /GUARD:CF /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /OUT:build\quentra_manager_tests.exe build\obj_asm\*.obj build\obj_c\*.obj build\obj_cpp\*.obj build\obj_mgr\quentra_wasm_sandbox.obj build\obj_mgr\win_sandbox.obj build\obj_mgr\vault_manager.obj build\obj_mgr\quentra_manager_tests.obj bcrypt.lib advapi32.lib crypt32.lib user32.lib || exit /b 1
"@

$batPath = "$Root\build\run_build.bat"
[System.IO.File]::WriteAllText($batPath, $cmd)
cmd /c $batPath
if ($LASTEXITCODE -ne 0) { throw "MSVC build failed with exit code $LASTEXITCODE" }

Write-Output "Build succeeded: build\Quentra-Manager.exe and build\quentra_manager_tests.exe"
