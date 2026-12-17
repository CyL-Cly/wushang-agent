@echo off
setlocal
cd /d "%~dp0"
if not defined VCPKG_ROOT for /f "delims=" %%i in ('where vcpkg.exe') do set "VCPKG_ROOT=%%~dpi"
if not defined VCPKG_ROOT exit /b 1
set "ROOT=%VCPKG_ROOT%"
if not defined VSCMD_VER (
 for /f "usebackq tokens=*" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do call "%%i\VC\Auxiliary\Build\vcvars64.bat"
)
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release "-DCMAKE_TOOLCHAIN_FILE=%ROOT%/scripts/buildsystems/vcpkg.cmake" -DVCPKG_TARGET_TRIPLET=x64-windows-static -DVCPKG_HOST_TRIPLET=x64-windows-static "-DVCPKG_INSTALLED_DIR=%CD%/vcpkg_installed" || exit /b 1
cmake --build build -j 6 || exit /b 1
ctest --test-dir build --output-on-failure || exit /b 1
cmake --install build --prefix dist/windows-amd64 || exit /b 1
pushd dist\windows-amd64
powershell -NoProfile -Command "Get-FileHash wushang-agent.exe | ForEach-Object { $_.Hash + '  wushang-agent.exe' } | Set-Content -Encoding ascii SHA256SUMS" || exit /b 1
tar.exe -a -cf ..\wushang-agent-windows-amd64.zip wushang-agent.exe README.md NOTICE LICENSE config.example.toml install.ps1 update.ps1 SHA256SUMS || exit /b 1
popd
