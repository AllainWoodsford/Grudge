@echo off
rem Builds Grudge.exe with the C# compiler that ships with Windows. No downloads, no SDK needed.
setlocal
set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
if not exist "%CSC%" set CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe
set SRC=%~dp0
set OUT=%SRC%..\build
if not exist "%OUT%" mkdir "%OUT%"
"%CSC%" /nologo /target:winexe /optimize+ /warn:3 /out:"%OUT%\Grudge.exe" /win32icon:"%SRC%..\grudge.ico" ^
  /resource:"%SRC%..\grudge.png",grudge.png /resource:"%SRC%RemoteWatch.ps1",RemoteWatch.ps1 ^
  /r:System.dll /r:System.Core.dll /r:System.Management.dll /r:System.Web.Extensions.dll /r:System.Windows.Forms.dll /r:System.Drawing.dll ^
  /r:System.ServiceProcess.dll /r:System.Xml.dll /r:System.Xml.Linq.dll /r:System.IO.Compression.dll /r:System.IO.Compression.FileSystem.dll /r:Microsoft.CSharp.dll /r:System.Security.dll ^
  "%SRC%Core.cs" "%SRC%Decoys.cs" "%SRC%Ui.cs" "%SRC%Mcp.cs" "%SRC%Program.cs"
if errorlevel 1 (echo BUILD FAILED & exit /b 1)
echo Built %OUT%\Grudge.exe
