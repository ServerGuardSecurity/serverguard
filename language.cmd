@echo off
rem Files of the languages in translations\, see README.md:
rem     language.cmd de     adds a language (de, fr, pt_BR...)
rem     language.cmd        adds new texts of the code to all languages
setlocal
cd /d "%~dp0"
set "LUPDATE=C:\Qt\6.12.0\mingw_64\bin\lupdate.exe"
set "SOURCES=main.cpp auth common super_admin viewer"
set "OPTIONS=-no-obsolete -locations none -source-language en"
if not "%~1"=="" (
    "%LUPDATE%" %SOURCES% %OPTIONS% -target-language %1 -ts translations\serverguard_%1.ts
    goto :eof
)
for %%F in (translations\serverguard_*.ts) do "%LUPDATE%" %SOURCES% %OPTIONS% -ts %%F
