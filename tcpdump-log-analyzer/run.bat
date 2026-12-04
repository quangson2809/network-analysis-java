@echo off
setlocal
cd /d "%~dp0"

if not exist build\classes mkdir build\classes
if exist build\sources.txt del build\sources.txt
for /r src %%F in (*.java) do echo %%F>>build\sources.txt

javac --release 17 -encoding UTF-8 -d build\classes @build\sources.txt
if errorlevel 1 exit /b 1

java -Dfile.encoding=UTF-8 -cp build\classes com.netsec.tcpdump.TcpdumpAnalyzerApp %*
exit /b %errorlevel%
