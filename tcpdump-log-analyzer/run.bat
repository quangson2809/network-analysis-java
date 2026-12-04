@echo off
where java >nul 2>nul
if %errorlevel%==0 (
    java -Dfile.encoding=UTF-8 src\com\netsec\tcpdump\TcpdumpAnalyzerApp.java %*
) else (
    "C:\Users\ACER\.jdks\openjdk-27\bin\java.exe" -Dfile.encoding=UTF-8 src\com\netsec\tcpdump\TcpdumpAnalyzerApp.java %*
)
