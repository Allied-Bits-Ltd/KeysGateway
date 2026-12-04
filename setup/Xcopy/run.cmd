@echo off
rem Starts KeysGateway with the configuration in the config folder next to this file. Works from any directory;
rem the exit code of the server is passed through. Extra arguments go to the server.
"%~dp0KeysGateway.Server.exe" --contentRoot "%~dp0config" %*
exit /b %ERRORLEVEL%
