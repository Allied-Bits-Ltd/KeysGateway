KeysGateway (self-contained package)
====================================

This folder is the whole application: the .NET runtime is included, nothing needs to be installed, and the files are
not registered anywhere. Copy the folder where you want it, or delete it to remove the application. To upgrade, unpack
a newer package over this folder; config\ and your data directory are not touched, because the package contains
neither (only config\appsettings.example.json is replaced).

Get started
-----------
1. Create the configuration. For a first trial with throw-away data (the Development backend), pick folders outside
   this one for the data and the certificates, then run:

     KeysGateway.Server config init --out config/appsettings.json --backend development --data-dir <data-dir>
         --acknowledge-single-copy --server-cert <server.pem> --server-key <server-key.pem> --client-ca <client-ca.pem>
         --pepper-file <token-pepper-file>

   "KeysGateway.Server config help" lists all options and the other backends. Create the token pepper file first with
   "KeysGateway.Server pepper create --out <file>". config\appsettings.example.json shows every setting.
   Relative paths in the configuration are resolved against the config folder.

2. Check it:    run config validate with the configuration folder as the content root:
                  KeysGateway.Server config validate --contentRoot config

3. Start it:    run.cmd (Windows) or ./run.sh (Linux). Both can be started from any directory and pass the exit code of
                the server through. Stop it with Ctrl+C.

   With the Development backend, set the environment variable named in the configuration (KEYSGATEWAY_DEVELOPMENT_KEY)
   to a base64 key of exactly 32 bytes before the start. The Development backend is for trials only.

Administration commands (pepper create, token create, config, admin) are run with KeysGateway.Server (.exe on
Windows) directly, not through run.cmd or run.sh.

On Linux, make sure KeysGateway.Server and run.sh are executable (the .tar.gz keeps the permissions).

LICENSE.md and THIRD-PARTY-NOTICES.md describe the terms; build-manifest.json identifies this build.
