KeysGateway (self-contained package)
====================================

This folder is the whole application: the .NET runtime is included, nothing needs to be installed, and the files are
not registered anywhere. Copy the folder where you want it, or delete it to remove the application. To upgrade, unpack
a newer package over this folder; config\ and your data directory are not touched, because the package contains
neither (only config\appsettings.example.json is replaced); data and logs are empty folders in the package.

Get started
-----------
1. Create the configuration. The package has an empty data folder (SQLite databases and backups) and an empty logs
   folder; the server does not create them. Restrict access to data to the account that runs the server, because it
   holds key material (on Linux, chmod 700 data). Pick a folder for the certificates and the token pepper, for example
   config/certs and config/secrets. For a first trial with throw-away data (the Development backend), run:

     KeysGateway.Server config init --out config/appsettings.json --backend development --data-dir ../data
         --acknowledge-single-copy --server-cert <server.pem> --server-key <server-key.pem> --client-ca <client-ca.pem>
         --pepper-file <token-pepper-file>

   "KeysGateway.Server config help" lists all options and the other backends. Create the token pepper file first with
   "KeysGateway.Server pepper create --out <file>". config\appsettings.example.json shows every setting.
   Relative paths in the configuration are resolved against the config folder, so ../data is the data folder of the
   package. Use absolute paths to keep the data outside the package folder.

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
