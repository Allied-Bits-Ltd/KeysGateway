KeysGateway (self-contained package)
====================================

This folder is the whole application: the .NET runtime is included, nothing needs to be installed, and the files are
not registered anywhere. Copy the folder where you want it, or delete it to remove the application. To upgrade, unpack
a newer package over this folder; config\ and your data directory are not touched, because the package contains
neither (only config\appsettings.example.json is replaced); data and logs are empty folders in the package.

Get started
-----------
1. Create the token pepper and the configuration. The package has an empty data folder (SQLite databases and
   backups) and an empty logs folder; the server does not create them. Restrict access to data to the account that
   runs the server, because it holds key material (on Linux, chmod 700 data). Put the certificates into config/certs
   and the token pepper into config/secrets.

   Two kinds of paths, two starting points:
   - --out (of pepper create and config init) is a path for the command: relative to the current directory.
   - The paths written into the configuration (--data-dir, --server-cert, --server-key, --client-ca, --pepper-file,
     --log-file) are written as they are, and the server resolves them against the config folder (its content root).
   So run the commands from the package folder, give --out with config/ in front, and the other paths relative to
   config/ (or absolute). For a first trial with throw-away data (the Development backend):

     KeysGateway.Server pepper create --out config/secrets/token-pepper
     KeysGateway.Server config init --out config/appsettings.json --backend development --data-dir ../data
         --acknowledge-single-copy --server-cert certs/server.pem --server-key certs/server-key.pem
         --client-ca certs/client-ca.pem --pepper-file secrets/token-pepper

   ../data is the data folder of the package; use absolute paths to keep the data outside the package folder.
   "KeysGateway.Server config help" lists all options and the other backends; config/appsettings.example.json shows
   every setting.

   The token pepper protects every token and KMIP credential. On Linux and other Unix systems, pepper create writes
   it readable by its owner only. On Windows the file inherits the permissions of its folder: restrict config\secrets
   to the account that runs the server and the administrators, for example (in cmd.exe):
     icacls config\secrets /inheritance:r /grant:r "%USERNAME%:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"

2. Check it:    run config validate with the configuration folder as the content root:
                  KeysGateway.Server config validate --contentRoot config

3. Start it:    run.cmd (Windows) or ./run.sh (Linux). Both can be started from any directory and pass the exit code of
                the server through. Stop it with Ctrl+C.

   With the Development backend, set the environment variable named in the configuration (KEYSGATEWAY_DEVELOPMENT_KEY)
   to a base64 key of exactly 32 bytes before the start. The Development backend is for trials only.

Administration commands (pepper create, token create, config, admin) are run with KeysGateway.Server (.exe on
Windows) directly, not through run.cmd or run.sh.

On Linux, make sure KeysGateway.Server and run.sh are executable (the .tar.gz keeps the permissions).

The user guide is in the docs folder; start with docs/README.md (Installation, Configuration, Operations,
Troubleshooting and more). The same guide for this version is online at
@GUIDE_URL@

The license terms depend on how you use KeysGateway:
  LICENSE.md                             PolyForm Noncommercial License (noncommercial use) and PolyForm Free
                                         Trial License (commercial evaluation for less than 32 days)
  LICENSE-Commercial-Internal-Server.md  Internal Server license, once you have purchased it
  LICENSE-Commercial-Public-Server.md    Public Server license, once you have purchased it
THIRD-PARTY-NOTICES.md lists the third-party components; build-manifest.json identifies this build.
