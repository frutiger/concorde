# concorde

`concorde` is an ACMEv2 client in three parts:

1. `concorde.shaman`: a fully automated tool designed to sign TLS certificates
   with minimal setup required
2. `concorde.cli`: a not-so-user-friendly commandline ACME client tool that for
   when you need to do something manual
3. `concorde.acme`: a low-level Python 3 ACME client library that is used by
   both of the above packages

## Design goals

`concorde` has a lightweight dependency footprint: its immediate dependencies
are the `cryptography` and `requests` libraries.  `concorde` also completely
defers authenticating authorization challenges to external programs.  This
allows it to run without requiring any special privileges.

`concorde` allows little flexibility in the choice of signature algorithms:
account keys are always P-384, and domain keys are either P-384 or ML-DSA-44.
It also prefers PEM format for persisting these to disk.  This is intended to
reduce the possibility of using poor algorithm choices.

## Shaman

`shaman` is designed to be a tool that is safe to run repeatedly to keep your
certificates up to date.  Run it hourly, for example from `cron`: each run
takes an order one step further, orders can expire within hours, and
landmark-relative certificates only become available some time after
issuance.

Usage:

```sh
$ shaman [<directory>]
```

If `<directory>` is not specified, `shaman`, defaults to the current directory.
All configuration is read from a file `shaman.json` in that directory.
`shaman` will update this file as necessary.

The minimal file should look something like this:

```json
{
    "server": "https://acme-v02.api.letsencrypt.org/directory",
    "certificateOptions": {
        "classic": {
            "profile": "classic",
            "keyType": "P-384"
        }
    },
    "authenticators": {
        "http-01": "prove-challenge"
    }
    "domains": {
        "example.com": {
        }
    }
}
```

Each piece in the configuration will be explained, by outlining what `shaman`
will do:

1. look for a `key` property.  If it doesn't exist:
    1. generate a new SECP384R1 account private key
    1. write that key to disk
    1. create a `key` property that refers to the location from the previous
       step
1. look for an `account_id` property.  If it doesn't exist:
    1. create a new account on the specified `server` with the account key
    1. create an `account_id` property that refers to the location of the
       account created in the previous step
1. for each entry in the `domains` block, and each slot in
   `certificateOptions`, using the slot's subdirectory and its entry within
   the domain's entry (such as `"classic": {}`):
    1. look for `<slot>/<domain>.csr.pem`.  If it exists, it is a PEM encoded
       certificate signing request whose names (common name and DNS subject
       alternative names) must be exactly this domain; it is used as-is when
       finalizing orders and no domain private key is used.  This allows
       signing certificates for keys that `shaman` never sees, such as one
       generated on a router (and of whatever algorithm it chose).  If it
       doesn't exist, look for `<slot>/<domain>.key.priv.pem`, which must be a
       domain private key of the slot's `keyType`.  If that doesn't exist:
        1. generate a new domain private key of that `keyType`
        1. write that key to `<slot>/<domain>.key.priv.pem`
    1. look for either an `order_id` or a `certificate_id` key in the slot's
       entry.  If:
        * `order_id` exists:
            1. get the corresponding order object, and check its `status`:
                * if the order object is not found or its status is `invalid`:
                    1. create a new order object with the slot's `profile`
                    1. update the `order_id` key in the slot's entry
                * if it is `pending`:
                    1. for each `pending` `authorization` in the order:
                        1. for each `challenge` in the `authorization`:
                            1. authorize the challenge using the account key
                            1. invoke the specified `authenticator` for the
                               challenge's type
                            1. validate the challenge
                        1. fail if none of the challenges can be satisfied with
                           the specified `authenticators`
                * if it is `ready`:
                    1. finalize the order with the slot's CSR (either its
                       CSR file or one generated from its key)
                * if it is `valid`:
                    1. fetch the certificate object for this order
                    1. update the `certificate_id` key in the slot's entry
                    1. remove the `order_id` key from the slot's entry
                    1. update the on-disk certificate if needed
        * `certificate_id` exists:
            1. fetch the certificate object for this order
            1. check how far through its lifetime the certificate is:
                * if it is at least `renewAtAgeFraction` of the way through:
                    1. delete the `certificate_id` property
                    1. repeat the entire step for this slot
                * otherwise:
                    1. update the on-disk certificate if needed
                    1. if the CA offers an optional landmark-relative
                       certificate, fetch it and update the on-disk landmark
                       certificate if needed
        * neither exist:
            1. create a new order object with the slot's `profile`
            1. update the `order_id` key in the slot's entry

The on-disk certificate for each domain and slot is the certificate chain in
`<slot>/<domain>.cert.pub.pem`.  If the CA provides them, the file starts
with a `CERTIFICATE PROPERTIES` block giving the chain's trust anchor IDs, for
TLS servers that negotiate trust anchors; OpenSSL-based servers such as nginx
skip it.

For Merkle Tree certificates, the CA also offers a smaller landmark-relative
certificate some time after issuance, which is kept in
`<slot>/<domain>.landmark.cert.pub.pem`.  Only clients with up-to-date
landmarks accept it, so only a TLS server that negotiates trust anchors should
load it, and only alongside `<slot>/<domain>.cert.pub.pem`.  Until it is
available, or if fetching it fails, `shaman` logs this and tries again on its
next run.

`certificateOptions` names the slots of certificates that `shaman` keeps for
every domain.  Each slot's name is also the subdirectory for its keys, CSRs and
certificates, so it must be a plain directory name, and both of its properties
are required:

* `profile` is the ACME profile that the slot's orders request.  It must be
  one that the `server` offers in its directory, which
  `concorde profiles <server>` lists.
* `keyType` is the type of the slot's domain keys, `P-384` or `ML-DSA-44`,
  which the `profile` must accept.  A slot's CSR file is used as-is, so its
  key must suit the `profile` too.

`shaman` keeps a certificate from each slot for every domain, and checks the
slots on every run, as well as that each existing key is of its slot's
`keyType`.

Changing a slot's `profile` takes effect when its certificates are next
renewed.  To change its `keyType`, add a new slot instead, and remove the old
one once your TLS server no longer uses its files.  Removing a slot stops
`shaman` renewing its certificates, but leaves its files and state alone.

The optional `renewAtAgeFraction` controls when certificates are renewed, as
the fraction of a certificate's lifetime that has passed.  It defaults to
`0.667`, and must be between `0` and `1`.

The optional `logThreshold` can control the logging level used.  It defaults to
`20`, but can be set to `10` or lower for more verbose logging.

### Authenticators

Since `shaman` defers to 'authenticators' it doesn't need any special
privileges to prove domain ownership, however it does mean that some additional
set up is required.  An authenticator is invoked with the domain name being
authorized as its only argument, so a single authenticator can serve every
domain.  Data is supplied to its standard input as follows (where `<LF>` is the
ASCII Line Feed character or the `0x0A` octet):

```
<token><LF><key_authorization><LF>
```

The authenticator is expected to perform whatever action is appropriate and
exit with status code zero.  Any other status code is regarded a failure to
authenticate.

As an example of an authenticator, the following `nginx` server block:

```
server {
    listen 80;
    server_name ~(?<vhost>.*);

    location ~\/\.well-known\/acme-challenge\/(.*) {
        alias /mnt/acme-challenge/$1;
    }
}
```

would make the following `bash` script with executable permissions a valid
authenticator:

```bash
#!/bin/bash

read token
read key_authorization

echo $key_authorization > /mnt/acme-challenge/$token
```

### Logs

`shaman` logs its actions to '/dev/log' using the 'syslog' protocol as well as
to standard out.

### Migrating from pre-0.19 to 0.19

Domains can no longer have their own `authenticators`, and only the top-level
`authenticators` are used.  An authenticator is given the domain being
authorized, so move any handling specific to a domain into the top-level
authenticator, and remove the domains' `authenticators`.

### Migrating from pre-0.21 to 0.21

`renewal`, the number of days before expiry at which certificates are renewed,
is replaced by `renewAtAgeFraction`.  Remove `renewal`, which is no longer
read, and set `renewAtAgeFraction` if its default doesn't suit you.

### Migrating from pre-0.22 to 0.22

`profile` is now required.  Add one that the `server` offers, which
`concorde profiles <server>` lists; servers that don't offer profiles can no
longer be used.

### Migrating from pre-0.26 to 0.26

The top-level `profile`, and each domain's `key`, `csr`, `order_id` and
`certificate_id`, are replaced by the slots in `certificateOptions`, which keep
their files in subdirectories.  To keep getting the same certificates, migrate
to a single slot, named `classic` here, by leaving `shaman.json` and the
account key where they are, and:

1. creating the `classic` subdirectory
1. moving each domain's key to `classic/<domain>.key.priv.pem`, its
   certificate to `classic/<domain>.cert.pub.pem`, and its CSR, if it has one,
   to `classic/<domain>.csr.pem`
1. in `shaman.json`:
    1. replacing `profile` with a `certificateOptions` entry for `classic`,
       with the same `profile` and the `keyType` of the existing keys
    1. moving each domain's `order_id` or `certificate_id` into a `classic`
       entry, such as `"example.com": {"classic": {"certificate_id": ...}}`
    1. removing each domain's `key` and `csr`
1. pointing your TLS server at the keys and certificates in `classic`

`shaman` reports an error for any domain that still has its own `key`, `csr`,
`order_id` or `certificate_id`, and leaves it alone.

## Commandline tool

The commandline tool is purposefully a stateless and tedious tool to use,
because it does not read any configuration files.  It is strongly recommended
to use `shaman` and only use the commandline tool if something manual needs to
be done.

The tool has built-in help, but an overview of its commands are listed below:

```
concorde key create [--type P-384|ML-DSA-44] <path>

concorde profiles <server>

concorde unreg <key> <server> create
concorde unreg <key> <server> status

concorde reg <key> <account id> <server> acct status
concorde reg <key> <account id> <server> acct update

concorde reg <key> <account id> <server> order create <profile> <type>|<value> [<type>|value>...]
concorde reg <key> <account id> <server> order status <order_id>
concorde reg <key> <account id> <server> order get-authz <order_id> <index>
concorde reg <key> <account id> <server> order finalize <order_id> <key> <value> [<value>...]
concorde reg <key> <account id> <server> order get-cert <order_id>

concorde reg <key> <account id> <server> challenge <challenge_id> status
concorde reg <key> <account id> <server> challenge <challenge_id> authorize
concorde reg <key> <account id> <server> challenge <challenge_id> validate
```

## Installation

Install via pip:

```bash
$ python3 -m pip install git+https://github.com/frutiger/concorde.git
```

This will install the `concorde` and `shaman` scripts into Python's binary
path.

## License

Copyright (C) 2016 Masud Rahman

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
of the Software, and to permit persons to whom the Software is furnished to do
so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

