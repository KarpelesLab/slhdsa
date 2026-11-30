# Security Policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub:

**[Report a vulnerability](https://github.com/KarpelesLab/slhdsa/security/advisories/new)**
(or open the repository's **Security** tab and click **Report a vulnerability**).

Please do not open a public issue or pull request for a suspected
vulnerability, and do not report vulnerabilities by email.

Helpful details to include:

- the affected commit or version, and the parameter set(s);
- the relevant part of FIPS 205, if the issue is a deviation from it;
- a minimal reproduction (inputs, expected and actual results).

## What counts as a vulnerability

Examples include accepting an invalid or forged signature, leaking private
key material (including through side channels), producing signatures that
weaken the key, and panics or excessive resource use triggered by untrusted
input to `Verify` or the key parsing functions.

A deviation from FIPS 205 that only makes the library reject valid input,
or fail to interoperate with other implementations, is a correctness bug,
not a vulnerability. Please report those as a regular
[issue](https://github.com/KarpelesLab/slhdsa/issues).

## Supported versions

This library is pre-1.0. Fixes are made on `master` and included in the
next release. Only the latest release is supported.
