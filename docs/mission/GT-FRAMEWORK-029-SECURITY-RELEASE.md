# GT-FRAMEWORK-029 — Security v0.1.1 release

**Retomada:** Security v0.1.1 is tagged, published on GitHub and indexed by Packagist.
The tag CI passed 19/19 jobs; public integration passed on Ubuntu/Windows and PHP 8.1/8.5.
No runtime source or unit-test changes were introduced after the independently approved functional commit.
No remaining release blocker.

## Release identity

- Independently approved functional SHA: `18db30772f46005cdc966188d589096e93390fa4`.
- Annotated `v0.1.1` tag object: `4d2f0758089e9b04de18ea71940b68e67f97dcc0`.
- Tag target and release commit: `5284635615ab5ae5e0b18e37f412db998ed14d07`.
- GitHub Release: [gouveatech/security v0.1.1](https://github.com/gouveatech/security/releases/tag/v0.1.1).
- The existing `v0.1.0` tag and release were preserved.
- The release commit contains docs, publication automation and an expiry regression in the synthetic Session integration fixture; `src/` and the package unit-test tree are unchanged from the approved functional SHA.

## CI and publication

- Release-preparation CI: [51167682459](https://github.com/gouveatech/security/actions/runs/51167682459), 19/19 jobs passed, including Code Audit/git-meta and Composer consumers.
- Tag CI: [51168257665](https://github.com/gouveatech/security/actions/runs/51168257665), 19/19 jobs passed.
- Release and final public integration workflow: [51168455845](https://github.com/gouveatech/security/actions/runs/51168455845), success; GitHub Release publication and all 4 public integration jobs passed.
- Packagist indexes stable `v0.1.1`: [package page](https://packagist.org/packages/gouveatech/security). Both `source.reference` and `dist.reference` equal `5284635615ab5ae5e0b18e37f412db998ed14d07`; dist type is ZIP.

## Distribution and consumer evidence

- Public ZIP: 60,212 bytes; SHA-256 `879f7d0b4967db3c22ccc01036daed8516474a563d156c5af36005e9221aac73`; 40 files. The public checksum asset matched; no vendor, test, development script, mission report or Composer lock paths were present.
- A clean consumer installed exact stable `gouveatech/security:0.1.1` from Packagist using dist in the integrated CI matrix, with no alternate repositories, path sources, aliases or development versions. The lock confirmed equal source/dist refs and the exact release target.
- Default and classmap-authoritative autoloading, Composer strict validation, and online locked audit passed. The standalone minimal Security consumer resolved no optional PSR runtime dependencies and passed autoload, validation and audit.
- A separate isolated Composer consumer installed `v0.1.1` using `--prefer-source`. It confirmed the source checkout, source/dist references, runtime autoload, `composer validate --strict`, and `composer audit --locked`. The local Composer executable printed its outdated-version notice, but the commands passed with no advisories; the GitHub Actions matrix used Composer 2 via setup-php.

## Final public integration

The Packagist-only integration installed Session and Security `v0.1.1`, Authentication `v0.1.1`, Form Builder, Core, HTTP, MVC, Authorization and Multitenant `v0.1.0`, DataLayer and Persistence `v0.2.0`, plus Cache and Encryption `v0.1.0`. Linux/Windows × PHP 8.1/8.5 passed 4/4 jobs. The fixture exercised login/logout, session rotation, CSRF, CORS, signed URL tenant binding and expiry, authentication and authorization, tenant separation, encrypted session data, and cleanup. It also loaded the public package classes in both autoload modes and ran the distributed Form Builder quickstart. No production service or real customer data was used.

**Veredito: Security v0.1.1 APROVADO, PUBLICADO E HOMOLOGADO.**
