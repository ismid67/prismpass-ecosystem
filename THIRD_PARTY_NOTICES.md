# Third-party notices

This repository contains or uses the parts below, each under its own licence. UNKNOWN means that the
version could not be established from the material at hand.

## Files of others included in this repository

| File(s) | Component | Version | Licence | Source |
|---|---|---|---|---|
| `a-server/public/snarkjs.min.js`, `id-host/snarkjs.min.js` | snarkjs, browser bundle (`build/snarkjs.min.js` of the npm package, byte-identical, sha256 `3f61bbd9ac0a10173902eaef65b510fa4e9a2c057f759c7f18a6d0446b20fd06`) | 0.7.6 | GPL-3.0 | https://github.com/iden3/snarkjs |
| (inside the snarkjs bundle) | ffjavascript | UNKNOWN: the bundle carries no version string. snarkjs 0.7.6 declares ffjavascript 0.3.1 as an exact dependency. | GPL-3.0 | https://github.com/iden3/ffjavascript |
| (inside the snarkjs bundle) | other bundled libraries of snarkjs (for example wasmcurves, circom_runtime) | UNKNOWN | see each project | https://github.com/iden3 |
| `a-server/public/simplewebauthn.min.js` | @simplewebauthn/browser | 13.1.0 (from the file header; not compared with the npm package) | MIT | https://github.com/MasterKale/SimpleWebAuthn |

## Code derived from others

| File(s) | Derived from | Version | Licence | Source |
|---|---|---|---|---|
| `a-server/webauthn-crypto.js`, `a-server/public/webauthn-crypto.js`, `b-server/bron-a/webauthn-crypto.js`, `id-host/webauthn-crypto.js` | circomlibjs: Poseidon (t = 3) algorithm and constants | UNKNOWN (not stated in the file) | GPL-3.0 | https://github.com/iden3/circomlibjs |
| `id-host/prismid-poseidon3.js` | circomlibjs: `poseidon_opt.js` (t = 4) and constants from `poseidon_constants_opt.js` | 0.1.7 (stated in the file) | GPL-3.0 | https://github.com/iden3/circomlibjs |

## Used, not included

| Component | Version | Licence | Source | Used for |
|---|---|---|---|---|
| circomlib | 2.0.5 (`circuits/package-lock.json`) | GPL-3.0 | https://github.com/iden3/circomlib | included by the circuits in `circuits/` |
| circom | 2.2.3 | GPL-3.0 | https://github.com/iden3/circom | compiling the circuits |
| Phase-1 Powers of Tau file used for the `.zkey` files | UNKNOWN (origin not recorded in the material at hand) | UNKNOWN | UNKNOWN | trusted setup |

## npm packages in the lockfiles

Generated from the three `package-lock.json` files. Licence from the lockfile; `*` means the lockfile has no
licence field and the licence was read from a local copy of the same package and version. `†` means the lockfile
has no download address and the address shown is the npm page of that version.

### a-server/package-lock.json (151 packages)

| Package | Version | Licence | Source |
|---|---|---|---|
| @cloudflare/blindrsa-ts | 0.4.3 | Apache-2.0 | https://registry.npmjs.org/@cloudflare/blindrsa-ts/-/blindrsa-ts-0.4.3.tgz |
| @cloudflare/privacypass-ts | 0.8.1 | Apache-2.0 | https://registry.npmjs.org/@cloudflare/privacypass-ts/-/privacypass-ts-0.8.1.tgz |
| @cloudflare/voprf-ts | 1.0.0 | BSD-3-Clause | https://registry.npmjs.org/@cloudflare/voprf-ts/-/voprf-ts-1.0.0.tgz |
| @hexagon/base64 | 1.1.28 | MIT * | https://registry.npmjs.org/@hexagon/base64/-/base64-1.1.28.tgz |
| @iden3/bigarray | 0.0.2 | GPL-3.0 * | https://registry.npmjs.org/@iden3/bigarray/-/bigarray-0.0.2.tgz |
| @iden3/binfileutils | 0.0.12 | GPL-3.0 * | https://registry.npmjs.org/@iden3/binfileutils/-/binfileutils-0.0.12.tgz |
| @levischuck/tiny-cbor | 0.2.11 | MIT * | https://registry.npmjs.org/@levischuck/tiny-cbor/-/tiny-cbor-0.2.11.tgz |
| @noble/curves | 1.5.0 | MIT | https://registry.npmjs.org/@noble/curves/-/curves-1.5.0.tgz |
| @noble/hashes | 1.4.0 | MIT | https://registry.npmjs.org/@noble/hashes/-/hashes-1.4.0.tgz |
| @noble/hashes | 1.8.0 | MIT * | https://registry.npmjs.org/@noble/hashes/-/hashes-1.8.0.tgz |
| @peculiar/asn1-android | 2.6.0 | MIT * | https://registry.npmjs.org/@peculiar/asn1-android/-/asn1-android-2.6.0.tgz |
| @peculiar/asn1-cms | 2.6.1 | MIT * | https://registry.npmjs.org/@peculiar/asn1-cms/-/asn1-cms-2.6.1.tgz |
| @peculiar/asn1-csr | 2.6.1 | MIT * | https://registry.npmjs.org/@peculiar/asn1-csr/-/asn1-csr-2.6.1.tgz |
| @peculiar/asn1-ecc | 2.6.1 | MIT * | https://registry.npmjs.org/@peculiar/asn1-ecc/-/asn1-ecc-2.6.1.tgz |
| @peculiar/asn1-pfx | 2.6.1 | MIT * | https://registry.npmjs.org/@peculiar/asn1-pfx/-/asn1-pfx-2.6.1.tgz |
| @peculiar/asn1-pkcs8 | 2.6.1 | MIT * | https://registry.npmjs.org/@peculiar/asn1-pkcs8/-/asn1-pkcs8-2.6.1.tgz |
| @peculiar/asn1-pkcs9 | 2.6.1 | MIT * | https://registry.npmjs.org/@peculiar/asn1-pkcs9/-/asn1-pkcs9-2.6.1.tgz |
| @peculiar/asn1-rsa | 2.6.1 | MIT * | https://registry.npmjs.org/@peculiar/asn1-rsa/-/asn1-rsa-2.6.1.tgz |
| @peculiar/asn1-schema | 2.6.0 | MIT * | https://registry.npmjs.org/@peculiar/asn1-schema/-/asn1-schema-2.6.0.tgz |
| @peculiar/asn1-x509 | 2.6.1 | MIT * | https://registry.npmjs.org/@peculiar/asn1-x509/-/asn1-x509-2.6.1.tgz |
| @peculiar/asn1-x509-attr | 2.6.1 | MIT * | https://registry.npmjs.org/@peculiar/asn1-x509-attr/-/asn1-x509-attr-2.6.1.tgz |
| @peculiar/x509 | 1.14.3 | MIT * | https://registry.npmjs.org/@peculiar/x509/-/x509-1.14.3.tgz |
| @simplewebauthn/server | 13.3.0 | MIT * | https://www.npmjs.com/package/@simplewebauthn/server/v/13.3.0 † |
| @types/node | 26.6.0 | MIT | https://registry.npmjs.org/@types/node/-/node-26.6.0.tgz |
| accepts | 1.3.8 | MIT * | https://registry.npmjs.org/accepts/-/accepts-1.3.8.tgz |
| array-flatten | 1.1.1 | MIT * | https://registry.npmjs.org/array-flatten/-/array-flatten-1.1.1.tgz |
| asn1-parser | 1.1.8 | MPL-2.0 | https://registry.npmjs.org/asn1-parser/-/asn1-parser-1.1.8.tgz |
| asn1js | 3.0.10 | BSD-3-Clause * | https://registry.npmjs.org/asn1js/-/asn1js-3.0.10.tgz |
| asn1js | 3.0.5 | BSD-3-Clause | https://registry.npmjs.org/asn1js/-/asn1js-3.0.5.tgz |
| async | 3.2.6 | MIT * | https://registry.npmjs.org/async/-/async-3.2.6.tgz |
| aws-ssl-profiles | 1.1.2 | MIT * | https://registry.npmjs.org/aws-ssl-profiles/-/aws-ssl-profiles-1.1.2.tgz |
| balanced-match | 1.0.2 | MIT * | https://registry.npmjs.org/balanced-match/-/balanced-match-1.0.2.tgz |
| bfj | 7.1.0 | MIT * | https://registry.npmjs.org/bfj/-/bfj-7.1.0.tgz |
| bluebird | 3.7.2 | MIT * | https://registry.npmjs.org/bluebird/-/bluebird-3.7.2.tgz |
| body-parser | 1.20.5 | MIT * | https://registry.npmjs.org/body-parser/-/body-parser-1.20.5.tgz |
| brace-expansion | 2.1.0 | MIT * | https://registry.npmjs.org/brace-expansion/-/brace-expansion-2.1.0.tgz |
| bytes | 3.1.2 | MIT * | https://registry.npmjs.org/bytes/-/bytes-3.1.2.tgz |
| call-bind-apply-helpers | 1.0.2 | MIT * | https://registry.npmjs.org/call-bind-apply-helpers/-/call-bind-apply-helpers-1.0.2.tgz |
| call-bound | 1.0.4 | MIT * | https://registry.npmjs.org/call-bound/-/call-bound-1.0.4.tgz |
| check-types | 11.2.3 | MIT * | https://registry.npmjs.org/check-types/-/check-types-11.2.3.tgz |
| circom_runtime | 0.1.28 | Apache-2.0 * | https://registry.npmjs.org/circom_runtime/-/circom_runtime-0.1.28.tgz |
| content-disposition | 0.5.4 | MIT * | https://registry.npmjs.org/content-disposition/-/content-disposition-0.5.4.tgz |
| content-type | 1.0.5 | MIT * | https://registry.npmjs.org/content-type/-/content-type-1.0.5.tgz |
| cookie | 0.7.2 | MIT * | https://registry.npmjs.org/cookie/-/cookie-0.7.2.tgz |
| cookie-signature | 1.0.7 | MIT * | https://registry.npmjs.org/cookie-signature/-/cookie-signature-1.0.7.tgz |
| debug | 2.6.9 | MIT * | https://registry.npmjs.org/debug/-/debug-2.6.9.tgz |
| denque | 2.1.0 | Apache-2.0 * | https://registry.npmjs.org/denque/-/denque-2.1.0.tgz |
| depd | 2.0.0 | MIT * | https://registry.npmjs.org/depd/-/depd-2.0.0.tgz |
| destroy | 1.2.0 | MIT * | https://registry.npmjs.org/destroy/-/destroy-1.2.0.tgz |
| dotenv | 16.6.1 | BSD-2-Clause | https://registry.npmjs.org/dotenv/-/dotenv-16.6.1.tgz |
| dunder-proto | 1.0.1 | MIT * | https://registry.npmjs.org/dunder-proto/-/dunder-proto-1.0.1.tgz |
| ee-first | 1.1.1 | MIT * | https://registry.npmjs.org/ee-first/-/ee-first-1.1.1.tgz |
| ejs | 3.1.10 | Apache-2.0 * | https://registry.npmjs.org/ejs/-/ejs-3.1.10.tgz |
| encodeurl | 2.0.0 | MIT * | https://registry.npmjs.org/encodeurl/-/encodeurl-2.0.0.tgz |
| es-define-property | 1.0.1 | MIT * | https://registry.npmjs.org/es-define-property/-/es-define-property-1.0.1.tgz |
| es-errors | 1.3.0 | MIT * | https://registry.npmjs.org/es-errors/-/es-errors-1.3.0.tgz |
| es-object-atoms | 1.1.1 | MIT * | https://registry.npmjs.org/es-object-atoms/-/es-object-atoms-1.1.1.tgz |
| escape-html | 1.0.3 | MIT * | https://registry.npmjs.org/escape-html/-/escape-html-1.0.3.tgz |
| escodegen | 2.1.0 | BSD-2-Clause * | https://registry.npmjs.org/escodegen/-/escodegen-2.1.0.tgz |
| esprima | 4.0.1 | BSD-2-Clause * | https://registry.npmjs.org/esprima/-/esprima-4.0.1.tgz |
| esprima | 1.2.5 | BSD * | https://registry.npmjs.org/esprima/-/esprima-1.2.5.tgz |
| estraverse | 5.3.0 | BSD-2-Clause * | https://registry.npmjs.org/estraverse/-/estraverse-5.3.0.tgz |
| esutils | 2.0.3 | BSD-2-Clause * | https://registry.npmjs.org/esutils/-/esutils-2.0.3.tgz |
| etag | 1.8.1 | MIT * | https://registry.npmjs.org/etag/-/etag-1.8.1.tgz |
| express | 4.22.1 | MIT * | https://www.npmjs.com/package/express/v/4.22.1 † |
| fastfile | 0.0.20 | GPL-3.0 * | https://registry.npmjs.org/fastfile/-/fastfile-0.0.20.tgz |
| ffjavascript | 0.3.1 | GPL-3.0 * | https://registry.npmjs.org/ffjavascript/-/ffjavascript-0.3.1.tgz |
| ffjavascript | 0.3.0 | GPL-3.0 * | https://registry.npmjs.org/ffjavascript/-/ffjavascript-0.3.0.tgz |
| filelist | 1.0.6 | Apache-2.0 * | https://registry.npmjs.org/filelist/-/filelist-1.0.6.tgz |
| finalhandler | 1.3.2 | MIT * | https://registry.npmjs.org/finalhandler/-/finalhandler-1.3.2.tgz |
| forwarded | 0.2.0 | MIT * | https://registry.npmjs.org/forwarded/-/forwarded-0.2.0.tgz |
| fresh | 0.5.2 | MIT * | https://registry.npmjs.org/fresh/-/fresh-0.5.2.tgz |
| function-bind | 1.1.2 | MIT * | https://registry.npmjs.org/function-bind/-/function-bind-1.1.2.tgz |
| generate-function | 2.3.1 | MIT * | https://registry.npmjs.org/generate-function/-/generate-function-2.3.1.tgz |
| get-intrinsic | 1.3.0 | MIT * | https://registry.npmjs.org/get-intrinsic/-/get-intrinsic-1.3.0.tgz |
| get-proto | 1.0.1 | MIT * | https://registry.npmjs.org/get-proto/-/get-proto-1.0.1.tgz |
| gopd | 1.2.0 | MIT * | https://registry.npmjs.org/gopd/-/gopd-1.2.0.tgz |
| has-symbols | 1.1.0 | MIT * | https://registry.npmjs.org/has-symbols/-/has-symbols-1.1.0.tgz |
| hasown | 2.0.3 | MIT * | https://registry.npmjs.org/hasown/-/hasown-2.0.3.tgz |
| hoopy | 0.1.4 | MIT * | https://registry.npmjs.org/hoopy/-/hoopy-0.1.4.tgz |
| http-errors | 2.0.1 | MIT * | https://registry.npmjs.org/http-errors/-/http-errors-2.0.1.tgz |
| iconv-lite | 0.4.24 | MIT * | https://registry.npmjs.org/iconv-lite/-/iconv-lite-0.4.24.tgz |
| iconv-lite | 0.7.2 | MIT * | https://registry.npmjs.org/iconv-lite/-/iconv-lite-0.7.2.tgz |
| inherits | 2.0.4 | ISC * | https://registry.npmjs.org/inherits/-/inherits-2.0.4.tgz |
| ipaddr.js | 1.9.1 | MIT * | https://registry.npmjs.org/ipaddr.js/-/ipaddr.js-1.9.1.tgz |
| is-property | 1.0.2 | MIT * | https://registry.npmjs.org/is-property/-/is-property-1.0.2.tgz |
| jake | 10.9.4 | Apache-2.0 * | https://registry.npmjs.org/jake/-/jake-10.9.4.tgz |
| jsonpath | 1.3.0 | MIT * | https://registry.npmjs.org/jsonpath/-/jsonpath-1.3.0.tgz |
| logplease | 1.2.15 | MIT * | https://registry.npmjs.org/logplease/-/logplease-1.2.15.tgz |
| long | 5.3.2 | Apache-2.0 * | https://registry.npmjs.org/long/-/long-5.3.2.tgz |
| lru.min | 1.1.4 | MIT * | https://registry.npmjs.org/lru.min/-/lru.min-1.1.4.tgz |
| math-intrinsics | 1.1.0 | MIT * | https://registry.npmjs.org/math-intrinsics/-/math-intrinsics-1.1.0.tgz |
| media-typer | 0.3.0 | MIT * | https://registry.npmjs.org/media-typer/-/media-typer-0.3.0.tgz |
| merge-descriptors | 1.0.3 | MIT * | https://registry.npmjs.org/merge-descriptors/-/merge-descriptors-1.0.3.tgz |
| methods | 1.1.2 | MIT * | https://registry.npmjs.org/methods/-/methods-1.1.2.tgz |
| mime | 1.6.0 | MIT * | https://registry.npmjs.org/mime/-/mime-1.6.0.tgz |
| mime-db | 1.52.0 | MIT * | https://registry.npmjs.org/mime-db/-/mime-db-1.52.0.tgz |
| mime-types | 2.1.35 | MIT * | https://registry.npmjs.org/mime-types/-/mime-types-2.1.35.tgz |
| minimatch | 5.1.9 | ISC * | https://registry.npmjs.org/minimatch/-/minimatch-5.1.9.tgz |
| ms | 2.0.0 | MIT * | https://registry.npmjs.org/ms/-/ms-2.0.0.tgz |
| ms | 2.1.3 | MIT * | https://registry.npmjs.org/ms/-/ms-2.1.3.tgz |
| mysql2 | 3.22.2 | MIT * | https://registry.npmjs.org/mysql2/-/mysql2-3.22.2.tgz |
| named-placeholders | 1.1.6 | MIT * | https://registry.npmjs.org/named-placeholders/-/named-placeholders-1.1.6.tgz |
| negotiator | 0.6.3 | MIT * | https://registry.npmjs.org/negotiator/-/negotiator-0.6.3.tgz |
| nodemailer | 6.10.1 | MIT-0 | https://registry.npmjs.org/nodemailer/-/nodemailer-6.10.1.tgz |
| ntag424-nodejs | 1.0.0 | MIT | https://registry.npmjs.org/ntag424-nodejs/-/ntag424-nodejs-1.0.0.tgz |
| object-inspect | 1.13.4 | MIT * | https://registry.npmjs.org/object-inspect/-/object-inspect-1.13.4.tgz |
| on-finished | 2.4.1 | MIT * | https://registry.npmjs.org/on-finished/-/on-finished-2.4.1.tgz |
| parseurl | 1.3.3 | MIT * | https://registry.npmjs.org/parseurl/-/parseurl-1.3.3.tgz |
| path-to-regexp | 0.1.13 | MIT * | https://registry.npmjs.org/path-to-regexp/-/path-to-regexp-0.1.13.tgz |
| picocolors | 1.1.1 | ISC * | https://registry.npmjs.org/picocolors/-/picocolors-1.1.1.tgz |
| proxy-addr | 2.0.7 | MIT * | https://registry.npmjs.org/proxy-addr/-/proxy-addr-2.0.7.tgz |
| pvtsutils | 1.3.6 | MIT | https://registry.npmjs.org/pvtsutils/-/pvtsutils-1.3.6.tgz |
| pvutils | 1.2.0 | MIT | https://registry.npmjs.org/pvutils/-/pvutils-1.2.0.tgz |
| qs | 6.15.1 | BSD-3-Clause * | https://registry.npmjs.org/qs/-/qs-6.15.1.tgz |
| qs | 6.14.2 | BSD-3-Clause * | https://registry.npmjs.org/qs/-/qs-6.14.2.tgz |
| quicvarint | 0.1.4 | MIT | https://registry.npmjs.org/quicvarint/-/quicvarint-0.1.4.tgz |
| r1csfile | 0.0.48 | GPL-3.0 * | https://registry.npmjs.org/r1csfile/-/r1csfile-0.0.48.tgz |
| range-parser | 1.2.1 | MIT * | https://registry.npmjs.org/range-parser/-/range-parser-1.2.1.tgz |
| raw-body | 2.5.3 | MIT * | https://registry.npmjs.org/raw-body/-/raw-body-2.5.3.tgz |
| reflect-metadata | 0.2.2 | Apache-2.0 * | https://registry.npmjs.org/reflect-metadata/-/reflect-metadata-0.2.2.tgz |
| rfc4648 | 1.5.3 | MIT | https://registry.npmjs.org/rfc4648/-/rfc4648-1.5.3.tgz |
| safe-buffer | 5.2.1 | MIT * | https://registry.npmjs.org/safe-buffer/-/safe-buffer-5.2.1.tgz |
| safer-buffer | 2.1.2 | MIT * | https://registry.npmjs.org/safer-buffer/-/safer-buffer-2.1.2.tgz |
| send | 0.19.2 | MIT * | https://registry.npmjs.org/send/-/send-0.19.2.tgz |
| serve-static | 1.16.3 | MIT * | https://registry.npmjs.org/serve-static/-/serve-static-1.16.3.tgz |
| setprototypeof | 1.2.0 | ISC * | https://registry.npmjs.org/setprototypeof/-/setprototypeof-1.2.0.tgz |
| side-channel | 1.1.0 | MIT * | https://registry.npmjs.org/side-channel/-/side-channel-1.1.0.tgz |
| side-channel-list | 1.0.1 | MIT * | https://registry.npmjs.org/side-channel-list/-/side-channel-list-1.0.1.tgz |
| side-channel-map | 1.0.1 | MIT * | https://registry.npmjs.org/side-channel-map/-/side-channel-map-1.0.1.tgz |
| side-channel-weakmap | 1.0.2 | MIT * | https://registry.npmjs.org/side-channel-weakmap/-/side-channel-weakmap-1.0.2.tgz |
| sjcl | 1.0.8 | (BSD-2-Clause OR GPL-2.0-only) | https://registry.npmjs.org/sjcl/-/sjcl-1.0.8.tgz |
| snarkjs | 0.7.6 | GPL-3.0 * | https://www.npmjs.com/package/snarkjs/v/0.7.6 † |
| source-map | 0.6.1 | BSD-3-Clause * | https://registry.npmjs.org/source-map/-/source-map-0.6.1.tgz |
| sql-escaper | 1.3.3 | MIT * | https://registry.npmjs.org/sql-escaper/-/sql-escaper-1.3.3.tgz |
| static-eval | 2.1.1 | MIT * | https://registry.npmjs.org/static-eval/-/static-eval-2.1.1.tgz |
| statuses | 2.0.2 | MIT * | https://registry.npmjs.org/statuses/-/statuses-2.0.2.tgz |
| toidentifier | 1.0.1 | MIT * | https://registry.npmjs.org/toidentifier/-/toidentifier-1.0.1.tgz |
| tryer | 1.0.1 | MIT * | https://registry.npmjs.org/tryer/-/tryer-1.0.1.tgz |
| tslib | 1.14.1 | 0BSD * | https://registry.npmjs.org/tslib/-/tslib-1.14.1.tgz |
| tslib | 2.8.1 | 0BSD | https://registry.npmjs.org/tslib/-/tslib-2.8.1.tgz |
| tsyringe | 4.10.0 | MIT * | https://registry.npmjs.org/tsyringe/-/tsyringe-4.10.0.tgz |
| type-is | 1.6.18 | MIT * | https://registry.npmjs.org/type-is/-/type-is-1.6.18.tgz |
| underscore | 1.13.6 | MIT * | https://registry.npmjs.org/underscore/-/underscore-1.13.6.tgz |
| undici-types | 8.9.0 | MIT | https://registry.npmjs.org/undici-types/-/undici-types-8.9.0.tgz |
| unpipe | 1.0.0 | MIT * | https://registry.npmjs.org/unpipe/-/unpipe-1.0.0.tgz |
| utils-merge | 1.0.1 | MIT * | https://registry.npmjs.org/utils-merge/-/utils-merge-1.0.1.tgz |
| vary | 1.1.2 | MIT * | https://registry.npmjs.org/vary/-/vary-1.1.2.tgz |
| wasmbuilder | 0.0.16 | GPL-3.0 * | https://registry.npmjs.org/wasmbuilder/-/wasmbuilder-0.0.16.tgz |
| wasmcurves | 0.2.2 | GPL-3.0 * | https://registry.npmjs.org/wasmcurves/-/wasmcurves-0.2.2.tgz |
| web-worker | 1.2.0 | Apache-2.0 * | https://registry.npmjs.org/web-worker/-/web-worker-1.2.0.tgz |

### b-server/package-lock.json (72 packages)

| Package | Version | Licence | Source |
|---|---|---|---|
| @hexagon/base64 | 1.1.28 | MIT | https://registry.npmjs.org/@hexagon/base64/-/base64-1.1.28.tgz |
| @iden3/bigarray | 0.0.2 | GPL-3.0 | https://registry.npmjs.org/@iden3/bigarray/-/bigarray-0.0.2.tgz |
| @iden3/binfileutils | 0.0.12 | GPL-3.0 | https://registry.npmjs.org/@iden3/binfileutils/-/binfileutils-0.0.12.tgz |
| @levischuck/tiny-cbor | 0.2.11 | MIT | https://registry.npmjs.org/@levischuck/tiny-cbor/-/tiny-cbor-0.2.11.tgz |
| @noble/hashes | 1.8.0 | MIT | https://registry.npmjs.org/@noble/hashes/-/hashes-1.8.0.tgz |
| @peculiar/asn1-android | 2.11.1 | MIT | https://registry.npmjs.org/@peculiar/asn1-android/-/asn1-android-2.11.1.tgz |
| @peculiar/asn1-cms | 2.11.1 | MIT | https://registry.npmjs.org/@peculiar/asn1-cms/-/asn1-cms-2.11.1.tgz |
| @peculiar/asn1-csr | 2.11.1 | MIT | https://registry.npmjs.org/@peculiar/asn1-csr/-/asn1-csr-2.11.1.tgz |
| @peculiar/asn1-ecc | 2.11.1 | MIT | https://registry.npmjs.org/@peculiar/asn1-ecc/-/asn1-ecc-2.11.1.tgz |
| @peculiar/asn1-pfx | 2.11.1 | MIT | https://registry.npmjs.org/@peculiar/asn1-pfx/-/asn1-pfx-2.11.1.tgz |
| @peculiar/asn1-pkcs8 | 2.11.1 | MIT | https://registry.npmjs.org/@peculiar/asn1-pkcs8/-/asn1-pkcs8-2.11.1.tgz |
| @peculiar/asn1-pkcs9 | 2.11.1 | MIT | https://registry.npmjs.org/@peculiar/asn1-pkcs9/-/asn1-pkcs9-2.11.1.tgz |
| @peculiar/asn1-rsa | 2.11.1 | MIT | https://registry.npmjs.org/@peculiar/asn1-rsa/-/asn1-rsa-2.11.1.tgz |
| @peculiar/asn1-schema | 2.11.1 | MIT | https://registry.npmjs.org/@peculiar/asn1-schema/-/asn1-schema-2.11.1.tgz |
| @peculiar/asn1-x509 | 2.11.1 | MIT | https://registry.npmjs.org/@peculiar/asn1-x509/-/asn1-x509-2.11.1.tgz |
| @peculiar/asn1-x509-attr | 2.11.1 | MIT | https://registry.npmjs.org/@peculiar/asn1-x509-attr/-/asn1-x509-attr-2.11.1.tgz |
| @peculiar/utils | 2.0.3 | MIT | https://registry.npmjs.org/@peculiar/utils/-/utils-2.0.3.tgz |
| @peculiar/x509 | 1.14.3 | MIT | https://registry.npmjs.org/@peculiar/x509/-/x509-1.14.3.tgz |
| @simplewebauthn/server | 13.3.0 | MIT | https://registry.npmjs.org/@simplewebauthn/server/-/server-13.3.0.tgz |
| @types/node | 26.6.6 | MIT | https://registry.npmjs.org/@types/node/-/node-26.6.6.tgz |
| asn1js | 3.1.0 | BSD-3-Clause | https://registry.npmjs.org/asn1js/-/asn1js-3.1.0.tgz |
| async | 3.2.6 | MIT | https://registry.npmjs.org/async/-/async-3.2.6.tgz |
| aws-ssl-profiles | 1.1.2 | MIT | https://registry.npmjs.org/aws-ssl-profiles/-/aws-ssl-profiles-1.1.2.tgz |
| balanced-match | 1.0.2 | MIT | https://registry.npmjs.org/balanced-match/-/balanced-match-1.0.2.tgz |
| bfj | 7.1.0 | MIT | https://registry.npmjs.org/bfj/-/bfj-7.1.0.tgz |
| bluebird | 3.7.2 | MIT | https://registry.npmjs.org/bluebird/-/bluebird-3.7.2.tgz |
| brace-expansion | 2.1.8 | MIT | https://registry.npmjs.org/brace-expansion/-/brace-expansion-2.1.8.tgz |
| check-types | 11.2.3 | MIT | https://registry.npmjs.org/check-types/-/check-types-11.2.3.tgz |
| circom_runtime | 0.1.28 | Apache-2.0 | https://registry.npmjs.org/circom_runtime/-/circom_runtime-0.1.28.tgz |
| denque | 2.1.0 | Apache-2.0 | https://registry.npmjs.org/denque/-/denque-2.1.0.tgz |
| ejs | 3.1.10 | Apache-2.0 | https://registry.npmjs.org/ejs/-/ejs-3.1.10.tgz |
| escodegen | 2.1.0 | BSD-2-Clause | https://registry.npmjs.org/escodegen/-/escodegen-2.1.0.tgz |
| esprima | 4.0.1 | BSD-2-Clause | https://registry.npmjs.org/esprima/-/esprima-4.0.1.tgz |
| esprima | 1.2.5 | BSD * | https://registry.npmjs.org/esprima/-/esprima-1.2.5.tgz |
| estraverse | 5.3.0 | BSD-2-Clause | https://registry.npmjs.org/estraverse/-/estraverse-5.3.0.tgz |
| esutils | 2.0.3 | BSD-2-Clause | https://registry.npmjs.org/esutils/-/esutils-2.0.3.tgz |
| fastfile | 0.0.20 | GPL-3.0 | https://registry.npmjs.org/fastfile/-/fastfile-0.0.20.tgz |
| ffjavascript | 0.3.1 | GPL-3.0 | https://registry.npmjs.org/ffjavascript/-/ffjavascript-0.3.1.tgz |
| ffjavascript | 0.3.0 | GPL-3.0 | https://registry.npmjs.org/ffjavascript/-/ffjavascript-0.3.0.tgz |
| filelist | 1.0.6 | Apache-2.0 | https://registry.npmjs.org/filelist/-/filelist-1.0.6.tgz |
| generate-function | 2.3.1 | MIT | https://registry.npmjs.org/generate-function/-/generate-function-2.3.1.tgz |
| hoopy | 0.1.4 | MIT | https://registry.npmjs.org/hoopy/-/hoopy-0.1.4.tgz |
| iconv-lite | 0.7.3 | MIT | https://registry.npmjs.org/iconv-lite/-/iconv-lite-0.7.3.tgz |
| is-property | 1.0.2 | MIT | https://registry.npmjs.org/is-property/-/is-property-1.0.2.tgz |
| jake | 10.9.4 | Apache-2.0 | https://registry.npmjs.org/jake/-/jake-10.9.4.tgz |
| jsonpath | 1.3.0 | MIT | https://registry.npmjs.org/jsonpath/-/jsonpath-1.3.0.tgz |
| logplease | 1.2.15 | MIT | https://registry.npmjs.org/logplease/-/logplease-1.2.15.tgz |
| long | 5.3.2 | Apache-2.0 | https://registry.npmjs.org/long/-/long-5.3.2.tgz |
| lru.min | 1.1.5 | MIT | https://registry.npmjs.org/lru.min/-/lru.min-1.1.5.tgz |
| minimatch | 5.1.9 | ISC | https://registry.npmjs.org/minimatch/-/minimatch-5.1.9.tgz |
| mysql2 | 3.22.2 | MIT | https://registry.npmjs.org/mysql2/-/mysql2-3.22.2.tgz |
| named-placeholders | 1.1.6 | MIT | https://registry.npmjs.org/named-placeholders/-/named-placeholders-1.1.6.tgz |
| picocolors | 1.1.1 | ISC | https://registry.npmjs.org/picocolors/-/picocolors-1.1.1.tgz |
| playwright-core (dev) | 1.65.1 | Apache-2.0 | https://registry.npmjs.org/playwright-core/-/playwright-core-1.65.1.tgz |
| pvtsutils | 1.3.6 | MIT | https://registry.npmjs.org/pvtsutils/-/pvtsutils-1.3.6.tgz |
| pvutils | 1.2.0 | MIT | https://registry.npmjs.org/pvutils/-/pvutils-1.2.0.tgz |
| r1csfile | 0.0.48 | GPL-3.0 | https://registry.npmjs.org/r1csfile/-/r1csfile-0.0.48.tgz |
| reflect-metadata | 0.2.2 | Apache-2.0 | https://registry.npmjs.org/reflect-metadata/-/reflect-metadata-0.2.2.tgz |
| safer-buffer | 2.1.2 | MIT | https://registry.npmjs.org/safer-buffer/-/safer-buffer-2.1.2.tgz |
| snarkjs | 0.7.6 | GPL-3.0 | https://registry.npmjs.org/snarkjs/-/snarkjs-0.7.6.tgz |
| source-map | 0.6.1 | BSD-3-Clause | https://registry.npmjs.org/source-map/-/source-map-0.6.1.tgz |
| sql-escaper | 1.8.0 | MIT | https://registry.npmjs.org/sql-escaper/-/sql-escaper-1.8.0.tgz |
| static-eval | 2.1.1 | MIT | https://registry.npmjs.org/static-eval/-/static-eval-2.1.1.tgz |
| tryer | 1.0.1 | MIT | https://registry.npmjs.org/tryer/-/tryer-1.0.1.tgz |
| tslib | 2.9.1 | 0BSD | https://registry.npmjs.org/tslib/-/tslib-2.9.1.tgz |
| tslib | 1.14.1 | 0BSD | https://registry.npmjs.org/tslib/-/tslib-1.14.1.tgz |
| tsyringe | 4.10.0 | MIT | https://registry.npmjs.org/tsyringe/-/tsyringe-4.10.0.tgz |
| underscore | 1.13.6 | MIT | https://registry.npmjs.org/underscore/-/underscore-1.13.6.tgz |
| undici-types | 8.9.0 | MIT | https://registry.npmjs.org/undici-types/-/undici-types-8.9.0.tgz |
| wasmbuilder | 0.0.16 | GPL-3.0 | https://registry.npmjs.org/wasmbuilder/-/wasmbuilder-0.0.16.tgz |
| wasmcurves | 0.2.2 | GPL-3.0 | https://registry.npmjs.org/wasmcurves/-/wasmcurves-0.2.2.tgz |
| web-worker | 1.2.0 | Apache-2.0 | https://registry.npmjs.org/web-worker/-/web-worker-1.2.0.tgz |

### circuits/package-lock.json (62 packages)

| Package | Version | Licence | Source |
|---|---|---|---|
| @ethersproject/abi | 5.8.0 | MIT | https://registry.npmjs.org/@ethersproject/abi/-/abi-5.8.0.tgz |
| @ethersproject/abstract-provider | 5.8.0 | MIT | https://registry.npmjs.org/@ethersproject/abstract-provider/-/abstract-provider-5.8.0.tgz |
| @ethersproject/abstract-signer | 5.8.0 | MIT | https://registry.npmjs.org/@ethersproject/abstract-signer/-/abstract-signer-5.8.0.tgz |
| @ethersproject/address | 5.8.0 | MIT | https://registry.npmjs.org/@ethersproject/address/-/address-5.8.0.tgz |
| @ethersproject/base64 | 5.8.0 | MIT | https://registry.npmjs.org/@ethersproject/base64/-/base64-5.8.0.tgz |
| @ethersproject/basex | 5.8.0 | MIT | https://registry.npmjs.org/@ethersproject/basex/-/basex-5.8.0.tgz |
| @ethersproject/bignumber | 5.8.0 | MIT | https://registry.npmjs.org/@ethersproject/bignumber/-/bignumber-5.8.0.tgz |
| @ethersproject/bytes | 5.8.0 | MIT | https://registry.npmjs.org/@ethersproject/bytes/-/bytes-5.8.0.tgz |
| @ethersproject/constants | 5.8.0 | MIT | https://registry.npmjs.org/@ethersproject/constants/-/constants-5.8.0.tgz |
| @ethersproject/contracts | 5.8.0 | MIT | https://registry.npmjs.org/@ethersproject/contracts/-/contracts-5.8.0.tgz |
| @ethersproject/hash | 5.8.0 | MIT | https://registry.npmjs.org/@ethersproject/hash/-/hash-5.8.0.tgz |
| @ethersproject/hdnode | 5.8.0 | MIT | https://registry.npmjs.org/@ethersproject/hdnode/-/hdnode-5.8.0.tgz |
| @ethersproject/json-wallets | 5.8.0 | MIT | https://registry.npmjs.org/@ethersproject/json-wallets/-/json-wallets-5.8.0.tgz |
| @ethersproject/keccak256 | 5.8.0 | MIT | https://registry.npmjs.org/@ethersproject/keccak256/-/keccak256-5.8.0.tgz |
| @ethersproject/logger | 5.8.0 | MIT | https://registry.npmjs.org/@ethersproject/logger/-/logger-5.8.0.tgz |
| @ethersproject/networks | 5.8.0 | MIT | https://registry.npmjs.org/@ethersproject/networks/-/networks-5.8.0.tgz |
| @ethersproject/pbkdf2 | 5.8.0 | MIT | https://registry.npmjs.org/@ethersproject/pbkdf2/-/pbkdf2-5.8.0.tgz |
| @ethersproject/properties | 5.8.0 | MIT | https://registry.npmjs.org/@ethersproject/properties/-/properties-5.8.0.tgz |
| @ethersproject/providers | 5.8.0 | MIT | https://registry.npmjs.org/@ethersproject/providers/-/providers-5.8.0.tgz |
| @ethersproject/random | 5.8.0 | MIT | https://registry.npmjs.org/@ethersproject/random/-/random-5.8.0.tgz |
| @ethersproject/rlp | 5.8.0 | MIT | https://registry.npmjs.org/@ethersproject/rlp/-/rlp-5.8.0.tgz |
| @ethersproject/sha2 | 5.8.0 | MIT | https://registry.npmjs.org/@ethersproject/sha2/-/sha2-5.8.0.tgz |
| @ethersproject/signing-key | 5.8.0 | MIT | https://registry.npmjs.org/@ethersproject/signing-key/-/signing-key-5.8.0.tgz |
| @ethersproject/solidity | 5.8.0 | MIT | https://registry.npmjs.org/@ethersproject/solidity/-/solidity-5.8.0.tgz |
| @ethersproject/strings | 5.8.0 | MIT | https://registry.npmjs.org/@ethersproject/strings/-/strings-5.8.0.tgz |
| @ethersproject/transactions | 5.8.0 | MIT | https://registry.npmjs.org/@ethersproject/transactions/-/transactions-5.8.0.tgz |
| @ethersproject/units | 5.8.0 | MIT | https://registry.npmjs.org/@ethersproject/units/-/units-5.8.0.tgz |
| @ethersproject/wallet | 5.8.0 | MIT | https://registry.npmjs.org/@ethersproject/wallet/-/wallet-5.8.0.tgz |
| @ethersproject/web | 5.8.0 | MIT | https://registry.npmjs.org/@ethersproject/web/-/web-5.8.0.tgz |
| @ethersproject/wordlists | 5.8.0 | MIT | https://registry.npmjs.org/@ethersproject/wordlists/-/wordlists-5.8.0.tgz |
| aes-js | 3.0.0 | MIT | https://registry.npmjs.org/aes-js/-/aes-js-3.0.0.tgz |
| b4a | 1.8.1 | Apache-2.0 | https://registry.npmjs.org/b4a/-/b4a-1.8.1.tgz |
| bech32 | 1.1.4 | MIT | https://registry.npmjs.org/bech32/-/bech32-1.1.4.tgz |
| blake-hash | 2.0.0 | MIT | https://registry.npmjs.org/blake-hash/-/blake-hash-2.0.0.tgz |
| blake2b | 2.1.4 | ISC | https://registry.npmjs.org/blake2b/-/blake2b-2.1.4.tgz |
| blake2b-wasm | 2.4.0 | MIT | https://registry.npmjs.org/blake2b-wasm/-/blake2b-wasm-2.4.0.tgz |
| bn.js | 5.2.3 | MIT | https://registry.npmjs.org/bn.js/-/bn.js-5.2.3.tgz |
| bn.js | 4.12.3 | MIT | https://registry.npmjs.org/bn.js/-/bn.js-4.12.3.tgz |
| brorand | 1.1.0 | MIT | https://registry.npmjs.org/brorand/-/brorand-1.1.0.tgz |
| circomlib | 2.0.5 | GPL-3.0 | https://registry.npmjs.org/circomlib/-/circomlib-2.0.5.tgz |
| circomlibjs | 0.1.7 | GPL-3.0 | https://registry.npmjs.org/circomlibjs/-/circomlibjs-0.1.7.tgz |
| elliptic | 6.6.1 | MIT | https://registry.npmjs.org/elliptic/-/elliptic-6.6.1.tgz |
| ethers | 5.8.0 | MIT | https://registry.npmjs.org/ethers/-/ethers-5.8.0.tgz |
| ffjavascript | 0.2.63 | GPL-3.0 | https://registry.npmjs.org/ffjavascript/-/ffjavascript-0.2.63.tgz |
| hash.js | 1.1.7 | MIT | https://registry.npmjs.org/hash.js/-/hash.js-1.1.7.tgz |
| hmac-drbg | 1.0.1 | MIT | https://registry.npmjs.org/hmac-drbg/-/hmac-drbg-1.0.1.tgz |
| inherits | 2.0.4 | ISC | https://registry.npmjs.org/inherits/-/inherits-2.0.4.tgz |
| js-sha3 | 0.8.0 | MIT | https://registry.npmjs.org/js-sha3/-/js-sha3-0.8.0.tgz |
| minimalistic-assert | 1.0.1 | ISC | https://registry.npmjs.org/minimalistic-assert/-/minimalistic-assert-1.0.1.tgz |
| minimalistic-crypto-utils | 1.0.1 | MIT | https://registry.npmjs.org/minimalistic-crypto-utils/-/minimalistic-crypto-utils-1.0.1.tgz |
| nanoassert | 2.0.0 | ISC | https://registry.npmjs.org/nanoassert/-/nanoassert-2.0.0.tgz |
| node-addon-api | 3.2.1 | MIT | https://registry.npmjs.org/node-addon-api/-/node-addon-api-3.2.1.tgz |
| node-gyp-build | 4.8.4 | MIT | https://registry.npmjs.org/node-gyp-build/-/node-gyp-build-4.8.4.tgz |
| readable-stream | 3.6.2 | MIT | https://registry.npmjs.org/readable-stream/-/readable-stream-3.6.2.tgz |
| safe-buffer | 5.2.1 | MIT | https://registry.npmjs.org/safe-buffer/-/safe-buffer-5.2.1.tgz |
| scrypt-js | 3.0.1 | MIT | https://registry.npmjs.org/scrypt-js/-/scrypt-js-3.0.1.tgz |
| string_decoder | 1.3.0 | MIT | https://registry.npmjs.org/string_decoder/-/string_decoder-1.3.0.tgz |
| util-deprecate | 1.0.2 | MIT | https://registry.npmjs.org/util-deprecate/-/util-deprecate-1.0.2.tgz |
| wasmbuilder | 0.0.16 | GPL-3.0 | https://registry.npmjs.org/wasmbuilder/-/wasmbuilder-0.0.16.tgz |
| wasmcurves | 0.2.2 | GPL-3.0 | https://registry.npmjs.org/wasmcurves/-/wasmcurves-0.2.2.tgz |
| web-worker | 1.2.0 | Apache-2.0 | https://registry.npmjs.org/web-worker/-/web-worker-1.2.0.tgz |
| ws | 8.18.0 | MIT | https://registry.npmjs.org/ws/-/ws-8.18.0.tgz |
