# PrismPass: you, your phone and a tag in your hand

This repository is a snapshot of work in progress (January 2027).

**A login that only opens when three things meet. A working prototype, offered to anyone who can take it further.**
I. Smid-Woelders, Zwolle, the Netherlands · contact@prismpass.nl · 2 January 2027

## One login, three things

You open a website. Your phone asks for your face or finger. You hold your tag against the phone. You are in. No password, no name, no e-mail address.

Behind those few seconds, three very different things have to meet:

- **you**, recognised by your own device (face, fingerprint or device code);
- **your device**, holding a passkey made for this website only;
- **your tag**, a small NFC object that gives a new, signed message at every tap.

When they meet, your browser makes a zero-knowledge proof: it shows that it knows your secret, without sending the secret. The server checks that proof and the tap together, and only then opens the session.

## The strength is in the combination

Each of the three has a weak spot. Another one covers it.

| | Strong at | Weak at | Covered by |
|---|---|---|---|
| **Passkey** | Works only on the real website, so a fake site cannot use it | Can travel to other devices through a cloud account | The tag, which does not sync |
| **Your face or finger** | Checked on your own device and never sent | The website cannot see who it was, and the device code also works | Passkey and tag: knowing a code is of no use without both |
| **Tag** | A physical object in your hand | Whoever holds it can tap it | Passkey and device check: a tag on its own does nothing |

The aim is that an attacker has to win two very different fights at once: one in the digital world, to get your passkey and unlock it, and one in the physical world, to get at your tag. The cases below the next table show where that does not hold yet.

## What if something goes wrong?

This is how PrismPass is designed to answer:

| Someone has... | Gets in? |
|---|---|
| the tag paired by you, found on the street | no |
| your phone, locked | no |
| your phone and its code, but not your tag | no, except in the cases below |
| a copy of your passkey from a cloud account, but not your tag | no, except in the cases below |
| a fake website that looks like the real one | no passkey to work with |
| a stolen copy of the server database | no passkey, no secret, no face to log in with |
| your phone, its code **and** your tag | **yes, probably** |

Two known gaps:

- **A link read earlier.** The tag does not have to be with you at that moment. Someone who read links from your tag earlier can use each of them once, in the order in which they were read, until you tap with the tag at PrismPass again.
- **A login at the same time.** Someone with a copy of your passkey can log in while you are doing so. Without an extra check, your tap then completes their login. Since 28 December 2026 the server refuses this if you tap in the same browser in which you have just logged in yourself. This was re-enacted with two browsers on one phone, not with a real copy on another device. It is smaller, not closed: after a login in a private window or a browser that is not your default browser, with another phone, or later than three minutes after the passkey step, the other person still gets through, and you get no warning.

The full login works. These refusals have not yet been tested by anyone independent: that is exactly the invitation. What PrismPass promises, what it does not promise, and why some points are not solved yet, is in [THREAT_MODEL.md](THREAT_MODEL.md).

## The same idea, one step further: prove your age, not your birthday

A website often only needs to know that you are old enough. It usually gets far more: a birth date or a copy of an identity document.

In the PrismPass prototype the browser proves "old enough" with a zero-knowledge proof. **The PrismID server receives a proof that is valid or not valid, not the birth year.** In this demo you enter your own age. The simulated issuer does not check it, so PrismPass does not know how old you really are. The threshold is 19 and not 18, because the demo works only with the year and not with the birthday. The circuit itself accepts any threshold and year. Both are visible in the proof, and the server accepts only threshold 19 and the current year. The answer comes from PrismID itself; a shop or other service that receives it does not exist yet. Do not use it for real age checks.

## It runs

This is not only a design. Passkey, zero-knowledge proof and NFC tap work together in a browser, without installing an app:

- full login on an iPhone (November 2026, and many times since);
- enrolment with two taps and a login on an Android phone, by a second person (10 November 2026; two more logins on 28 December 2026);
- age proof on one iPhone, in Safari (23 December 2026), and on an Android phone, in Chrome, by a second person (28 December 2026).

## Try the proofs yourself

You need Git and Node.js 22 or later. No server, no phone and no tag. All data is made up.

```
git clone https://github.com/ismid67/prismpass-ecosystem.git
cd prismpass-ecosystem
npm ci --prefix circuits
npm ci --omit=dev --prefix b-server
node scripts/proof-test.mjs
```

Run the last three commands inside the `prismpass-ecosystem` folder. If `npm ci` asks for a package-lock.json, you are in the wrong folder. npm also reports known vulnerabilities in the libraries; do not run `npm audit fix`, because it changes the pinned versions.

It worked if you see 18 lines starting with `PASS` and the last line says `all expectations hold`. What the lines mean:

| You see | It means |
|---|---|
| valid proof is created / verifies | An honest proof can be made and is accepted |
| changed public signal is rejected | Someone changes a public value afterwards: refused |
| wrong private value gives no proof | Someone does not know the secret: no proof can be made |
| age below the limit gives no proof | The number is too low: no proof can be made |
| leaf not in the tree gives no proof | The entry is not on the issuer's list: no proof can be made |

The six lines starting with `ERROR` are expected: each one is an attempt that must fail, and the `PASS` line below it confirms that it did.

This shows that the proofs work as described. It does not show that the design is secure. A full login needs your own domain, two databases and a programmed NFC tag; there is no guide for that yet.

## What I am looking for

Someone who wants to find out whether this holds, and build on it. **Please test on your own copy. Do not test on the live server** (`prismpass.nl` and its subdomains) without permission; ask first at contact@prismpass.nl. Good places to start:

1. **Try to break the central idea:** get in with only the passkey.
2. **Relayed tap:** a tap with another phone completes a login (tested 28 December 2026). How can the server tell that the tag is really there, probably with a dedicated app?
3. **Binding:** proof and tap are checked together, but not cryptographically bound. Can they be? A soft check with a cookie refuses a tap that comes from the browser of a different login. A strict check would also refuse good logins and was deliberately not built, see `experiments/cookie-test-2026-12-28/`.
4. **A key for every tag:** all tags now share one test key. How should each tag get its own key, and where should the master key be kept?
5. **A replacement for Groth16 on BN254** that still runs in a phone browser. This has not been investigated yet.

Small tasks to start with are in the [issues](https://github.com/ismid67/prismpass-ecosystem/issues). Findings and checks help me most: I cannot judge code changes myself. Do not put a new weakness in an issue; report it privately, see `SECURITY.md`.

Being credited as the originator is enough for me. I would appreciate being kept informed, including if you conclude that something does not work. Everyone who uses this gets the same rights.

## Where it stands

This is a prototype, not a product. I did almost all the testing on phones myself; the Android tests were done by a second person, supervised. There has been no independent assessment, no cryptographic review and no penetration test. Known limits:

- the trusted setup has a single contribution per phase and all tags share one test key: both must be replaced before real use;
- all proofs use Groth16 on the BN254 curve. On 6 December 2026 the Ethereum Foundation warned that BN254 should be treated as insecure, also against ordinary computers. An attack method with a cost estimate has since appeared; as far as is known on 29 December 2026, it has not been carried out on BN254 itself. A new setup does not solve this; the curve itself must be replaced before real use, and no new circuits will be added on it. A login also needs the passkey and the tag, but the age in the age proof rests on the proof alone;
- there is no account recovery, by design. If you lose your passkey or your tag, you start again with a new tag and a new account, and everything linked to the old account is lost. A way back in with only one of the two would also be a way in for whoever holds that one. If your passkey moves to your new phone, your tag should keep working: this was tested on 29 December 2026 with a passkey shared to a second iPhone, not yet with a real change of phone;
- a tap shows that a phone has read the tag, not that the tag is there at that moment, nor that it is near the phone on which you log in; coercion is not detected;
- someone with your phone, its code and your tag is likely to get in;
- the server can link the logins of one account, and stores the tag's chip identifier;
- the age list is not signed, and the simulated issuer runs in the same server process as PrismID;
- PrismID can link the proofs of one account, and in the current design a real issuer could link its data to an account.

## Licences and background

- Documents: CC BY 4.0, including the Invention Disclosure (DOI 10.5281/zenodo.20029291; priority date 25 April 2026).
- Code: GPL-3.0-only, with third-party notices (THIRD_PARTY_NOTICES.md).
- Security reports: privately on GitHub, through **Report a vulnerability** in the Security tab, see `SECURITY.md`. By e-mail: security@prismpass.nl, but keep vulnerability details out of the message.

The concepts and design decisions are mine. I used AI assistants for implementation, review and writing. I did not write the code and the automatic tests myself. The tests that were run on the server I checked myself, with commands from PowerShell. On the phone I checked from the outside whether the behaviour matched what the AI said. Whether the code itself is well made, I have not been able to judge; for that I am looking for someone.

## Repository layout

| Folder | Contents |
|---|---|
| `a-server/` | Server A: login with passkey, zero-knowledge proof and NFC tap (Node.js). Browser files in `a-server/public/`, circuit files in `a-server/public/zk/`, database schema in `a-server/sql/schema.sql`. |
| `b-server/` | Server B: the PrismID bridge and the age proof (Node.js). Database schema of B in `b-server/sql/schema.sql` (old migrations in `b-server/sql/history/`, not to be loaded), verification keys in `b-server/build/`. |
| `id-host/` | Pages of the id host: the PrismID demo and the age demo, with their circuit files in `id-host/zk/`. |
| `circuits/` | Circom sources: `a/` (A and A-G), `b/` (b3 and 18plus). |
| `scripts/` | `proof-test.mjs`: proofs with made-up data for each circuit. |
| `experiments/` | Measurements. `cookie-test-2026-12-28/`: report and patch of a temporary cookie test, and the measurements of the soft tap check that followed from it. The patch is not applied; the soft tap check is in `a-server/`. |

`LIVE-HASHES.md` lists, per file, the hash of the source and of the version in this repository.

This repository is a snapshot; earlier development history is not included. `.gitignore` keeps out `node_modules/`, `.env` files (not `.env.example`), logs and circuit build output, but not the delivered `.wasm` and `.zkey` files.

## Databases

Both schemas contain structure only, no data. Load them in this order:

1. Create the accounts named in `b-server/sql/grants.sql` (`prismpass_prod`, `prismid_b`, `prismid_def`); passwords are not included.
2. `a-server/sql/schema.sql` into an empty database named `prismpass_prod`; set `DB_NAME` of server A to that name.
3. `b-server/sql/schema.sql` into an empty database named `prismid`, as an administrator account that may set a definer (SET_USER_ID or SUPER). Its procedures read from `prismpass_prod`.
4. `b-server/sql/grants.sql`: the rights as they are on the live server on 24 December 2026.

Load test (24 December 2026), on a local test installation of MySQL Community Server 8.0.46 for Windows, the same version as the live server on 24 December 2026. Two empty databases, `prismpass_prod` and `prismid`; the three accounts created; then the three files loaded in the order above.

What was tested:

- All steps ran without errors. Two steps gave deprecation warnings, no other warnings: `a-server/sql/schema.sql` 7 (integer display width, the `tinyint(1)` columns) and `b-server/sql/schema.sql` 6 (`BINARY expr`, lines 77, 101 and 185).
- All five procedures have definer `prismid_def@localhost` and security type DEFINER.
- As `prismid_b`: SELECT on `prismpass_prod.credentials` and `prismpass_prod.sessions` is refused; all five procedures can be called (with unknown input: empty result, `verwijderd` 0, `code` DIENST).
- `SHOW GRANTS` of all three accounts equals `grants.sql`, apart from the standard line `GRANT USAGE ON *.*`.

What was not tested: loading on Linux (the test ran on Windows, where `lower_case_table_names` is 1; all names in these files are lower case), loading with data, the servers A and B against these databases, and a successful run of the procedures with real rows.

### Rights

Server B (account `prismid_b`) has no direct rights on the database of A. It reads A only through procedures in `prismid`. These procedures run as `prismid_def` (`DEFINER` and `SQL SECURITY DEFINER` in `schema.sql`), and the separation between A and B rests on that: of the accounts on the side of B, only `prismid_def` may read A, and only the columns listed in `grants.sql`. They return:

| Procedure | Returns |
|---|---|
| `v3c_lees_sessie` | `status`, `comm`, `aangemaakt` of the session, and `poseidon_c` of the credential |
| `brug_lees_begin` | `status`, `aangemaakt` and `sessie_hash` (SHA-256 of the session id) of the session; `credential_id`, `wprf_salt`, `tag_id` of the credential |
| `brug_lees_complete` | `status`, `aangemaakt` and `sessie_hash` of the session; `credential_id`, `public_key`, `poseidon_c` of the credential |
| `brug_uitgifte` | `code` (result of issuing a bridge token) |
| `brug_opruimen` | `verwijderd` (number of removed bridge tokens) |

`tag_id` is N1: a random number that the server makes once for each account and that does not change. It is not the chip number of the tag. That is stored in `nfc_uid`, which server B cannot read.

Known limitation: the account of server A has ALL PRIVILEGES on its own database `prismpass_prod`, which is more than A needs.

## Running the proof test

The commands are under "Try the proofs yourself" above.

For each circuit (A, A-G, b3, 18plus) the script makes one valid proof and checks it, and then tries attempts that must fail: a wrong private value, a changed public signal, and for 18plus an age below the limit and a leaf that is not in the tree. It exits with code 0 only if every expectation holds.

npm audit reports known advisories in the locked dependencies (checked 24 December 2026). A first look: the SQL injection advisory for mysql2 applies only when MySQL runs with NO_BACKSLASH_ESCAPES, which the live server does not; nodemailer and @cloudflare/privacypass-ts are listed in package.json but are not imported anywhere in the code. The other advisories have not been assessed, and no dependency has been updated.

This README does not describe how to run the servers.

## Compiling the circuits

The comments in the circuits are in English. The names in the code are Dutch, as in the running version: `geboortejaar` (year of birth), `huidig_jaar` (current year), `drempel` (threshold), `blad` (leaf), `pad` (path), `richting` (direction), `knoop` (node), `links` and `rechts` (left and right), `leeftijd` (age), `ondergrens` and `bovengrens` (lower and upper bound), `root_van_merkle` (Merkle root).

With circom 2.2.3, from `circuits/` after `npm ci`:

```
circom a/w_verificatie.circom --wasm -l .
circom a/w_verificatie_g.circom --wasm -l .
circom b/prismid_b3.circom --wasm -l .
circom b/prismid_18plus.circom --wasm --O2 -l .
```
