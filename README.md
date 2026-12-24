# PrismPass: you, your phone and a tag in your hand

This repository is a snapshot of work in progress (December 2026).

**A login that only opens when three things meet. A working prototype, offered to anyone who can take it further.**
I. Smid-Woelders, Zwolle, the Netherlands · contact@prismpass.nl · 23 December 2026

## One login, three things

You open a website. Your phone asks for your face or finger. You hold your tag against the phone. You are in. No password, no name, no e-mail address.

Behind those few seconds, three very different things have to meet:

- **you**, recognised by your own device (face, fingerprint or device code);
- **your device**, holding a passkey made for this website only;
- **your tag**, a small NFC object that writes a new signed message at every tap.

When they meet, your browser makes a zero-knowledge proof: it shows that it knows your secret, without sending the secret. The server checks that proof and the tap together, and only then opens the session.

## The strength is in the combination

Each of the three has a weak spot. Another one covers it.

| | Strong at | Weak at | Covered by |
|---|---|---|---|
| **Passkey** | Works only on the real website, so a fake site cannot use it | Can travel to other devices through a cloud account | The tag, which does not sync |
| **Your face or finger** | Checked on your own device and never sent | The website cannot see who it was, and the device code also works | Passkey and tag: knowing a code is of no use without both |
| **Tag** | A physical object in your hand | Whoever holds it can tap it | Passkey and device check: a tag on its own does nothing |

So an attacker has to win two very different fights at once: one in the digital world, to get your passkey and unlock it, and one in the physical world, to get your tag.

## What if something goes wrong?

This is how PrismPass is designed to answer:

| Someone has... | Gets in? |
|---|---|
| your tag, found on the street | no |
| your phone, locked | no |
| your phone and its code, but not your tag | no |
| a copy of your passkey from a cloud account, but not your tag | no |
| a fake website that looks like the real one | no passkey to work with |
| a stolen copy of the server database | no passkey, no secret, no face to log in with |
| your phone, its code **and** your tag | **yes, probably** |

The full login works. These refusals have not yet been tested by anyone independent: that is exactly the invitation.

## The same idea, one step further: prove your age, not your birthday

A website often only needs to know that you are old enough. It usually gets far more: a birth date or a copy of an identity document.

In the PrismPass prototype the browser proves "old enough" with a zero-knowledge proof. **The website receives a yes, not the birth year.** The issuer in this demo is simulated.

## It runs

This is not only a design. Passkey, zero-knowledge proof and NFC tap work together in a browser, without installing an app:

- full login on an iPhone (November 2026);
- enrolment with two taps on an Android phone (November 2026);
- age proof partly tested on an iPhone.

## What I am looking for

Someone who wants to find out whether this holds, and build on it. Good places to start:

1. **Try to break the central idea:** get in with only the passkey.
2. **Relayed tap:** can one person's tap be forwarded to complete another person's login?
3. **Binding:** proof and tap are checked together, but not cryptographically bound. Can they be?
4. **Recovery:** how to replace a lost tag without the passkey alone being able to do it?

Being credited as the originator is enough for me. I would appreciate being kept informed, including if you conclude that something does not work. Everyone who uses this gets the same rights.

## Where it stands

This is a prototype, not a product. Only I have tested it. There has been no cryptographic review and no penetration test. Known limits:

- the trusted setup has a single contribution per phase and all tags share one test key: both must be replaced before real use;
- there is no account recovery yet;
- a tap shows that the tag was there, not how close; coercion is not detected;
- someone with your phone, its code and your tag is likely to get in;
- the server can link the logins of one account, and stores the tag's chip identifier;
- the age list is not signed, and the simulated issuer can link.

## Licences and background

- Documents: CC BY 4.0, including the Invention Disclosure (DOI 10.5281/zenodo.20029291; priority date 25 April 2026).
- Code: GPL-3.0-only, with third-party notices (THIRD_PARTY_NOTICES.md).
- Security reports: security@prismpass.nl. There is no confidential channel yet, so keep vulnerability details out of the first message.

The concepts and design are mine. I used AI assistants for implementation, review and writing.

## Repository layout

| Folder | Contents |
|---|---|
| `a-server/` | Server A: login with passkey, zero-knowledge proof and NFC tap (Node.js). Browser files in `a-server/public/`, circuit files in `a-server/public/zk/`, database schema in `a-server/sql/schema.sql`. |
| `b-server/` | Server B: the PrismID bridge and the age proof (Node.js). Database schema of B in `b-server/sql/schema.sql` (old migrations in `b-server/sql/history/`, not to be loaded), verification keys in `b-server/build/`. |
| `id-host/` | Pages of the id host: the PrismID demo and the age demo, with their circuit files in `id-host/zk/`. |
| `circuits/` | Circom sources: `a/` (A and A-G), `b/` (b3 and 18plus). |
| `scripts/` | `proof-test.mjs`: proofs with made-up data for each circuit. |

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

Known limitation: the account of server A has ALL PRIVILEGES on its own database `prismpass_prod`, which is more than A needs.

## Running the proof test

Requires Node.js 22 or later. From the repository root:

```
cd circuits && npm ci && cd ..
cd b-server && npm ci --omit=dev && cd ..
node scripts/proof-test.mjs
```

For each circuit (A, A-G, b3, 18plus) the script makes one valid proof and checks it, and then tries attempts that must fail: a wrong private value, a changed public signal, and for 18plus an age below the limit and a leaf that is not in the tree. It exits with code 0 only if every expectation holds.

npm audit reports known advisories in the locked dependencies (checked 24 December 2026). A first look: the SQL injection advisory for mysql2 applies only when MySQL runs with NO_BACKSLASH_ESCAPES, which the live server does not; nodemailer and @cloudflare/privacypass-ts are listed in package.json but are not imported anywhere in the code. The other advisories have not been assessed, and no dependency has been updated.

This README does not describe how to run the servers.

## Compiling the circuits

With circom 2.2.3, from `circuits/` after `npm ci`:

```
circom a/w_verificatie.circom --wasm -l .
circom a/w_verificatie_g.circom --wasm -l .
circom b/prismid_b3.circom --wasm -l .
circom b/prismid_18plus.circom --wasm --O2 -l .
```
