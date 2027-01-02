# Threat model

**Draft v3, 2 January 2027.** Describes the code at commit `5cb4f8f`. This is a prototype. There has been no independent assessment, no cryptographic review and no penetration test.

This page says what PrismPass promises, what it does not promise, and what is still open. It is not a complete list of weaknesses.

For the main open points it also gives three things:

- **Cause:** what in the design makes this possible.
- **Consequence:** what can happen because of it.
- **Why not yet:** why the design does not solve it today.

| Label | Meaning |
|---|---|
| Tested | Done on real devices, date given |
| Code | Read from the code, not tried out |
| Derived | Follows from the code or the design, not built or tried out |
| Open | Not solved, or not known |

**Tag signature:** what the tag produces each time it is read: a web link with its chip number and a counter, both encrypted, and a check value made with a secret key. The chip maker calls this a SUN message. Technically the check value is a message authentication code (MAC), not a public-key signature. It is the tag that signs, not the user: a tag also signs when a stranger reads it.

## Where trust changes hands

| From → to | What passes | What you have to trust or accept |
|---|---|---|
| Tag → phone | A tag signature | Nothing stops another phone from reading the tag |
| Phone → server | Passkey answer, proof, tag signature | That the page is honest. The server also supplies the code that runs in your browser, so a dishonest or hacked server could send a page that passes on your secret |
| Phone → cloud account | A copy of the passkey, if you synchronise it | The provider, and how well that account is protected |
| Server A → PrismID | Account ID and account value; status and start time of the session, and a hash of its number; ID and public key of the passkey; two random numbers that your phone needs for the proof. Not the chip number. Your browser also passes on the session number itself; PrismID stores only the hash | The operator: both run on one machine |
| Issuer → PrismID | The list of entries | The issuer. In the demo it is simulated and runs inside PrismID |
| Tag writer → tag | The secret key | The originator, and the app used to write the tag |

## 1. What a login shows

A login completes when the server has accepted three things, in this order:

1. the passkey of the account, after the phone reports that its user was verified (face, finger or device code);
2. a zero-knowledge proof made for this login attempt;
3. a fresh tag signature from the tag linked to that account.

**The promise:** a login needs both the passkey and a fresh tag signature from the linked tag.

**Known exceptions.** Each one also needs a copy of your passkey:

- a tag signature that was read earlier (section 2);
- a login at the same time: that person starts a login while you do, and your tap completes theirs. Since 28 December 2026 the server refuses this if you tap in the browser in which you just logged in. In a private window, another browser or another phone, or later than three minutes after the passkey step, it can still happen, without a warning. **Why not yet:** a strict check would also refuse good logins, so only the mild check was built;
- a leaked tag key (section 5).

**Not promised:** who the person is, that they act freely, or where the tag is.

"You" means: someone who can unlock a device that holds the passkey. The server cannot see whether that was a face, a finger or a code.

## 2. Possession

**The tag stands for possession, not proximity.** A tag has no life of its own: it only works together with its owner's passkey.

If someone else reads your tag, it is *exposed*, even while it is still in your hand. With such a tag signature alone they cannot get in: a session opens only for whoever started the login with the passkey.

| What happened | What the other person has | How it ends |
|---|---|---|
| Your tag was read | One or more tag signatures. Each works at most once, and only in the order in which they were read (Code) | When you tap at PrismPass again: all older tag signatures are refused |
| Your tag is gone | A new tag signature at every tap | Not by itself. You start again with a new tag and a new account |

Someone who has such a tag signature **and** a copy of your passkey can log in as you. (Code; the combination has not been tested.)

## 3. Proximity

Every genuine tag signature comes from a moment when a reader was close to the tag. So there was proximity, but the tag signature does not say:

- **when:** only that it is newer than the last valid one the server has seen from that tag;
- **to which device:** it can be another phone than the one that is logging in. Tested on 28 December 2026: a tap with a second phone completed the login on the first;
- **to whom:** the tag does not know who holds it.

**In one sentence:** the tag signature shows that the linked tag was read at some moment since its last use, not that it is here now.

- **Cause:** the tag makes its signature by itself and opens it as a link in the browser. The server cannot ask the tag anything.
- **Consequence:** a tag signature can be collected first and used later, or come from another place.
- **Why not yet:** to show "here and now", the server would have to send the tag a fresh question that only the tag can answer. That probably needs a dedicated app, and it was decided not to build one until there is interest. Even then a fast relay between two devices remains a separate question. This must be solved before real use. (Open)

## 4. Linking a tag

The tag cannot link itself. Linking takes a first tag signature, a new passkey, and a second, newer tag signature from the same tag, in the same browser and within two minutes. After that, the tag belongs to that one account, and the code has no route to move it to another.

What linking does **not** prove:

| Not proven | Cause | Consequence | Why not yet |
|---|---|---|---|
| That the tag was there | The server sees two tag signatures, not the tag | Two signatures read earlier from a tag that is not linked yet should also work (Code, not tested) | Same reason as in section 3: it probably needs an app |
| That a person did it | The server asks for user verification, but does not ask the device to prove what kind of device it is | Software could play that part (Code, not tested) | Not worked out. Passkeys that are shared between devices often cannot give such proof |
| That the tag exists | The server accepts every chip number with a valid signature | Whoever has the shared key can also link a tag that was made up (Code, not tested) | There is no list of issued tags yet, see section 8 |

In the prototype there is one more barrier: every new account stays locked until the originator releases it by hand.

## 5. Can a tag be imitated without the tag?

**Without the key:** no practical way is known to us. A tap reveals a tag signature, not the key that made it.

**With the key: yes, entirely in software.** The tag signature is a calculation, and whoever has the key can do it too.

| Situation | Someone who gets the key can imitate |
|---|---|
| Now: all tags share one test key | any tag whose chip number they know |
| Trial on 30 December 2026: a separate signing key per tag, calculated from a master key | with one tag's key: only that tag. With the master key: every tag |

- **Cause:** all tags were written with the same test key.
- **Consequence:** one leaked key makes every tag imitable. An imitated tag is still only the tag: a login also needs the passkey.
- **Why not yet:** there are only a few test tags, and they stay with the originator and the testers. The trial shows that a key per tag works on one real tag, with a check on a PC, but it is not in the login server. Where the master key must be kept is a question for reviewers. The shared key must be replaced before real use. (Open)

## 6. What ties the steps together

- The passkey answers a one-time challenge from the server.
- The proof contains a one-time code that belongs to this login attempt and is valid for two minutes.
- The tap is matched by the server: the tag belongs to the account, and that account has exactly one login waiting, whose proof was accepted.

The tap itself does not contain the one-time code.

- **Cause:** without an app, the server cannot pass its one-time code to the tag.
- **Consequence:** the link between tap and login is made by the server's administration, not by cryptography. This is why a tap can complete another person's login in the cases named in section 1.
- **Why not yet:** no way to do this without an app is known to us. (Open)

## 7. Loss, theft and blocking

**Tag or passkey lost: a new tag and a new account. There is no recovery, by design.**

- **Cause:** with only one of the two left, the server cannot tell the owner from someone who found or copied it.
- **Consequence:** a way back in for you would also be a way in for them. So there is none. The price: everything linked to the old account is lost.
- This is a choice, not a missing part.

**Phone and tag stolen, but not the device code:** the thief should not get in. If the thief also knows the code, they probably do, because a phone often accepts the code instead of a face or finger. On an iPhone, Stolen Device Protection can prevent this. (Not tested)

**A user cannot block an old account.**

- **Cause:** there is no route for it in the code. Only the operator can lock an account, by hand. That stops new logins but does not end a session that is already open. (Code)
- **Consequence:** after theft you depend on the operator.
- **Why not yet:** a way to block is also a way to lock someone else out. There are two ideas, and no choice has been made. In the prototype there are only a few accounts, and the operator can lock them. It is needed before real use. (Open)

**Ideas for blocking, not built and not decided.** When a tag is linked, the user receives a code that is shown once. The server keeps only a hash of it.

| Option | How it works | For | Against |
|---|---|---|---|
| A. One code | Blocks the account for good. It can never open it | Simple. Whoever finds the code can lock you out, but not get in | A mistake costs you the account |
| B. Two codes | The first blocks, the second lifts the block, for example when a lost tag is found again. A login still needs the passkey and the tag | A mistake can be undone | Two codes to keep apart. Not suitable after misuse or when the passkey may have been copied: then a new account is needed |

**Shared device:** every user needs their own tag and account. Anyone who can unlock the device may be able to use every passkey on it, so the tags must be kept apart. (Not tested)

## 8. Privacy

The server receives no name, e-mail address, password, face or fingerprint, and not the secret behind the proof. **But at this moment the logins of one account can be linked to each other.** The server does not know who you are; it does see that it is the same account again.

### 8.1 Logins of one account

- **Cause:** the server must recognise a returning account. For that it stores fixed values: the public key of the passkey, the account value, two random numbers made at enrolment (N1 and the salt), and the chip number and last counter of the tag. Without them it cannot check the passkey, your phone cannot make the proof, and an old tag signature cannot be refused. N1 is called `tag_id` in the code, but it is not the number of the tag. Section 8.6 has the full list.
- **Consequence:** it can link all logins of one account. Example: you log in on Monday at home and on Friday in a hotel. The server does not know your name, but it sees that both logins belong to the same account.
- **Why not yet:** hiding this from the server itself needs a different kind of login, in which the server can check that you may enter without seeing which account it is. That is not part of this prototype. (Open)

**Between organisations.** If organisations each ran their own PrismPass, with their own domain and database, they could not link accounts through the passkey: it is different for every domain. N1, the salt and the session number are random numbers that each server makes itself, so they would differ too. They could link accounts through the chip number of the tag, if you use the same tag and they compare their databases. (Derived)

### 8.2 The chip number of the tag

- **Cause:** the chip number is set by the chip maker and never changes. The tag sends it, encrypted, with every tap. The server decrypts it and stores it with the account when the tag is linked. While the tap route is on, the server also stores a hash of the chip number and the highest counter of every tag with a valid signature, linked or not. The code never deletes that row. (Code)
- **Other websites:** a tap opens one fixed address, that of PrismPass. Another website does not get the tag signature by itself. But the encryption only protects the link: an app that reads the tag can probably see the chip number without any key. In Chrome on Android a website can ask for it too, if you give permission and hold the tag to the phone. (Derived, not tested)
- **Consequence:** the same tag can be recognised wherever its chip number is stored.
- **Why not yet:** there is now one server and one database, so there is nothing to compare with. Whether there should be one tag for all organisations or one per organisation has not been decided. (Open)

### 8.3 Age proofs of one account

PrismID can also link the age proofs of one account, **as long as the accounts use one set of databases. That is the case now.**

- **Cause:** every proof contains the same fixed account value. PrismID compares it with the value in the login database, to make sure that the proof belongs to the account that is logged in.
- **Consequence:** whoever runs PrismID could see that two proofs came from one account. Example: you prove your age at a wine shop and later at a cinema. (An example only: no real shop or cinema is connected.) The current code keeps no history of proofs, but the database change log can show traces.
- **Why not yet:** a separate pseudonym for each issuer has been designed but not built. Time is limited, and it waits until there is interest. That pseudonym would stop issuers from linking, not PrismID itself. How to hide it from PrismID too is a question for reviewers. (Open)

With separate domains and databases, each organisation would have its own account value, and this link would disappear between them. (Derived)

### 8.4 Logs

The web server log keeps IP address, browser, time and requested address for 14 days. The database change log keeps changes for 30 days.

- **Cause:** logs are needed to find faults and misuse.
- **Consequence:** during that time, times and IP addresses can be compared with logins.
- **Why not yet:** whether this can be less or shorter must be looked at again before real use. (Open)

### 8.5 A list of issued tags

**Design rule:** a list of issued tags may hold chip numbers only, never who received a tag. This list has not yet been built.

- **Cause:** the server does not check whether a tag was really issued (section 4).
- **Consequence:** without the list, a made-up tag is not recognised if the key leaks. With a list that also holds names, a person could be linked to an account. That is why names are ruled out in advance.
- **Why not yet:** there are only a few tags, all written by the originator, and every new account is released by hand. That is the check for now. The list is needed as soon as tags go to people the originator does not know, or when accounts are released automatically. (Open)

### 8.6 What the servers store

Read from the code. What the web server writes, and how long logs are kept, are settings of the server; where they were measured, the date is given.

| What | Contents | How long |
|---|---|---|
| Account | Account ID; ID, public key and counter of the passkey; account value; N1; salt; chip number and last counter of the tag; time of creation; whether the account is released | No end date, also when linking the tag was not finished. The code has no route to delete an account |
| Tag | Hash of the chip number, highest counter, state of the linking. The hash is made without a secret key, so someone with the database can probably find the number by trying (Derived, not tested). While a tag is being linked also the counter at the start, the account ID, a hash of a cookie, and times | The row stays. The linking data are cleared after linking or when the time is up |
| Session | Session number, account ID, status, result of the proof, start time, and a random token after a completed login | Until you log out, close or leave the profile page, or log in again. It is valid for at most 24 hours, but an abandoned session is not cleaned up |
| One-time login code | The code, the session number, times, and whether it has been used | A few minutes |
| Tap at login | A hash of the one-time code, number of the attempt, kind of tap, outcome, date | 30 days |
| PrismID: access code | Hashes of the access code, the session number and the challenge; account ID, service, times | A few minutes |
| PrismID: list of the simulated issuer | Derived codes and the time of the last change; no names and no years of birth | Until it is erased |
| Web server logs of `prismpass.nl`, for requests and for errors | IP address, browser, time, requested address. During a login that address contains the session number and the one-time code (measured in October 2026) | 14 days |
| Web server log of the tap address | Time, path, result and size. No IP address and no tag signature (measured on 9 December 2026) | Not checked |
| Logs of the two applications | Messages, counts, timings and short error texts; at the start also the name of the database and of its database account. No IP address, session number or user account was found in the code that writes them | 14 days for the login server; not checked for PrismID |
| Malformed proofs | Time and kind of error, for one of the two login proofs | At most two files of about 5 MB; no limit in time |
| Database change log | Every change to the rows above, including rows that have been deleted | 30 days |

The session number is a new random number at every login. Within `prismpass.nl` it is one session, also for PrismID.

**In memory.** The login server also holds values in memory, some of them until it restarts: of accounts that have logged in, the account ID, N1, and the ID, public key and counter of the passkey; of logins and enrolments in progress, the random values that belong to them, such as N1 and the salt.

**Not checked for this list:** back-ups, log files that were set aside, the web server log of PrismID, and older tables in the live database that this code does not use.

## 9. The age proof

The proof shows that a year of birth on the issuer's list meets the limit, without sending that year. Whether the year is true depends entirely on the issuer. Do not use it for real age checks.

- **Cause:** there is no real issuer. In this demo the issuer is simulated, the user types in the age, and the list is not signed.
- **Consequence:** the demo shows that the calculation works, not that anyone's age is true. In the current design a real issuer could also link its data to an account.
- **Why not yet:** nothing has been agreed with any issuer. Signing the list and a pseudonym per issuer make sense once there is one. (Open)

## 10. Outside this model, or not solved

| Point | Cause | Consequence | Why not yet |
|---|---|---|---|
| Coercion | The server sees valid steps, not whether someone is forced | A forced login looks like a normal one | A separate problem, postponed to a later version |
| A phone taken over by malware | PrismPass runs in the browser of that phone | Malware may be able to use or change what happens on the screen | A web page cannot check the phone it runs on |
| A dishonest operator of the server | The server decides whether a login is accepted | The operator can change that decision, or keep more than this page says | Nobody outside can check the running server yet |
| The curve BN254 (Groth16 proofs) | The curve was chosen before the warning of 6 December 2026 | The proofs should not be relied on for real use | A replacement that runs in a phone browser has not been investigated yet. No new circuits are added on this curve |
| Trusted setup with one contribution per phase | Only one contribution was made | If its secret was kept, false proofs could be made | It will be done again together with the replacement of the curve |

## Questions for reviewers

1. Is "possession" the right word for what section 2 describes?
2. Can the tap be tied to one login by cryptography, without an app?
3. How should the master key for tags be kept?
4. How can a user block an account without creating a new way in? Is option A or B in section 7 better, or something else?
5. How can logins and age proofs be made unlinkable, also for the server and PrismID?
6. One tag for all organisations, or one per organisation? How can the chip number be kept from linking them?

Found a weakness? Do not post it in an issue; see `SECURITY.md`. Please test on your own copy, not on the live server.
