# Cookie test, 28 December 2026

A measurement, not a feature. The patch in this folder was used for a short test and then removed. It is **not applied** in this repository and is **not running** on the live server. It does not protect anything: do not use it as a security measure.

The same day, a soft check was built on the basis of this measurement. That one **is** in the code. See "What was built afterwards".

## Question

The tap is bound to the account, not to the browser in which the login started. A tap with another phone therefore completes a login. Could a cookie provide that binding?

The first thing to find out: does a cookie that is set at the passkey step on `prismpass.nl` come along with the tap, which opens `tap.prismpass.nl/tap`?

## Setup

- At the passkey step, the server set a cookie without meaning. It had the same value for everyone.
- At the tap, the server logged only whether that cookie came along: `ja` (yes), `nee` (no) or `afwijkend` (different from what was set).
- Nothing was refused because of it.
- Beforehand, the test version was compared with the original on a local test installation, with simulated taps. Apart from the cookie and the log line, no differences were found in the 107 steps that were run.
- Afterwards the original files were put back on the server, checked by their hashes, and a normal login worked.

## Result

One iPhone, iOS 27.3.1, measured on the live server.

| Situation | Did the cookie come along? |
|---|---|
| Login in Safari, normal window | yes, 3 of 3 |
| Login in Safari, private window | no, 1 measurement |
| Login in Chrome, while the tap opens in Safari | no, 3 of 3 |
| Login on one phone, tap with another | no, 1 measurement |

One extra login in Safari also gave yes; the type of window was not noted for that one. All taps were accepted as usual.

## What it means

A cookie can recognise a tap from another phone. But a strict check, which refuses every tap without the cookie, would also refuse a good login from a private window, or from a browser that is not the default browser. And it says nothing about where the tag is: a tag link read earlier, opened in the same browser as the login, would still work.

## What was built afterwards

The strict form was deliberately not built. A soft form was. The cookie now gets its own value at every login. If a cookie from another login comes along with the tap, the server refuses. If no cookie comes along, the tap works as before. So the check can only add refusals.

| Situation with the new code (iPhone) | Cookie | Tap |
|---|---|---|
| Login in Safari, normal window (3 times, and once directly after the attack) | from this login | accepted |
| Login in Safari, private window | none | accepted |
| Login in Chrome, while the tap opens in Safari | none | accepted |
| Login on one phone, tap with another | none | accepted |
| Re-enacted attack: first a login in Safari, then one in Chrome, then the tap | from another login | **refused**, Chrome did not get in |

## What this does not stop

A tap without a cookie: after a login in a private window or in a browser that is not the default browser, with another phone, or later than three minutes after the passkey step. A cookie that is duplicated or malformed also counts as no cookie. A tag link read earlier is not recognised. It is not proof that the tag is nearby. Occasionally a good login is refused, if someone has just started another login, without finishing it, in the browser in which the tap opens; after three minutes that is over.

On a local test installation, the same attack was also run against both versions with a script: the old code lets it through, the new code refuses it. That includes the case where the login is replaced while the tap is being handled.

Before use by real users, the link between tap and login must be weighed again, unless a dedicated app has solved it by then.

## Limits of these tests

One iPhone with one iOS version, and a second iPhone only for the tap. The attack was re-enacted on the phone once, with two browsers and the same passkey, not with a copy on another device. On Android the cookie came along 2 out of 2 times (Android 17, Chrome 159, one device, a second person, supervised) and both taps were accepted; the attack was not re-enacted there. There has been no independent test.

## The patch

`cookie-test.patch` changes two files of server A: `a-server/index.mjs` (sets the cookie) and `a-server/tap-route.mjs` (writes the log line). It fits the code as it was before the soft check. To look at the result, in a copy of this repository: `git checkout 1ff165a` and then `git apply experiments/cookie-test-2026-12-28/cookie-test.patch`.

The patch falls under GPL-3.0-only, like the code. This report falls under CC BY 4.0, like the other documents.
