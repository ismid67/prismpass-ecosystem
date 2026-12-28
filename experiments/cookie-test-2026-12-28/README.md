# Cookie test, 28 December 2026

A measurement, not a feature. The patch in this folder was used for a short test and then removed. It is **not applied** in this repository and is **not running** on the live server. It does not protect anything: do not use it as a security measure.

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

A cookie can recognise a tap from another phone. But it would also refuse a good login from a private window, or from a browser that is not the default browser. And it says nothing about where the tag is: a tag link read earlier, opened in the same browser as the login, would still work.

## Decision

Measured, and deliberately not built. Before use by real users this must be weighed again, unless a dedicated app has solved it by then.

## Limits of this test

- One iPhone and one iOS version. Android was not measured.
- The private window and the second phone were each measured once.
- A real binding to a single login was not built and not tested.
- The test was done by the inventor. Nobody independent has repeated it.

## The patch

`cookie-test.patch` changes two files of server A: `a-server/index.mjs` (sets the cookie) and `a-server/tap-route.mjs` (writes the log line). To look at the result, in a copy of this repository: `git apply experiments/cookie-test-2026-12-28/cookie-test.patch`.

The patch falls under GPL-3.0-only, like the code. This report falls under CC BY 4.0, like the other documents.
