# Security

## Reporting a problem

Please report privately through the repository's **Security** tab ("Report a vulnerability"). If that is not available, open an issue that says you have a security report, without the details.

## What counts

- Submitted or scanned code being executed. Nightshade-Py parses and compiles code but must never run it.
- A rewrite that changes what a program computes.
- Anything that reveals a key, or that lets someone without the key find or forge its bits.
- A way to make the detector report a fingerprint for a key fixed in advance on code that never carried it, more often than its p-value says.
- The web API leaking code, keys or credentials, or letting a caller get around its limits on Gemini use.

## What is already known

- A person or a language model who rewrites the code can erase the fingerprint. The README reports how much survives.
- Recipients who compare their marked copies can see where the copies differ, and so where the marks are. Mixing copies weakens every recipient's mark. Nothing here is designed to resist that.
- Whoever holds the master key can derive every recipient's key, and could therefore mark code in a recipient's name. A trace is evidence for the holder of the key, not proof to a third party.
- A p-value means nothing for a key chosen after seeing the code. Ask for a dated commitment.
- The API's rate limits are per server instance. The README shows the firewall rule that covers all of them.
