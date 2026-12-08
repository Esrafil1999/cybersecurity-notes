# Advanced Burp Suite Pro Cyber Security Notes

By Md Esrafil Hossen — Cybersecurity Professional, Founder & CEO, Synvora IT

![Advanced Burp Suite Pro Cyber Security Notes](../assets/burp-suite-pro-banner.png)

I work in Burp Suite Professional. I used the Pro subscription before, it has expired for now, and I will renew it in January when I start cybersecurity work again. This note is written for Pro, the way I actually use it: Scanner with crawl and audit, Collaborator for out-of-band findings, Intruder at full speed, session handling for modern applications, and the extensions that do the heavy work. Only test applications you own or have written permission to test.

## 1. Scanner: crawl first, then audit, then think

The Scanner is not a button you press and trust. It is a tool you tune.

- Crawl first. Let the crawler map the application properly before any audit runs: log in, walk every flow, submit every form. A scan that never saw a page cannot test it. I check the site map after the crawl and look for what is missing: an old `/admin` path, an API under `/api/v1/` the front end calls but never shows, a page the menu never links to. Hidden branches are usually where the findings live.
- Import the API definition. If the application has an OpenAPI or Swagger definition, I import it so the Scanner covers endpoints the UI never shows. Modern applications hide half their attack surface behind APIs.
- Tune the insertion points. By default the Scanner tests every parameter, which is slow and noisy. I set insertion points to the parameters that matter: the ones that reach the database, the file system, or another user. URL, body, headers, cookies — I choose per target, not per habit.
- Set the audit checks per target. A scan of a JSON API does not need the same checks as a scan of an old PHP application. I turn off checks that cannot apply and turn up the ones that can. Fewer, sharper checks beat a long noisy list.
- Use recorded login for authenticated scans. I record the login sequence once as a macro, set it in the scan configuration, and let the Scanner re-login when the session dies. A scan that silently lost its session is worse than no scan: it reports nothing and looks like a clean bill of health.

## 2. Reading Scanner results like a researcher

The Scanner finds candidates. I find vulnerabilities.

- Every finding gets confirmed by hand in Repeater. I take the exact request the Scanner flagged, replay it, change the payload, and watch what the server actually does. A finding I cannot reproduce is not a finding.
- I mark false positives and record why. A reflected parameter that is properly encoded is not XSS, no matter what the Scanner says. I note the reason in the issue so the next person does not re-test the same dead end.
- I check what the Scanner did not test. The Scanner does not understand business logic: it will not notice that changing an order ID shows someone else's order, or that a discount code can be reused forever. Those are the findings that matter, and only a human finds them.
- Severity is my judgement, not the Scanner's. The Scanner labels things by category. I label them by impact: what data leaks, whose account is affected, what an attacker can actually do with it.

## 3. Burp Collaborator: finding what you cannot see

Blind vulnerabilities do not answer you. Collaborator makes them answer.

- How it works: I put a Collaborator payload into a field, a header, or a URL parameter. If the server touches that payload — makes a DNS lookup, an HTTP request, an SMTP connection — Collaborator records the interaction. A DNS hit from the server proves the injection reached the server, even when the response shows nothing.
- SSRF: I place a Collaborator URL in every parameter that might fetch a remote resource: image URLs, webhooks, file imports, PDF generators. A Collaborator hit means the server fetched my URL. Then I test whether it can reach internal addresses.
- Blind XSS: I put a Collaborator payload in stored fields — comments, profile names, support tickets. If the payload fires in an admin's browser later, Collaborator gets the hit, and I have stored XSS without ever seeing the admin panel.
- Blind SQL injection and XXE: a DNS lookup triggered by a database function or an XML parser is the same proof. `LOAD_FILE` and `xp_dirtree` style payloads that call out to Collaborator confirm the injection with one DNS hit.
- I poll Collaborator, I do not wait for it. Interactions arrive on their own schedule, sometimes minutes later. I check the Collaborator tab after every test run, and I keep my own private Collaborator server for work where the public one is not appropriate.

## 4. Intruder at full speed

Pro has no Intruder throttling. Speed is my responsibility, so I use it deliberately.

- Sniper: one payload set, one position at a time. This is my default for testing a single parameter properly.
- Battering ram: one payload set across all positions at once. I use it when the same value must appear in several places, like a token in a header and a body.
- Pitchfork: several payload sets, one row at a time. Username and password lists together, or an ID and its matching token.
- Cluster bomb: every combination of every payload set. Powerful and slow by design, and easy to abuse. I use it only on small sets, and I set a resource pool limit so I do not hammer the target.
- Payload processing rules do the thinking for me: add a prefix or suffix, match and replace a token, URL-encode the payload, hash it. Most applications mangle input before it reaches the vulnerable code, and the rule is what gets the payload through in the right shape.
- Grep Match and Grep Extract turn Intruder into a detector. I grep for error strings, for a reflected marker, for a session token in the response. Extract pulls the value out so I can sort results by what actually happened, not by status code alone.
- Resource pools keep me honest. I set a maximum concurrent request count per pool, so a Cluster bomb does not become an accidental denial of service. Speed is a weapon, and I aim it.

## 5. Session handling for modern applications

Most applications I test now are not simple cookie logins. Session handling is what keeps the test running.

- Macros record the login sequence once: the GET of the login page, the POST with credentials, the redirect. I use that macro wherever a session is needed: Scanner, Intruder, Repeater.
- Session handling rules check the session is valid before every request. I set a rule that looks for a marker of a logged-in session in the response, and when it is gone, the rule runs the login macro and retries. The test never silently runs logged out.
- CSRF tokens are handled by the macro, not by hand. The macro fetches a fresh token from the login page, extracts it, and the session handling rule puts it into every request that needs it.
- The cookie jar is per project. I never mix cookies between projects or between the test browser and the proxy. A cookie from another test is a false result waiting to happen.
- For APIs, I use platform authentication and custom headers: a bearer token set once, refreshed by a macro when it expires. JWTs I decode by hand when I need to see what is inside them, and I test what happens when I change the claims.

## 6. Repeater, where findings are made

Intruder is for volume. Repeater is for thinking.

- I take a Scanner finding into Repeater and replay it by hand. Change one character of the payload, watch the response change. That is how I know whether the finding is real and how far it goes.
- Send group lets me fire several variants at once and compare them side by side. Same request, four payloads, four responses, one screen.
- I save interesting requests to the Organizer with a note on what I was testing. A week later, that note is the difference between a finding and a forgotten idea.

## 7. Extensions that do the heavy work

Pro's extension store is where the real testing happens. The ones I actually use:

- **Turbo Intruder:** for fast, custom HTTP attacks. When Intruder's design does not fit — raw requests, custom logic, racing a condition — I write a short Python script and let Turbo Intruder run it at speed.
- **Param Miner:** finds hidden parameters. It guesses parameter names from a wordlist and watches for changes in the response. Applications often accept parameters the front end never sends, and those are the ones nobody tested.
- **Autorize:** tests authorization properly. I give it a low-privilege session, replay every request I made as an admin, and it flags the ones that still work. Broken access control is the finding I find most often, and Autorize finds it systematically.
- **Logger++:** a complete log of everything, with grep. When I need to know exactly what happened three hours ago, Logger++ has it.
- **Backslash Powered Scanner:** extra server-side checks the built-in Scanner does not do, especially around template injection and unusual parsing.
- **Active Scan++:** additional active checks that complement the built-in Scanner, particularly for host header and input handling issues.

I install extensions per project, not globally. An extension that is useful on one target is noise on another.

## 8. Decoder, Comparer, Sequencer, and the REST API

The small tools are where I verify what the big tools claim.

- **Decoder:** I decode JWTs by hand here to see the claims inside: the algorithm, the expiry, the roles. Then I test what happens when I change a claim and re-sign, or when I remove the signature entirely. I also use it to decode base64 blobs, URL-encoded parameters, and hashes I find in responses, before I decide what they are.
- **Comparer:** when two responses should be identical but are not, Comparer shows me exactly where they differ — words, bytes, or both. I use it on responses to the same request with different roles, different IDs, or different tokens. One differing line is often the finding.
- **Sequencer:** I test session tokens and CSRF tokens for randomness here. I capture a few hundred tokens, run the analysis, and look at the effective entropy. A token that is predictable is a vulnerability, and Sequencer is how I prove it instead of guessing.
- **REST API:** Pro exposes a REST API, so I drive scans from scripts and CI. I start a crawl and audit from a script, poll for completion, and pull the issues out as data. That is how scanning becomes part of a pipeline instead of a manual chore.

## 9. My testing workflow

1. Map: crawl, browse every flow, import the API definition, check the site map for hidden branches.
2. Scope: set the target scope, turn on in-scope filtering, drop the noise.
3. Scan: run crawl and audit with a recorded login, tuned insertion points, and the right checks for this target.
4. Confirm: every Scanner finding goes to Repeater and gets replayed by hand.
5. Go deeper: Collaborator payloads for blind issues, Intruder for parameter testing, Autorize for access control, Param Miner for hidden parameters.
6. Business logic: test the flows the Scanner cannot understand — IDs, prices, quantities, roles, state changes.
7. Report: write up each finding with the request, the response, the impact, and the fix. A finding without a fix is only half the work.

## 10. Things I got wrong early

- I trusted the Scanner's clean result. The scan had lost its session on the second page and tested nothing after that. Now I check the login state in the scan log before I believe a clean result.
- I ran a Cluster bomb with no resource pool and took the test environment down. Now every Intruder run has a pool limit.
- I treated Collaborator hits as proof without checking what actually happened. A DNS hit proves the server resolved the name, not that it fetched the URL. I confirm with the interaction details before I write it up.
- I scanned without tuning insertion points and waited hours for results full of noise. Now I tune first, scan second.
- I believed the protocol column in the proxy history. Burp labels traffic by port, so anything on port 443 shows as TLS even when it is not. I check the handshake before I believe the label.
