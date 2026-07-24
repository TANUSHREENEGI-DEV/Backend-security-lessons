# 🛡️ Backend Security Lessons

Five real backend security mistakes, and the one rule that would have stopped all of them: never trust the client.

## Why This Repo Exists

This comes from backend security lesson of my internship (Dinesh Sir's session on databases and backend security). We got five presentation topics, each built around a real incident, and every single one traces back to the same root cause — some server trusted something it should never have trusted. I'm writing this up properly here because these are exactly the mistakes I want to avoid in `resume-api`.

## The One Idea That Connects All Five

```mermaid
flowchart LR
    subgraph client["browser / app - never trust this"]
        A[user input]
        B[prices shown on screen]
        C[ids in the URL]
        D[whatever the client claims about itself]
    end

    subgraph server["server - source of truth"]
        E[recalculate every value]
        F[check ownership, not just login]
        G[use parameterized queries]
        H[verify every step, every time]
    end

    A -->|gets validated, not trusted| E
    B -->|gets recalculated, not read| E
    C -->|gets checked against the logged in user| F
    D -->|gets rejected as raw input| G

    E --> I[(database)]
    F --> I
    G --> I
    H --> I
```

Every topic below is a different flavor of the client being trusted with something only the server should decide.

---

## Topic 1 — The CBSE Portal, And How Marks Could Be Changed

In 2026 a 19 year old named Nisarga Adhikary looked at CBSE's On-Screen Marking portal and found a set of basic security holes. He reported them instead of misusing them, which is what an ethical hacker does. CBSE first denied it, then acknowledged the vulnerabilities and ordered an audit.

| The Flaw | The Backend Lesson |
|---|---|
| A master password was written into the source code, visible in the browser. | Never put secrets in code that reaches the browser, anyone can read it. |
| The OTP check could be bypassed. | A security check the client can skip is not a security check. |
| Password reset didn't ask for the old password, any user id plus any junk reset it. | The server must verify every step, never trust that the client did the checking. |
| An examiner's identity could be edited through browser storage. | Never trust data from the browser about who the user is, the server decides that. |
| Internal dashboards were open with no login. | Every private route needs an access control check, on the server, every time. |

> The marks were changeable because the system trusted the browser. Passwords, identities, and checks all lived where the user could see and edit them.

---

## Topic 2 — The Referral Program, And How One Invite Became A Hundred

A fintech app's referral program paid real cash the moment a new account was created, before the friend actually did anything in the app. Someone noticed this and scripted fake sign ups, collecting a referral bonus for each one, until the payout logs gave it away.

| The Flaw | The Backend Lesson |
|---|---|
| The reward was paid on account creation, not on a real action like a deposit. | Reward the outcome you actually want, not a step on the way to it. |
| No limit on how many accounts one person, device, or phone number could create. | If a reward is worth money, assume someone will script it, rate limit and de duplicate by device/phone. |
| Payouts went out automatically and instantly with no review. | Money moving actions deserve a delay or threshold check before release. |

> Whenever a system hands out money for an event, ask what stops one person from causing that event a thousand times themselves.

---

## Topic 3 — The E-Commerce Cart, And How The Price Could Be Edited Before Payment

The checkout flow trusted a price that came from the client at payment time. Someone intercepted the request and changed the price field before it reached the server, and the order went through at the fake price.

| The Flaw | The Backend Lesson |
|---|---|
| The final price was read from the request body. | Recalculate every money value server side from the database, never trust a number the client sends back. |
| The discount code check happened on the frontend only. | Any check that decides money or access must also run on the server, frontend checks are just UI. |
| The order was confirmed before the payment gateway confirmed the amount. | Verify the payment gateway's response matches what you expected before marking an order as paid. |

> In backend, the server owns the truth about money. It calculates it, it verifies it, it never asks the client what the client would like to pay.

This one hit close to home because `resume-api` doesn't handle payments yet, but the same idea applies to anything I return from the server — I should never just echo back whatever the client sent.

---

## Topic 4 — The Food Delivery App, And How One Account Could See Everyone's Orders

Order ids were plain sequential numbers in the URL, like `/orders/1042`. Changing the number let you view someone else's order — name, address, phone, items — because the server only checked that you were logged in, not that the order actually belonged to you. This bug has a name: **IDOR**, insecure direct object reference.

| The Flaw | The Backend Lesson |
|---|---|
| Order ids were sequential and guessable, API returned whatever id was asked. | Check that the requesting user owns the resource, don't just check that they're logged in. |
| The same pattern existed on profile and address routes. | IDOR hides in every `/resource/id` route unless ownership is checked. |
| No logging on unusual access patterns. | Logging who accessed what helps catch this even if a check is missed somewhere. |

> Authentication answers "who are you". Authorization answers "what are you allowed to see". This app only ever asked the first question.

```mermaid
sequenceDiagram
    participant browser
    participant server
    participant database

    browser->>server: get /orders/1042 (logged in as user 7)
    server->>server: check token, confirm user is logged in
    server->>database: find order 1042
    database-->>server: order belongs to user 3
    server->>server: does order.userId equal logged in user id?
    alt ownership does not match
        server-->>browser: 403 not allowed
    else ownership matches
        server-->>browser: 200 order details
    end
```

A small express version of the fix, the kind of check I want in every `resume-api` controller that fetches something by id:

```js
function getDocumentById(req, res) {
  const documentId = req.params.id;
  const document = findDocumentById(documentId);

  if (!document) {
    return res.status(404).json({ message: "document not found" });
  }

  if (document.userId !== req.user.id) {
    return res.status(403).json({ message: "not allowed" });
  }

  res.json(document);
}
```

---

## Topic 5 — The Exam Login Page, And How One Account Could Sign In As Anyone

A school portal's login built its SQL query by directly joining the raw form input into a string. Entering something like `' OR '1'='1` as the username made the query always true, and it logged in as the first matching row, usually an admin, with no real password needed. This is SQL injection.

| The Flaw | The Backend Lesson |
|---|---|
| The login query was built by joining strings with raw user input. | Never build SQL by concatenating input, use parameterized queries / prepared statements. |
| The database returned the first matching row without checking for exactly one match. | A login should confirm exactly one specific user matched, not just that something came back. |
| Raw database errors were shown to the user. | Detailed DB errors are a gift to an attacker, show a generic message and log the real one server side. |

> SQL injection happens whenever user input is treated as code instead of data. The fix is always the same: let the database driver handle escaping through parameters, never hand build a query out of raw input.

---

## What I'm Taking Into resume-api

- Recalculate anything money or status related on the server, don't trust values coming back from the frontend.
- Add an ownership check on every route that fetches a resource by id, not just a login check.
- Rate limit sensitive routes like auth and applications.
- Keep error responses generic to the client, log the detailed error only on the server.
- Since `data.json` isn't SQL, injection looks different here, but the same rule applies — validate and sanitize anything that gets used to look up or write a record.

## Closing Thought

Five different apps, five different teams, one repeated mistake — somebody let the browser make a decision that only the server should have made. That's the whole module in one line, and it's the first thing I'm going to check the next time I sit down to write a route.

---

~**Tanushree**🪼
