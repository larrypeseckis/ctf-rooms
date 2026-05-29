---
tags:
  - CTF
  - TryHackMe
  - writeup
  - idor
  - broken-access-control
  - web
  - source-code-review
difficulty: Easy
platform: TryHackMe
date: 2026-04-03
status: Pwned ✅
flags:
  flag: "flag{66be95c478473d91a5358f2440c7af1f}"
---

# Neighbour — TryHackMe

---

## Summary

Beginner IDOR challenge. A login page leaks `guest:guest` credentials in an HTML comment, along with a mention of an `admin` account. After logging in as guest, the URL contains a `?user=guest` parameter. Changing this parameter to `?user=admin` bypasses authorization entirely and displays the flag on the admin's profile page.

---

## Flags

| Flag | Value |
|------|-------|
| Flag | `flag{66be95c478473d91a5358f2440c7af1f}` |

---

## Enumeration

```bash
echo "<TARGET_IP> neighbour.thm" | sudo tee -a /etc/hosts
```

Single web application, no port scan necessary per room instructions. Browsing to `http://<TARGET_IP>` displays a login page.

### Source Code Review

The login page includes an HTML comment:

```html
<!-- use guest:guest credentials until registration is fixed. "admin" user account is off limits!!!!! -->
```

Two pieces of intel: valid credentials (`guest:guest`) and a target account (`admin`).

---

## Step 1 — Login as Guest

Enter the credentials from the source code comment:

- **Username:** `guest`
- **Password:** `guest`

After login, the welcome page displays:

```
Hi, guest. Welcome to our site. Try not to peep your neighbor's profile.
```

The URL after login:

```
http://<TARGET_IP>/profile.php?user=guest
```

The `user` parameter in the URL directly controls which profile is loaded.

> [!note] **Parameter in the URL = IDOR Candidate**
> Any time a user identifier appears in a URL parameter, cookie, or POST body, test whether changing it loads another user's data. This is the textbook IDOR pattern.

---

## Step 2 — IDOR: Accessing the Admin Profile

Change the URL parameter from `guest` to `admin`:

```
http://<TARGET_IP>/profile.php?user=admin
```

The server returns the admin profile page with the flag, confirming no server-side authorization check exists.

```
flag{66be95c478473d91a5358f2440c7af1f}
```

> [!warning] **No Server-Side Validation**
> The application trusts the `user` parameter without verifying the session belongs to the requested user. Any authenticated user (or potentially unauthenticated, depending on implementation) can access any other user's profile.

---

## Attack Chain Summary

```
Login page → view source → guest:guest credentials + "admin" mentioned
  → Login as guest → URL: profile.php?user=guest
  → Change parameter → profile.php?user=admin
  → Flag displayed on admin profile
```

---

## Key Concepts

**Insecure Direct Object Reference (IDOR)**

IDOR is an access control vulnerability where an application uses user-supplied input (URL parameters, form fields, cookies) to directly reference internal objects without verifying the requesting user is authorized to access them. It works because the server blindly trusts the `user=` parameter instead of checking "does the authenticated session have permission to view this profile?" The fix is straightforward: validate on the server side that the requesting user owns the resource, or use indirect references (session-based lookups) instead of direct user-controlled parameters.

**Information Disclosure in HTML Comments**

Developers frequently leave debugging notes, credentials, and TODO items in HTML comments during development. These comments are invisible in the rendered page but fully visible in the page source (Ctrl+U). In this room, the credentials and the target account name were both exposed. In production, HTML comments should never contain sensitive information, and code review processes should catch these before deployment.

---

## Lessons Learned

1. **Always view page source before attempting anything else.** HTML comments, hidden form fields, and inline JavaScript frequently contain credentials, API keys, debug endpoints, or other intelligence that dramatically shortens the attack path.

2. **URL parameters containing usernames or IDs are immediate IDOR candidates.** When you see `?user=guest`, `?id=1`, or `?account=12345` in a URL, the first test is always to change the value and observe the response. No tools required.

3. **"Off limits" warnings in comments are invitations, not barriers.** If the developer felt the need to warn against accessing the admin account in an HTML comment, it means there is no technical control preventing it. Comments are not access controls.

---

## Tools Used

| Tool | Purpose |
|------|---------|
| Browser | Source code review (Ctrl+U) and URL parameter manipulation |

---

*TryHackMe — Neighbour | Pwned*
