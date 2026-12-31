# Live platform: login, Live Monitor and capture control

Added 30 Dec 2026. How to present it: [`PRESENTATION_GUIDE.md`](PRESENTATION_GUIDE.md).

```text
Browser ── login, Live Monitor (HTML, event stream) ──> Live API :8001 ── reads ──> outputs/live_stream/<session>/
        └─ other pages ──> Streamlit :8501 ── Bearer token ──> Demo API :8000 or Live API :8001
Live API ── request row ──> data/platform/control/ <── reads ── capture helper (Administrator, own window)
                                                                 └─ starts scripts/run_capture.py: Npcap, agents, firewall
```

## Real-time updates

The Live Monitor is a plain page served by the API. One Server-Sent Events connection sends a new picture only when the database changed (checked every 0.15 s) and carries a cursor, so a reconnect neither misses nor repeats an event. Streamlit pages ask for a small version string every 1.5 s and run again only when it changed. Neither touches the capture or the agents, which run in their own process.

Measured on 30 Dec 2026 between two isolated Linux network namespaces with real packets, the project's own Random Forest and `lab_traffic.py dns-large`: 41 flows, 39 alerts, stored record to painted screen **about 100 ms (median), always under 200 ms** in two runs. **Not measured on Windows yet**; the Live Monitor shows the value for the current session.

## What counts as real

`sentinelai/platform/monitor.py` holds the only definition (`run_state`, `block_lifecycle`), used by every page:

| Step | Exists only if |
|---|---|
| Agent decision | the Response Agent stored a `ContainmentAction` |
| Block requested | that action is meant for the real firewall; otherwise it says "simulated" |
| Firewall rule installed / failed | the firewall step stored its own record (`lab_firewall`) |
| Traffic enforcement verified | at least 3 attempts after the rule went to a service that had answered before, and none of any was answered |
| Block removed | the firewall step stored the removal |

When the capture ends every block of that session has ended too; no page lists it as active any more.

Flows are stored while capturing (`live_flows`), so `/api/flows/<id>` works during the run. Sessions made before 30 Dec 2026 use the CSV saved next to their database; what they did not record (score per flow, replies) stays "not recorded".

## The robots

One robot per real agent plus one for the packet capture (`sentinelai/web/robots.js`, original drawings). Their state follows stored events only: an envelope is one stored message, "Communicating" and "Responding" last a few seconds after one, "Offline" means no capture is running. Options, **Motion off** (or the Windows setting for reduced motion) stops all movement.

## Live now and Attack history

Live now always shows the running capture, or says that the capture stopped. Attack history reads every folder in `outputs/live_stream` and never writes to it. A new session always gets a new folder. `?session=<name>` reads one older session.

| Colour | Meaning |
|---|---|
| Green | traffic, no alert |
| Orange | alerts, severity Low: suspicious, not confirmed. Also a proposed block that waits for an administrator |
| Red | an incident above Low that is not contained |
| Blue | contained now or earlier |
| Grey | nothing for a while |

## Accounts and roles

| | Viewer | Security Analyst | Administrator |
|---|---|---|---|
| Look at everything, replay, ask the chatbot | yes | yes | yes |
| Start and stop monitoring | | yes, blocks simulated | yes, also with the real firewall |
| Reviews, feedback, reports, demo reset | | yes | yes |
| Undo or approve a block | | Demo Mode | yes |
| Device to watch, capture helper, detection thresholds | | | yes |
| People, roles, audit history, Supabase | | | yes |

`needed_role` in `sentinelai/platform/auth.py` is the only list; a change it does not know is for administrators. New accounts are always Viewers. Accounts are kept in `data/platform/auth/auth.db` (Argon2id hashes) or in your Supabase project, where Row Level Security enforces the same rules again. If an email has an account in both places, the Supabase one is tried first. Local accounts keep working next to Supabase, so a presentation without internet is possible.

Sessions: two hours idle, twelve hours at most, or 14 days with "Remember me". Role and activation of Supabase accounts are read again every 60 seconds; without internet the last known role is used for up to 4 hours. Five failures pause the login for 30 s, doubling to 15 minutes. HttpOnly, SameSite=Strict cookie; changes also need a CSRF token and the same origin. Supabase tokens never reach the browser.

Limits: plain HTTP on 127.0.0.1; someone who can already change files as your Windows user can change this program too, including the code the helper runs. Captured traffic, incidents and reports stay on this laptop; only accounts and their audit log go to Supabase.

## Capture control

The dashboard never runs as Administrator. The helper accepts: start or stop, an interface from its own list, a session name, a response level not above its own, and a request to watch another device. That last one opens a Windows message box, and only a Yes on this laptop changes the device, so the web side alone cannot make another device blockable. One helper and one capture at a time (file locks). If a capture crashes, the helper removes its rule and records that.

## Tests

`python -m pytest -q`. Firewall and Supabase are stand-ins. `tests/test_supabase_database.py` runs the SQL file against a real PostgreSQL and PostgREST and is skipped unless you give it a test database.
