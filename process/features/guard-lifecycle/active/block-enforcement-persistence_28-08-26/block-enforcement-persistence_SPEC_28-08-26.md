# KDQN TimeShield - Block Enforcement Persistence SPEC

## Summary

After installation, KDQN TimeShield must protect the configured blocklist immediately and keep that protection available across timers, automatic locks, logout/login, and guard restarts. The administrator can intentionally enable or disable blocking with the admin password, while the screen-time timer remains independent so changing the blocking toggle never silently cancels or bypasses the timer or its expiry lock.

## User Stories / Jobs To Be Done

- As an administrator, I want blocking enabled immediately after installation, so that the configured games, apps, and web domains are protected before I enter a screen-time session.
- As an administrator, I want “Block everything” to mean the configured blocklist, so that listed game/app processes and listed web domains are blocked without disrupting all Internet access or unrelated Windows processes.
- As an administrator, I want to enter a number of minutes and start a countdown, so that screen time is limited while blocking remains active.
- As a parent, I want the workstation to lock when the countdown expires, so that the child cannot continue using the session after the allowance ends.
- As an administrator, I want blocking to remain enabled after logout/login and guard restart, so that protection does not disappear during a normal Windows lifecycle event.
- As an administrator, I want a clear enable/disable blocking control protected by my password, so that only an authorized adult can change blocking.
- As an administrator, I want the screen-time timer and blocking toggle to remain separate, so that turning blocking off does not grant extra screen time or prevent the expiry lock.
- As an administrator, I want invalid or tampered settings to fail safe, so that the machine blocks and locks instead of continuing in an uncertain state.
- As an administrator, I want existing blocklist editing and Discord behavior to remain compatible, so that this lifecycle change does not remove controls I already rely on.

## What The User Wants (Behavioral Outcomes)

### Default protection

- A fresh installation starts with blocking enabled.
- The configured process and domain blocklists are active before any timer is entered.
- “Block everything” applies only to the configured blocklist: listed game/app processes and listed web domains.
- Unlisted Windows processes and unrelated Internet access are not treated as blocked by this phrase.

### Timer and expiry lock

- The administrator enters a valid number of minutes and starts the countdown.
- The countdown is visible through the existing administration experience and does not turn off blocking.
- When the deadline is reached, the workstation locks automatically.
- Reaching the deadline does not clear the blocking state.

### Login, restart, and re-enforcement

- When blocking is enabled before logout, lock, or guard restart, it is still enabled after the user returns to Windows.
- Blocking is actively re-established after login or guard restart rather than depending only on the previous process instance.
- A normal lifecycle event does not reset the timer, extend the deadline, or silently change the administrator’s blocking choice.

### Password-gated toggle

- The administrator can clearly see whether blocking is enabled or disabled and can request a state change.
- A correct admin password changes the blocking state.
- An empty or incorrect password leaves the blocking state unchanged and gives clear feedback.
- When blocking is disabled, the listed process and domain enforcement stops according to that choice; when it is enabled again, enforcement resumes for the configured blocklist.
- Turning blocking off or on does not cancel, reset, pause, or extend the screen-time timer.
- The expiry lock remains effective regardless of whether the administrator temporarily disabled blocking.

### Fail-safe behavior and compatibility

- Missing, invalid, or tampered settings result in blocking plus a lock request rather than relaxed enforcement.
- Existing blocklist editing remains usable and continues to control the same configured process and domain lists.
- Existing Discord-specific behavior remains compatible unless the lifecycle change directly requires an adjustment.

## Flow / State Diagram

```text
                         +----------------------+
                         | Fresh installation   |
                         +----------+-----------+
                                    |
                                    v
                    +---------------+----------------+
                    | Blocking ENABLED               |
                    | Configured processes/domains  |
                    | are enforced; timer is unset  |
                    +---------------+----------------+
                                    |
                         enter valid minutes
                                    |
                                    v
                    +---------------+----------------+
                    | Timer running                 |
                    | Blocking remains enabled      |
                    +-------+----------------+-------+
                            |                |
                       deadline reached   admin toggle
                            |                |
                            v                v
                    +-------+------+   +-----+-------+
                    | Request lock |   | Password?  |
                    +-------+------+   +--+-------+-+
                            |             |       |
                            v          wrong/   correct
                    +-------+------+   empty     |
                    | Windows lock |     |       v
                    +-------+------+     |  +----+----------------+
                            |            |  | Toggle state changes |
                         login           |  | Timer is untouched   |
                            |            |  +----+----------------+
                            v            |       |
              +-------------+------------+-------+-------------+
              | Blocking enabled: re-enforce configured list   |
              | Blocking disabled: remain disabled until      |
              | password-gated enable; timer/expiry preserved  |
              +-------------+----------------------------------+
                            ^
                            |
                   logout/login or guard restart
                            |
                            +---- restore the selected state

      At any point: invalid or tampered settings
             -> fail-safe blocking + lock request
```

## Acceptance Criteria (Testable Outcomes)

- AC1: After a fresh installation, blocking is enabled and the configured process and domain blocklists are active before any timer is entered.
  proven by: fresh-install-default-block scenario
  strategy: Hybrid

- AC2: “Block everything” blocks listed game/app processes and listed web domains, while not treating all Internet access or all Windows processes as blocked.
  proven by: fresh-install-default-block scenario
  strategy: Fully-Automated

- AC3: Entering a valid number of minutes starts a countdown and leaves blocking active.
  proven by: timer-entry scenario
  strategy: Fully-Automated

- AC4: At or after the timer deadline, a lock is requested and the blocking state is not cleared.
  proven by: timer-expiry scenario
  strategy: Hybrid

- AC5: After Windows logout/login, an enabled blocking state remains enabled and the configured blocklist is enforced again.
  proven by: login-recovery scenario
  strategy: Agent-Probe

- AC6: After a guard restart or equivalent persistence/re-enforcement event, the selected blocking state and timer state are recovered without silently resetting either one.
  proven by: persistence-restart-re-enforcement scenario
  strategy: Agent-Probe

- AC7: A correct admin password changes the blocking state through the clear blocking control.
  proven by: toggle-authentication scenario
  strategy: Fully-Automated

- AC8: An empty or incorrect admin password leaves the blocking state unchanged and reports the failed authorization.
  proven by: toggle-authentication scenario
  strategy: Fully-Automated

- AC9: Turning blocking off stops enforcement of the configured process and domain blocklists, turning it back on resumes that enforcement, and neither action cancels, pauses, resets, or extends the timer.
  proven by: toggle-off-on-separate-timer scenario
  strategy: Fully-Automated

- AC10: When the timer expires after blocking was toggled off, the expiry lock is still requested; turning blocking back on does not grant additional time.
  proven by: toggle-off-on-separate-timer scenario
  strategy: Hybrid

- AC11: Missing, invalid, or tampered settings produce fail-safe blocking and a lock request rather than an unprotected or silently degraded state.
  proven by: invalid-tampered-config scenario
  strategy: Fully-Automated

- AC12: If persistent startup, restart recovery, or blocklist re-enforcement cannot be confirmed at the operating-system boundary, the result is surfaced as a protection failure and does not claim successful protection silently.
  proven by: persistence-restart-re-enforcement-and-failure scenario
  strategy: Agent-Probe

- AC13: Existing blocklist editing and Discord behavior continue to work with the persistent blocking lifecycle unless directly affected by the requested change.
  proven by: existing-blocklist-editing-and-discord-compatibility scenario
  strategy: Hybrid

## Out Of Scope

- Blocking every Internet connection, every domain, or every Windows process.
- Guaranteeing that the hosts-based web protection defeats custom DNS, DNS-over-HTTPS, direct IP access, or other network bypasses.
- Guaranteeing that process-name blocking cannot be bypassed by renaming an executable; stronger path-based protection remains a separate concern.
- Supporting macOS, Linux, or other non-Windows operating systems.
- Preventing a technically skilled administrator from bypassing the product through boot media, reinstallation, or equivalent control of the machine.
- Redesigning blocklist management or Discord policy beyond compatibility work required by this lifecycle change.

## Constraints

- The product is Windows-only and must remain standard-library-only.
- The shipped user interface remains in English.
- Blocking is enabled by default immediately after installation.
- The configured process and domain blocklists define the scope of “Block everything.”
- The admin password is required for every blocking toggle change; failed or empty password attempts leave state unchanged.
- The blocking toggle and screen-time timer are separate concerns. Toggling blocking must not silently bypass, reset, pause, extend, or otherwise alter timer expiry and its lock behavior.
- Invalid or tampered settings must preserve the fail-safe outcome: blocking plus lock.
- Protection must survive normal logout/login, guard restart, and re-enforcement events when blocking is enabled.
- Hosts-based web blocking is not a perfect defense against alternate DNS, DNS-over-HTTPS, or direct-IP access.
- Process-name blocking has rename limitations, and the product’s threat model assumes the child cannot elevate privileges while acknowledging that an administrator with full machine control cannot be stopped by software alone.
- New pure state transitions must be covered by automated tests. Operating-system lifecycle behavior may use hybrid or agent-probe verification where local automation cannot safely reproduce it.

## Open Questions

None.

## Background / Research Findings

- The current guard derives enforcement from an active, non-paused session and removes web blocking when no session is active. That behavior conflicts with the requirement for always-on default blocking.
- The current administration experience can start the guard on demand and protects pause/resume actions with the admin password, but it has no persistent blocking toggle.
- The installer currently creates firewall rules but leaves the web-blocking zone empty and describes blocking as starting with a session. Installation therefore does not yet establish the requested default protection.
- The current installation does not provide reliable persistent guard startup after logout/login. Process blocking cannot continue across a new login unless an always-available enforcement mechanism is provided.
- The repository has no general test framework. The existing pure guard self-test covers seven enforcement cases, so the new blocking, timer, toggle, and fail-safe state transitions should extend pure automated coverage while Windows lifecycle behavior remains subject to hybrid or agent-probe verification.
- The established security boundaries remain part of this product decision: hosts is an imperfect DNS defense, process-name matching can be bypassed by renaming, and software cannot defeat an administrator with full control of the machine.
- User intent captured for this SPEC: “Block everything” means the configured blocklist, not all Internet or all Windows processes; the timer starts when the admin enters minutes; expiry locks Windows; blocking remains enabled after login; the toggle requires the admin password; and turning blocking off/on must not silently bypass the timer.
