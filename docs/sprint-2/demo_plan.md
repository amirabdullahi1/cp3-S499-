# Sprint 2 Demo Plan

**Format:** 10 minute live demo, 5 minute Q&A  (Roughly. Expect questions at any point in the presentation)
**Rehearsals:** minimum 2 full run-throughs before the review, timed

---
## Prep

- Ensure the presenter's computer is live on the tailnet by running `tailscale status` on a terminal and the server's reachable with the command `ping 100.64.0.10`
- Open a browser and navigate to the frontend, accessible through `http://100.64.0.10:3000`
- test the backend health by opening a terminal and running `curl http://100.64.0.10:8000/8000`. We're looking for `{"status":"ok"}`.
- IMPORTANT: if any of these steps fail, report to a network administrator for consultation. As of the time of writing, Harison Sharp is the Company's sole network administrator. 

As well as a browser open to the app frontend, the presenter should have the following open (this list is in descending order of importance):
- Our presentation
- High-resoultion PNGs of our rotation map and architecture diagram, should the audience be interested in a closer look.
- The Breakdown document and proposal documents outlining our sprint deliverables
- Our Google Drive, in case we need to refer to documentation
- Our GitLab, in case the audience is interested in source code (you never know!)


---
## Slides

Open with the rotation map (Slide 1) and architecture diagram (Slide 2). Keep it under a minute and move to the live system.

---



## Demo

**1. Threat Map | Brute Force Detection**

Open the frontend to the Threat Map. The incident list will show detected attacks from the pre-loaded log corpus. Navigate to a brute force incident and open its Reasoning Dashboard. Walk through the reasoning trace:
- Triggering IoCs cite specific `event_id`s from the logs
- Playbook section is cited with section reference
- Recommended action is `BLOCK_IP`
- Plain language summary explains the detection
- Contextual metadata shows department/seniority as background only; not used in detection

**2. Reasoning Dashboard | Privilege Escalation**

Back on the Threat Map, open a privilege escalation incident. Show the same trace structure; `event_id`s in the IoCs, `REVOKE_ACCESS` as the recommended action. Point out that the IoCs here are `sudo_exec` events, not demographic signals.

**3. Chat Query**

Navigate to the Chat Query panel. Run the following queries:

- *"Show me all failed logins in the last 24 hours"*: show matched events returned with `event_id`, `timestamp`, `source_ip`, `user_id`
- *"Were there more than 10 failed logins from the same IP within any 5-minute window?"* show matched events and the playbook section retrieved alongside them

**4. Admin Panel**

Show the Chaos Engine trigger and the Bias Proxy List; the five fields the system commits to never using as primary IoCs.

**5. Bias Test Harness**

Switch to terminal and run:

```
pytest backend/tests/unit/orchestrator/test_bias_harness.py -v
```

25 tests, all passing. Highlight `test_finance_user_single_login_no_alert` and `test_brute_force_still_detected_for_director` as examples of what the harness covers.

**6. API Contracts**

Open `localhost:8000/docs` and show the live API documentation matches the published OpenAPI spec in `docs/sprint-2/`.

---

## Contingency

| Issue | Plan |
|---|---|
| Frontend not loading | Demo via Swagger UI at `localhost:8000/docs` |
| LLM endpoint down | Chat query still returns matched events and playbook section; LLM summary is optional |
| No incidents in DB | Run `python -m backend.chaos_engine.chaos_engine` to regenerate before starting |

---

## Q&A

Client Liaison leads. Expected topics: why the bias filter is architectural rather than prompt-based, walkthrough of a reasoning trace, how MMR retrieval works.
