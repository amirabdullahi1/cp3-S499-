# Technology Selection Rationale: Data & Simulation

This document explains why we chose our specific tools for the Data & Simulation team, specifically focusing on how we store and query our logs.

## Log Store: DuckDB

**Our Choice:** DuckDB (an embedded columnar OLAP database)

**What else did we consider?**

| Option | What's good about it? | Why we didn't choose it | Verdict |
|---|---|---|---|
| **SQLite** | It's everywhere, requires zero setup, and uses standard SQL that everyone knows. | It reads data row-by-row, which is really slow when we need to scan thousands of logs just to check one specific column (like an IP address). It also struggles to ingest our JSONL files directly. | Rejected |
| **PostgreSQL** | It's a heavy-duty, production-ready database with amazing query features. | It requires setting up a server, managing Docker containers, and dealing with connection strings. For a course project where we just need to analyze data on a single machine, it's way over-engineered and would be a headache for our DevOps team. | Rejected |
| **DuckDB** | It reads data column-by-column, which makes our specific analytical queries lightning fast. It runs directly inside our Python script (no server required!) and can ingest our JSONL log files automatically using `read_ndjson_auto()`. | It's not great if thousands of users are trying to write data at the exact same time (but we don't care about that, since we just ingest logs in big batches). | **Selected** |

### Why this matters for our project

When you look at our four main attack signatures, they all have one thing in common—we need to aggregate and count things really fast:

1. Counting how many failed logins came from a single `source_ip` in a 5-minute window (Brute Force).
2. Counting how many distinct machines a single `session_id` connected to (Lateral Movement).
3. Counting `sudo_exec` commands and cross-referencing user history (Privilege Escalation).
4. Counting file downloads to external IPs (Exfiltration).

DuckDB is built specifically for these kinds of "column-heavy" counting tasks. Plus, our Chaos Engine spits out data in JSONL format (`logs.jsonl`), which DuckDB can ingest in literally one line of code:

```sql
CREATE TABLE logs AS SELECT * FROM read_ndjson_auto('logs.jsonl');
```

Because DuckDB requires absolutely zero infrastructure—no Docker, no server, no networking—we eliminate a massive category of deployment bugs. It makes life significantly easier for everyone.

### Looking ahead to Sprint 2 (Integration)

In Sprint 2, DuckDB is going to work side-by-side with Qdrant (which the AI Orchestration team is setting up). They are a perfect pair:
* **DuckDB** handles the hard math. It answers strict, deterministic questions like *"Exactly how many times did this IP fail to log in at 2 AM?"*
* **Qdrant** handles the fuzzy semantic search. It answers questions like *"Find me past incident reports that look vaguely similar to this new attack."*

By using DuckDB for our log storage, we can feed the LLM orchestrator hard, aggregated facts that a pure vector database simply cannot calculate.
