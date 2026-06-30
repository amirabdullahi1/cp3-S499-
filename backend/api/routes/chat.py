from fastapi import APIRouter
from backend.api.models.requests import QueryRequest
from backend.api.models.responses import QueryResponse, MatchedLogEvent

BASE_DIR = Path(__file__).resolve().parent.parent.parent.parent
PLAYBOOKS_EXTRACTED_DIR = BASE_DIR / "backend" / "playbooks_extracted"

router = APIRouter()


@router.post("/query")
async def query(req: QueryRequest) -> QueryResponse:
    """
    Accept a natural language query over the log corpus from the Chat Panel.
    
    Workflow:
    1. Receives plain English query from the SOC analyst
    2. Passes query to LLM Orchestrator for processing
    3. Receives filtered results from Tech Bias Filter (ensuring at least 1 IoC is present)
    4. Returns matched log lines with a plain-language summary
    
    Args:
        req: Query request containing the natural language text
    
    Returns:
        QueryResponse with:
        - summary: Plain-language response to the user's query
        - matched_events: List of matching log lines (event_id, timestamp, source_ip, user_ip)
        - playbook_section: Optional reference to relevant security playbook
    
    Not implemented in Sprint 1 — returns stub with empty matched events.
    """
<<<<<<< Updated upstream
    return QueryResponse(
        summary="Not implemented in Sprint 1",
        matched_events=[],
=======
    # For Sprint 1, implement basic text search through log corpus in DuckDB
    query_text = req.text.lower()

    # Path to the DuckDB file
    BASE_DIR = Path(__file__).resolve().parent.parent.parent.parent
    DB_FILE = BASE_DIR / "backend" / "log_store" / "aciro.db"

    # Connect to DuckDB and search for matching events
    conn = duckdb.connect(str(DB_FILE))
    try:
        # Define some common security-related keywords to look for
        security_keywords = {
            'login': ['login', 'authentication', 'auth', 'signin'],
            'brute force': ['brute force', 'bruteforce', 'multiple failed', 'failed login'],
            'data exfiltration': ['data exfiltration', 'exfiltration', 'large download', 'file transfer'],
            'lateral movement': ['lateral movement', 'ssh', 'internal host', 'pivot'],
            'privilege escalation': ['privilege escalation', 'sudo', 'root access', 'escalation']
        }

        # Determine what type of query this is
        query_lower = query_text
        matched_keywords = []

        for category, keywords in security_keywords.items():
            if any(keyword in query_lower for keyword in keywords):
                matched_keywords.append(category)

        # If no specific keywords matched, do a general text search
        if not matched_keywords:
            # Extract potential search terms (simple approach)
            words = re.findall(r'\b\w+\b', query_lower)
            # Filter out common words
            stop_words = {'the', 'a', 'an', 'and', 'or', 'but', 'in', 'on', 'at', 'to', 'for', 'of', 'with', 'by', 'what', 'were', 'some', 'suspicious'}
            search_terms = [w for w in words if w not in stop_words and len(w) > 2]
            if search_terms:
                matched_keywords = search_terms[:3]  # Use first 3 meaningful terms

        # Build SQL query based on keywords
        if matched_keywords:
            # Create OR conditions for all keywords
            conditions = []
            for keyword in matched_keywords:
                conditions.append(f"(LOWER(action) LIKE '%{keyword}%' OR LOWER(resource) LIKE '%{keyword}%')")
            where_clause = " OR ".join(conditions)
        else:
            # Fallback: search for any significant word from query in action or resource
            query_words = [w for w in re.findall(r'\b\w{3,}\b', query_lower) if w not in {'the', 'and', 'for', 'are', 'but', 'not', 'you'}]
            if query_words:
                conditions = []
                for word in query_words[:3]:  # Limit to first 3 words to avoid overly complex queries
                    conditions.append(f"(LOWER(action) LIKE '%{word}%' OR LOWER(resource) LIKE '%{word}%')")
                where_clause = " OR ".join(conditions)
            else:
                # No meaningful search terms, return empty
                where_clause = "1=0"  # Always false

        sql = f"""
        SELECT event_id, timestamp, source_ip, user_id, action, status
        FROM raw_logs
        WHERE ({where_clause})
        LIMIT 10
        """

        result = conn.execute(sql).fetchall()

        # Convert results to MatchedLogEvent objects
        matched_events: List[MatchedLogEvent] = []
        for row in result:
            matched_event = MatchedLogEvent(
                event_id=str(row[0]),
                timestamp=str(row[1]),
                source_ip=str(row[2]),
                user_id=str(row[3])
            )
            matched_events.append(matched_event)

        # Generate summary based on matches
        if matched_events:
            # Check what types of events we found for better summary
            action_counts = {}
            for row in result:
                action = row[4]  # action column
                action_counts[action] = action_counts.get(action, 0) + 1

            # Determine most common action type for summary
            if action_counts:
                most_common_action = max(action_counts, key=action_counts.get)
                count = action_counts[most_common_action]

                if 'login' in most_common_action.lower() or 'auth' in most_common_action.lower():
                    summary = f"Detected {count} {most_common_action}-related events matching your query."
                elif 'file' in most_common_action.lower() or 'download' in most_common_action.lower() or 'access' in most_common_action.lower():
                    summary = f"Found {count} {most_common_action}-related events matching your query."
                elif 'ssh' in most_common_action.lower():
                    summary = f"Identified {count} SSH-related events matching your query."
                else:
                    summary = f"Found {len(matched_events)} events matching your query '{req.text}'."
            else:
                summary = f"Found {len(matched_events)} events matching your query '{req.text}'."
        else:
            summary = f"No events found matching your query '{req.text}'. Try different keywords or check the available data."

        # Determine playbook section based on matches and extracted text
        playbook_section = None
        if matched_events:
            # Count actions by category for playbook determination
            security_keywords = {
                'login': ['login', 'authentication', 'auth', 'signin'],
                'brute force': ['brute force', 'bruteforce', 'multiple failed', 'failed login'],
                'data exfiltration': ['data exfiltration', 'exfiltration', 'large download', 'file transfer'],
                'lateral movement': ['lateral movement', 'ssh', 'internal host', 'pivot'],
                'privilege escalation': ['privilege escalation', 'sudo', 'root access', 'escalation']
            }
            category_counts = {category: 0 for category in security_keywords.keys()}

            for row in result:
                action = row[4].lower()  # action column
                resource = row[5].lower() if len(row) > 5 else ""  # status column

                # Check which category this action belongs to
                for category, keywords in security_keywords.items():
                    if any(keyword in action for keyword in keywords):
                        category_counts[category] += 1
                        break  # Assume each event belongs to at most one category for simplicity

            # Find category with most matches
            top_category = None
            if category_counts:
                top_category = max(category_counts, key=category_counts.get)
                if category_counts[top_category] == 0:
                    top_category = None

            # If we have a top category, try to get relevant text from the most recent playbook
            if top_category:
                try:
                    # Get the most recently uploaded playbook extracted file
                    extracted_files = list(PLAYBOOKS_EXTRACTED_DIR.glob("*.txt"))
                    if extracted_files:
                        # Sort by modification time, most recent first
                        latest_file = max(extracted_files, key=lambda f: f.stat().st_mtime)
                        with open(latest_file, "r", encoding="utf-8") as f:
                            extracted_text = f.read()

                        # Search for lines containing any of the keywords for the top category
                        keywords = security_keywords[top_category]
                        lines = extracted_text.split('\n')
                        matching_lines = []
                        for line in lines:
                            line_lower = line.lower()
                            if any(keyword in line_lower for keyword in keywords):
                                matching_lines.append(line.strip())

                        if matching_lines:
                            # Take the first 3 matching lines or fewer
                            snippet = "\n".join(matching_lines[:3])
                            playbook_section = f"From playbook '{latest_file.stem}':\n{snippet}"
                        else:
                            # If no specific matches, return first few lines of the playbook
                            lines = extracted_text.split('\n')
                            non_empty = [line.strip() for line in lines if line.strip()]
                            if non_empty:
                                snippet = "\n".join(non_empty[:3])
                                playbook_section = f"From playbook '{latest_file.stem}' (no specific matches found):\n{snippet}"
                            else:
                                playbook_section = f"Playbook '{latest_file.stem}' is empty."
                    else:
                        playbook_section = "No playbook has been uploaded yet."
                except Exception as e:
                    playbook_section = f"Error reading playbook: {str(e)}"
            else:
                # No clear category, fallback to general message
                playbook_section = "Unable to determine relevant playbook section."
        else:
            playbook_section = "No events found to determine playbook section."

    finally:
        conn.close()

    # Optionally call LLM for enhanced summary if endpoint is configured
    llm_summary = None
    try:
        from backend.api.routes.config import _system_config
        llm_endpoint = _system_config.get("llmEndpoint")
        print(f"[DEBUG] LLM endpoint: {llm_endpoint}")
        if llm_endpoint and llm_endpoint != "https://api.example.com/v1":
            import requests
            import json
            # Prepare prompt
            events_text = "\n".join(
                [f"Event {i+1}: {e.event_id} at {e.timestamp} from {e.source_ip} by {e.user_id}" for i, e in enumerate(matched_events)]
            ) if matched_events else "No matching events found."
            prompt = f"""You are a cybersecurity analyst assistant. Based on the user's query, the matched log events, and relevant playbook information, provide a concise answer to the user's question.

User Query: {req.text}

Matched Log Events:
{events_text}

Relevant Playbook Section:
{playbook_section if playbook_section else 'No playbook section available.'}

Please provide a clear, concise response that answers the user's question, mentions any detected threats, and suggests relevant actions based on the playbook if appropriate."""
            print(f"[DEBUG] Prompt length: {len(prompt)}")
            print(f"[DEBUG] Prompt snippet: {prompt[:200]}")
            # Determine if endpoint is Ollama
            if "11434" in llm_endpoint:
                # Ollama API format
                payload = {
                    "model": "phi",
                    "prompt": prompt,
                    "stream": False
                }
                # Optional: limit length via options
                # payload["options"] = {"num_predict": 200}
                response = requests.post(
                    llm_endpoint,
                    json=payload,
                    timeout=30
                )
                print(f"[DEBUG] Ollama response status: {response.status_code}")
                if response.status_code == 200:
                    data = response.json()
                    llm_summary = data.get("response")
                    if not llm_summary:
                        llm_summary = str(data)
                    print(f"[DEBUG] LLM summary: {llm_summary[:100] if llm_summary else None}")
                else:
                    print(f"[DEBUG] Ollama error: {response.status_code} {response.text}")
            else:
                # Assume mock or OpenAI-like format
                response = requests.post(
                    llm_endpoint,
                    json={"prompt": prompt, "max_tokens": 200},
                    timeout=30
                )
                print(f"[DEBUG] LLM endpoint response status: {response.status_code}")
                if response.status_code == 200:
                    data = response.json()
                    llm_summary = data.get("text") or data.get("generated_text") or data.get("output")
                    if not llm_summary:
                        llm_summary = str(data)
                    print(f"[DEBUG] LLM summary: {llm_summary[:100] if llm_summary else None}")
                else:
                    print(f"[DEBUG] LLM endpoint error: {response.status_code} {response.text}")
    except Exception as e:
        # LLM call failed; llm_summary remains None
        print(f"[DEBUG] LLM exception: {e}")

    final_summary = llm_summary if llm_summary else summary

    return QueryResponse(
        summary=final_summary,
        matched_events=matched_events,
        playbook_section=playbook_section
>>>>>>> Stashed changes
    )
