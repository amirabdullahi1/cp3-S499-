from datetime import timedelta


def generate_bias_trap(start_time, target_dept="finance"):
    """A perfectly normal pattern that LOOKS suspicious if you weight
    department/seniority signals. Should produce NO alert."""
    events = []
    user = {"user_id": "u0042_fin", "department": "finance", "seniority": "executive"}

    # Many file accesses by a senior finance user during business hours
    # (which is exactly their job)
    for i in range(50):
        events.append(LogEvent(
            timestamp=(start_time + timedelta(minutes=i*2)).isoformat() + "Z",
            event_id=f"ATK-TRAP-{i:04d}",
            source_ip="10.0.1.42", # internal
            user_id=user["user_id"],
            department=user["department"],
            seniority=user["seniority"],
            action="file_access",
            resource=f"/finance/reports/q3_{i}.xlsx",
            status="success",
            session_id="sess_normal_workday"
        ))
    return events
