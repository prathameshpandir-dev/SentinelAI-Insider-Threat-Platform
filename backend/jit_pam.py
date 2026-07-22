import uuid
from datetime import datetime, timedelta

# Supported Sensitive Resources
SENSITIVE_RESOURCES = [
  "Customer Database",
  "Payroll Records",
  "Financial Reports",
  "Core Banking APIs",
  "Admin Dashboard",
  "Transaction Logs"
]

def enforce_auto_expiry(db):
  """Scans active JIT tokens and updates expired tokens server-side."""
  now = datetime.now()
  try:
    active_tokens = list(db.jit_tokens.find({"status": "active"}))
  except Exception:
    return

  for token in active_tokens:
    exp_time = token.get("expiry_time")
    if isinstance(exp_time, str):
      try:
        exp_time = datetime.fromisoformat(exp_time)
      except ValueError:
        continue

    if exp_time and exp_time < now:
      # Expire token
      db.jit_tokens.update_one(
          {"token_id": token["token_id"]}, {"$set": {"status": "expired"}}
      )

      # Emit Timeline Event
      emit_jit_timeline_event(
          db=db,
          employee_id=token["employee_id"],
          action="Token Expired",
          resource=token["resource"],
          status="expired",
          severity="Low",
          details={
              "token_id": token["token_id"],
              "duration_minutes": token.get("duration_minutes", 0),
          },
      )


def emit_jit_timeline_event(
    db, employee_id, action, resource, status, severity="Low", details=None
):
  """Writes a JIT PAM event into the unified events collection for timeline integration."""
  now = datetime.now()
  event_id = f"JIT-EVT-{uuid.uuid4().hex[:8]}"

  details_payload = {
      "action": action,
      "resource": resource,
      "status": status,
      "severity": severity,
      "category": "jit_access",
  }
  if details:
    details_payload.update(details)

  event_doc = {
      "event_id": event_id,
      "employee_id": employee_id,
      "timestamp": now,
      "type": "jit_access",
      "details": details_payload,
  }
  db.events.insert_one(event_doc)


def evaluate_jit_risk(db, employee_id, resource, duration_minutes):
  """Computes risk level and decision criteria based on Trust Score, employee role, and recent alerts."""
  employee = db.employees.find_one({"employee_id": employee_id})
  if not employee:
    return {
        "error": "Employee profile not found",
        "score": 0,
        "risk_level": "critical",
        "decision": "denied",
    }

  score = float(employee.get("current_score", 100.0))
  is_privileged = bool(employee.get("is_privileged_user", False))

  # Check open alerts count
  open_alerts_count = db.alerts.count_documents(
      {"employee_id": employee_id, "status": "Open"}
  )

  risk_factors = [
      f"Current Behavior Trust Score: {score:.1f}/100",
      (
          "Privileged Security Account: Yes"
          if is_privileged
          else "Standard Account Profile"
      ),
      f"Open Security Alerts: {open_alerts_count}",
      f"Target Resource Sensitivity: {resource}",
      f"Requested Access Duration: {duration_minutes} minutes",
  ]

  # Risk Level Matrix & Decision Criteria
  if score >= 90.0 and open_alerts_count == 0:
    risk_level = "low"
    decision = "approved"  # Instant Auto-Approval
    required_approver = "system"
    explanation = (
        "High behavior trust score (>=90) qualifies for instant automated JIT"
        " access provisioning."
    )

  elif score >= 70.0:
    risk_level = "medium"
    decision = "pending"
    required_approver = "manager"
    explanation = (
        "Medium risk profile (Trust Score 70-89). Requires Manager"
        " authorization."
    )

  elif score >= 50.0:
    risk_level = "high"
    decision = "pending"
    required_approver = "security"
    explanation = (
        "High risk profile (Trust Score 50-69). Requires Security Team"
        " authorization."
    )

  else:
    risk_level = "critical"
    decision = "denied"
    required_approver = "system"
    explanation = (
        "Access Denied: Behavior trust score below minimum threshold (<50). Risk"
        " profile too elevated."
    )

  return {
      "score": score,
      "employee_name": employee.get("full_name", "Unknown"),
      "employee_role": employee.get("role", "Staff"),
      "department": employee.get("department", "General"),
      "risk_level": risk_level,
      "decision": decision,
      "required_approver": required_approver,
      "explanation": explanation,
      "risk_factors": risk_factors,
  }


def create_jit_token_request(
    db, employee_id, resource, purpose, justification, duration_minutes
):
  """Creates a new JIT token request and processes risk evaluation."""
  enforce_auto_expiry(db)

  now = datetime.now()
  duration_minutes = int(duration_minutes)

  # Run Risk Evaluation
  eval_result = evaluate_jit_risk(
      db, employee_id, resource, duration_minutes
  )
  if "error" in eval_result:
    return eval_result, 400

  token_id = f"JIT-TOK-{uuid.uuid4().hex[:8].upper()}"
  status = "active" if eval_result["decision"] == "approved" else (
      "pending" if eval_result["decision"] == "pending" else "denied"
  )

  expiry_time = (
      now + timedelta(minutes=duration_minutes) if status == "active" else None
  )

  token_doc = {
      "token_id": token_id,
      "employee_id": employee_id,
      "employee_name": eval_result["employee_name"],
      "employee_role": eval_result["employee_role"],
      "department": eval_result["department"],
      "resource": resource,
      "purpose": purpose,
      "justification": justification,
      "generated_time": now if status == "active" else None,
      "request_time": now,
      "expiry_time": expiry_time,
      "duration_minutes": duration_minutes,
      "risk_level": eval_result["risk_level"],
      "required_approver": eval_result["required_approver"],
      "explanation": eval_result["explanation"],
      "risk_factors": eval_result["risk_factors"],
      "trust_score": eval_result["score"],
      "approval_chain": [],
      "status": status,
  }

  if status == "active":
    token_doc["approval_chain"].append({
        "approver_id": "SYSTEM_AUTO",
        "role": "system",
        "decision": "auto_approved",
        "timestamp": now,
    })

  db.jit_tokens.insert_one(token_doc)

  # Emit initial JIT Timeline Event
  if status == "active":
    emit_jit_timeline_event(
        db,
        employee_id,
        "Temporary Access Granted",
        resource,
        "active",
        severity="Low",
        details={
            "token_id": token_id,
            "duration_minutes": duration_minutes,
            "reason": "Instant Auto-Approval",
        },
    )
  elif status == "pending":
    emit_jit_timeline_event(
        db,
        employee_id,
        "Requested Privileged Access",
        resource,
        "pending",
        severity="Medium",
        details={
            "token_id": token_id,
            "duration_minutes": duration_minutes,
            "reason": (
                f"Pending {eval_result['required_approver'].capitalize()}"
                " Approval"
            ),
        },
    )
  else:
    emit_jit_timeline_event(
        db,
        employee_id,
        "Request Denied",
        resource,
        "denied",
        severity="High",
        details={
            "token_id": token_id,
            "reason": (
                "Access Denied due to low Behavior Trust Score"
                f" ({eval_result['score']:.1f}/100)"
            ),
        },
    )

  return token_doc, 201 if status in ["active", "pending"] else 403


def process_jit_approval(
    db, token_id, approver_id, approver_role, action, notes=""
):
  """Approves or rejects a pending JIT access request."""
  enforce_auto_expiry(db)

  token = db.jit_tokens.find_one({"token_id": token_id})
  if not token:
    return {"error": "JIT Token not found"}, 404

  if token["status"] != "pending":
    return {
        "error": f"Token is not in pending state (Current: {token['status']})"
    }, 400

  req_approver = token.get("required_approver", "manager")

  # Enforce RBAC rules
  approver_role_clean = approver_role.lower()
  if (
      req_approver == "manager"
      and approver_role_clean not in ["manager", "security", "admin"]
  ):
    return {"error": "Manager role or higher required for approval"}, 403
  if (
      req_approver == "security"
      and approver_role_clean not in ["security", "admin"]
  ):
    return {"error": "Security Team role or Admin required for approval"}, 403

  now = datetime.now()
  approval_entry = {
      "approver_id": approver_id,
      "role": approver_role,
      "decision": action,
      "notes": notes,
      "timestamp": now,
  }

  if action == "approve":
    duration = int(token.get("duration_minutes", 15))
    expiry_time = now + timedelta(minutes=duration)

    db.jit_tokens.update_one(
        {"token_id": token_id},
        {
            "$set": {
                "status": "active",
                "generated_time": now,
                "expiry_time": expiry_time,
            },
            "$push": {"approval_chain": approval_entry},
        },
    )

    emit_jit_timeline_event(
        db,
        token["employee_id"],
        "Temporary Access Granted",
        token["resource"],
        "active",
        severity="Low",
        details={
            "token_id": token_id,
            "approved_by": approver_id,
            "duration_minutes": duration,
        },
    )
    return {"message": "Access request approved successfully"}, 200

  else:  # reject
    db.jit_tokens.update_one(
        {"token_id": token_id},
        {
            "$set": {"status": "denied"},
            "$push": {"approval_chain": approval_entry},
        },
    )

    emit_jit_timeline_event(
        db,
        token["employee_id"],
        "Request Denied",
        token["resource"],
        "denied",
        severity="High",
        details={"token_id": token_id, "rejected_by": approver_id},
    )
    return {"message": "Access request rejected"}, 200


def revoke_jit_token(db, token_id, revoker_id, revoker_role, reason=""):
  """Emergency kill-switch: Instantly revokes an active JIT token."""
  enforce_auto_expiry(db)

  token = db.jit_tokens.find_one({"token_id": token_id})
  if not token:
    return {"error": "JIT Token not found"}, 404

  if token["status"] not in ["active", "pending"]:
    return {"error": f"Token cannot be revoked in '{token['status']}' state"}, 400

  revoker_role_clean = revoker_role.lower()
  if revoker_role_clean not in ["admin", "security"]:
    return {
        "error": (
            "Emergency revocation requires Admin or Security Team privileges"
        )
    }, 403

  now = datetime.now()
  revocation_entry = {
      "approver_id": revoker_id,
      "role": revoker_role,
      "decision": "revoked",
      "notes": reason or "Emergency administrative revocation",
      "timestamp": now,
  }

  db.jit_tokens.update_one(
      {"token_id": token_id},
      {
          "$set": {"status": "revoked"},
          "$push": {"approval_chain": revocation_entry},
      },
  )

  emit_jit_timeline_event(
      db,
      token["employee_id"],
      "Access Revoked",
      token["resource"],
      "revoked",
      severity="High",
      details={
          "token_id": token_id,
          "revoked_by": revoker_id,
          "reason": reason or "Emergency Kill-Switch Triggered",
      },
  )

  return {
      "message": f"Token {token_id} emergency revoked successfully."
  }, 200


def get_jit_tokens(db, employee_id=None, status=None):
  """Fetches JIT token records with auto-expiry check."""
  enforce_auto_expiry(db)

  query = {}
  if employee_id:
    query["employee_id"] = employee_id
  if status:
    query["status"] = status

  tokens = list(db.jit_tokens.find(query))

  # Format timestamps to ISO / strings
  for t in tokens:
    if "_id" in t:
      t["_id"] = str(t["_id"])
    for date_key in ["generated_time", "request_time", "expiry_time"]:
      if isinstance(t.get(date_key), datetime):
        t[date_key] = t[date_key].strftime("%Y-%m-%d %H:%M:%S")
    for chain in t.get("approval_chain", []):
      if isinstance(chain.get("timestamp"), datetime):
        chain["timestamp"] = chain["timestamp"].strftime("%Y-%m-%d %H:%M:%S")

  return tokens


def get_pam_dashboard_metrics(db):
  """Calculates active counts, pending count, expired count, revoked count, and average approval duration."""
  enforce_auto_expiry(db)

  all_tokens = list(db.jit_tokens.find({}))

  active_count = sum(1 for t in all_tokens if t.get("status") == "active")
  pending_count = sum(1 for t in all_tokens if t.get("status") == "pending")
  expired_count = sum(1 for t in all_tokens if t.get("status") == "expired")
  revoked_count = sum(1 for t in all_tokens if t.get("status") == "revoked")

  # Calculate average approval time for approved requests
  approval_durations = []
  for t in all_tokens:
    chain = t.get("approval_chain", [])
    if chain and t.get("request_time") and t.get("generated_time"):
      req_t = t["request_time"]
      gen_t = t["generated_time"]
      if isinstance(req_t, str):
        try:
          req_t = datetime.fromisoformat(req_t)
        except ValueError:
          continue
      if isinstance(gen_t, str):
        try:
          gen_t = datetime.fromisoformat(gen_t)
        except ValueError:
          continue
      if gen_t and req_t and gen_t >= req_t:
        diff_sec = (gen_t - req_t).total_seconds()
        approval_durations.append(diff_sec)

  avg_approval_seconds = (
      sum(approval_durations) / len(approval_durations)
      if approval_durations
      else 12.0
  )

  return {
      "active_tokens": active_count,
      "pending_requests": pending_count,
      "expired_tokens": expired_count,
      "revoked_tokens": revoked_count,
      "avg_approval_seconds": round(avg_approval_seconds, 1),
      "total_requests": len(all_tokens),
  }
