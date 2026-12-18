use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::{self, BufRead};

#[derive(Debug, Deserialize)]
struct Event {
    event_id: String,
    timestamp: String,
    event_type: String,
    source: Option<String>,
    username: Option<String>,
    source_ip: Option<String>,
    #[serde(default)]
    message: Option<String>,
}
#[derive(Debug, Serialize)]
struct Alert {
    alert_id: String,
    rule_id: String,
    title: String,
    severity: String,
    confidence: String,
    description: String,
    related_event_ids: Vec<String>,
    created_at: String,
}
fn main() {
    let mut events = Vec::new();
    for line in io::stdin().lock().lines() {
        let line = match line {
            Ok(x) => x,
            Err(e) => {
                eprintln!("input error: {e}");
                std::process::exit(2);
            }
        };
        if line.len() > 1_048_576 {
            eprintln!("input line too large");
            std::process::exit(2);
        }
        match serde_json::from_str::<Event>(&line) {
            Ok(e) => events.push(e),
            Err(e) => {
                eprintln!("invalid event JSON: {e}");
                std::process::exit(2);
            }
        }
    }
    let threshold = std::env::var("LOGSENTINEL_THRESHOLD")
        .ok()
        .and_then(|x| x.parse().ok())
        .unwrap_or(5);
    let window = std::env::var("LOGSENTINEL_WINDOW_SECONDS")
        .ok()
        .and_then(|x| x.parse().ok())
        .unwrap_or(300);
    match serde_json::to_string(&analyze(&events, threshold, window)) {
        Ok(out) => println!("{out}"),
        Err(e) => {
            eprintln!("serialization error: {e}");
            std::process::exit(2);
        }
    }
}
fn analyze(events: &[Event], threshold: usize, window: i64) -> Vec<Alert> {
    let mut sorted: Vec<(&Event, DateTime<Utc>)> = events
        .iter()
        .filter_map(|e| {
            DateTime::parse_from_rfc3339(&e.timestamp)
                .ok()
                .map(|t| (e, t.with_timezone(&Utc)))
        })
        .collect();
    sorted.sort_by_key(|x| x.1);
    let mut failures: HashMap<String, Vec<(&Event, DateTime<Utc>)>> = HashMap::new();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (e, ts) in &sorted {
        if e.source.as_deref() == Some("windows_security")
            && e.event_type == "authentication_failure"
        {
            emit(
                &mut out,
                &mut seen,
                "WIN-001",
                "Windows failed logon event",
                "low",
                "medium",
                "Windows Security recorded a failed logon (Event ID 4625).",
                vec![e.event_id.clone()],
                &e.timestamp,
            );
        }
        if e.source.as_deref() == Some("windows_security")
            && e.event_type == "authentication_success"
        {
            emit(
                &mut out,
                &mut seen,
                "WIN-002",
                "Windows successful logon event",
                "info",
                "low",
                "Windows Security recorded a successful logon (Event ID 4624).",
                vec![e.event_id.clone()],
                &e.timestamp,
            );
        }
        if e.source.as_deref() == Some("windows_security")
            && e.event_type == "authentication_success"
            && e.message
                .as_deref()
                .unwrap_or("")
                .to_lowercase()
                .contains("logon_type=10")
        {
            emit(&mut out,&mut seen,"WIN-003","Remote interactive Windows logon","medium","low","Event 4624 reports a RemoteInteractive (type 10) logon. Verify the account, source address, and whether remote desktop access was expected.",vec![e.event_id.clone()],&e.timestamp);
        }
        let windows_rule = match e.event_type.as_str() {
            "account_created" | "account_deleted" => Some(("WIN-004","Windows account changed","medium","low","A Windows account was created or deleted. Verify the actor and target account.")),
            "group_member_added" | "group_member_removed" => Some(("WIN-005","Windows group membership changed","medium","low","A security group membership changed. Verify the actor, group, and affected account.")),
            "security_log_cleared" => Some(("WIN-006","Windows Security log cleared","high","medium","Event 1102 indicates that the Security audit log was cleared. Confirm who performed the action and why.")),
            "special_privilege_assigned" => Some(("WIN-007","Special privileges assigned","medium","low","Event 4672 reports special privileges for a new logon. Check the account and logon context.")),
            "service_installed" => Some(("WIN-008","Windows service installed","medium","low","Event 4697 reports a service installation. Verify the service name and installing account.")),
            _ => None,
        };
        if e.source.as_deref() == Some("windows_security") {
            if let Some((rule, title, severity, confidence, description)) = windows_rule {
                emit(
                    &mut out,
                    &mut seen,
                    rule,
                    title,
                    severity,
                    confidence,
                    description,
                    vec![e.event_id.clone()],
                    &e.timestamp,
                );
            }
        }
        if e.event_type == "security_configuration_change" {
            emit(&mut out,&mut seen,"SYS-001","Security configuration change","medium","low","A log entry indicates a security configuration change; verify that it was authorized.",vec![e.event_id.clone()],&e.timestamp);
        }
        if e.event_type == "authentication_failure" {
            if let Some(ip) = &e.source_ip {
                failures.entry(ip.clone()).or_default().push((e, *ts));
            }
        }
        if e.event_type == "authentication_success" {
            if let Some(ip) = &e.source_ip {
                let prior: Vec<&Event> = failures
                    .get(ip)
                    .into_iter()
                    .flatten()
                    .filter(|(f, t)| {
                        *ts >= *t
                            && *ts - *t <= Duration::seconds(window)
                            && (f.username.is_none() || f.username == e.username)
                    })
                    .map(|x| x.0)
                    .collect();
                if prior.len() >= threshold {
                    let mut related = prior[prior.len() - threshold..]
                        .iter()
                        .map(|x| x.event_id.clone())
                        .collect::<Vec<_>>();
                    related.push(e.event_id.clone());
                    emit(
                        &mut out,
                        &mut seen,
                        "AUTH-002",
                        "Successful login after repeated failures",
                        "high",
                        "medium",
                        "A successful login followed repeated failures for this account and IP.",
                        related,
                        &e.timestamp,
                    );
                }
            }
            if e.username.as_deref() == Some("root") {
                emit(
                    &mut out,
                    &mut seen,
                    "AUTH-004",
                    "Direct root login",
                    "high",
                    "medium",
                    "A successful direct login to root was recorded.",
                    vec![e.event_id.clone()],
                    &e.timestamp,
                );
            }
        }
        if e.event_type == "privilege_escalation" {
            emit(
                &mut out,
                &mut seen,
                "AUTH-005",
                "Privilege escalation command",
                "medium",
                "low",
                "A sudo command was recorded; review its context.",
                vec![e.event_id.clone()],
                &e.timestamp,
            );
        }
    }
    for (ip, rows) in failures {
        let mut users = HashSet::new();
        for (i, (e, t)) in rows.iter().enumerate() {
            if let Some(u) = &e.username {
                users.insert(u.clone());
            }
            let window_rows: Vec<&Event> = rows
                .iter()
                .filter(|(_, x)| *x <= *t && *t - *x <= Duration::seconds(window))
                .map(|x| x.0)
                .collect();
            if window_rows.len() >= threshold {
                emit(
                    &mut out,
                    &mut seen,
                    "AUTH-001",
                    "Multiple failed login attempts",
                    "high",
                    "medium",
                    &format!(
                        "At least {threshold} failures from {ip} occurred within {window} seconds."
                    ),
                    window_rows.iter().map(|x| x.event_id.clone()).collect(),
                    &e.timestamp,
                );
                break;
            }
            let _ = i;
        }
        if users.len() >= 3 {
            emit(
                &mut out,
                &mut seen,
                "AUTH-003",
                "Multiple accounts targeted from one IP",
                "medium",
                "medium",
                &format!("Failures from {ip} targeted {} accounts.", users.len()),
                rows.iter().map(|x| x.0.event_id.clone()).collect(),
                &rows.last().unwrap().0.timestamp,
            );
        }
    }
    out
}
#[allow(clippy::too_many_arguments)] // Arguments are the explicit alert protocol fields.
fn emit(
    out: &mut Vec<Alert>,
    seen: &mut HashSet<String>,
    rule: &str,
    title: &str,
    severity: &str,
    confidence: &str,
    description: &str,
    mut ids: Vec<String>,
    stamp: &str,
) {
    ids.sort();
    ids.dedup();
    let key = format!("{rule}:{}", ids.join(":"));
    if !seen.insert(key.clone()) {
        return;
    }
    out.push(Alert {
        alert_id: key,
        rule_id: rule.into(),
        title: title.into(),
        severity: severity.into(),
        confidence: confidence.into(),
        description: description.into(),
        related_event_ids: ids,
        created_at: stamp.into(),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ev(id: &str, minute: u32, second: u32, kind: &str) -> Event {
        Event {
            event_id: id.into(),
            timestamp: format!("2026-12-15T10:{minute:02}:{second:02}Z"),
            event_type: kind.into(),
            source: Some("linux_auth".into()),
            username: Some("admin".into()),
            source_ip: Some("192.0.2.1".into()),
            message: None,
        }
    }
    #[test]
    fn detects_brute_force_and_success_after_failures() {
        let mut e = (0..5)
            .map(|i| {
                ev(
                    &format!("f{i}"),
                    (i * 30) / 60,
                    (i * 30) % 60,
                    "authentication_failure",
                )
            })
            .collect::<Vec<_>>();
        e.push(ev("ok", 3, 0, "authentication_success"));
        let alerts = analyze(&e, 5, 300);
        let rules = alerts
            .iter()
            .map(|a| a.rule_id.as_str())
            .collect::<HashSet<_>>();
        assert!(rules.contains("AUTH-001"));
        assert!(rules.contains("AUTH-002"));
    }
    #[test]
    fn ignores_single_failure() {
        assert!(analyze(&[ev("f", 0, 0, "authentication_failure")], 5, 300).is_empty());
    }
    #[test]
    fn emits_windows_event_rule() {
        let mut event = ev("w", 0, 0, "authentication_failure");
        event.source = Some("windows_security".into());
        assert!(analyze(&[event], 5, 300)
            .iter()
            .any(|alert| alert.rule_id == "WIN-001"));
    }
    #[test]
    fn emits_extended_windows_security_rules() {
        let mut remote = ev("remote", 0, 0, "authentication_success");
        remote.source = Some("windows_security".into());
        remote.message = Some("Windows Security event 4624; logon_type=10".into());
        let mut cleared = ev("cleared", 0, 1, "security_log_cleared");
        cleared.source = Some("windows_security".into());
        let rules = analyze(&[remote, cleared], 5, 300)
            .into_iter()
            .map(|a| a.rule_id)
            .collect::<HashSet<_>>();
        assert!(rules.contains("WIN-003"));
        assert!(rules.contains("WIN-006"));
    }
}
